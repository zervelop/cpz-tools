#!/usr/bin/env python3
"""Serve exactly one explicitly selected and signed Debian package on the selected private cable."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deb", type=Path)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--transport", choices=("usb", "wired"), default="usb")
    parser.add_argument("--computer", help="Short label shown with this signing key")
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--package", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--self-update", action="store_true",
                        help="offer an ARM64 update to zervelop tools itself (Debian name usbeth)")
    parser.add_argument("--architecture", choices=("arm64", "all"), default="arm64")
    args = parser.parse_args()
    if (not re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,79}", args.package)
            or args.package == "usbtools"
            or (args.package == "usbeth") != args.self_update
            or (args.self_update and args.architecture != "arm64")
            or not re.fullmatch(r"[0-9][A-Za-z0-9.+:~\-]{0,63}", args.version)
            or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", args.interface)):
        parser.error("Invalid metadata or interface. Use --self-update only with --package usbeth on ARM64.")
    with args.deb.open("rb") as stream:
        package = stream.read(32 * 1024 * 1024 + 1)
    if not 0 < len(package) <= 32 * 1024 * 1024 or not package.startswith(b"!<arch>\n"):
        parser.error("Expected a Debian package no larger than 32 MiB.")
    metadata = {"package": args.package, "version": args.version,
                "architecture": args.architecture, "bytes": len(package),
                "sha256": hashlib.sha256(package).hexdigest(), "expires": int(time.time()) + 3600}
    computer = args.computer or re.sub(r"[^a-zA-Z0-9 ._-]", "-", socket.gethostname())[:32]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}", computer):
        parser.error("Computer name must be 1–32 letters, numbers, spaces, dots, underscores or dashes.")
    # Keep the signed manifest compatible with older receivers unless the
    # sender explicitly supplies a name. The fingerprint is always shown.
    if args.computer:
        metadata["computer"] = computer
    if args.self_update:
        metadata["purpose"] = "usbtools-update"
    manifest = json.dumps(metadata, sort_keys=True).encode()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "manifest.json"
        path.write_bytes(manifest)
        signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin",
                                    "-inkey", str(args.key), "-in", str(path)],
                                   check=True, stdout=subprocess.PIPE).stdout
    public = subprocess.check_output(["openssl", "pkey", "-in", str(args.key),
                                      "-pubout", "-outform", "DER"])
    if len(signature) != 64 or len(public) != 44 or not public.startswith(bytes.fromhex("302a300506032b6570032100")):
        parser.error("Use an Ed25519 signing key.")
    host_ip, device_ip = (("172.31.253.1", "172.31.253.2") if args.transport == "wired"
                          else ("172.31.254.1", "172.31.254.2"))
    files = {"/manifest.json": manifest, "/manifest.sig": signature, "/app.deb": package, "/signer.der": public}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            blob = files.get(self.path)
            if self.client_address[0] != device_ip or blob is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)

    class CableServer(ThreadingHTTPServer):
        def server_bind(self):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                   args.interface.encode() + b"\0")
            super().server_bind()

        def get_request(self):
            sock, peer = super().get_request()
            sock.settimeout(5)
            return sock, peer

    with CableServer((host_ip, 8765), Handler) as server:
        print(f"Offering {args.package} {args.version} via {args.interface}. Ctrl-C stops the offer.",
              flush=True)
        fingerprint = hashlib.sha256(public).hexdigest()
        print("Key SHA-256: " + " ".join(fingerprint[i:i+8] for i in range(0, 64, 8)), flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
