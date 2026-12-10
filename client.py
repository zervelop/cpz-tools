"""Bridge from the unprivileged Gh0st page to a local socket."""
import json
import socket
import sys


def main():
    data = sys.stdin.buffer.read(4096)
    try:
        request = json.loads(data)
        if isinstance(request, dict) and request.get("action") in ("install", "wired-install"):
            data = json.dumps({**request, "progress": True}).encode()
    except ValueError:
        pass
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(55)
        try:
            sock.connect("/run/usbeth.sock")
            sock.sendall(data + b"\n")
            with sock.makefile("rb") as stream:
                while True:
                    message = json.loads(stream.readline(4097))
                    if not isinstance(message, dict):
                        raise ValueError("Invalid helper reply.")
                    if set(message) != {"download"}:
                        break
                    if type(message["download"]) is int and 0 <= message["download"] <= 100:
                        print(json.dumps(message), flush=True)
        except (OSError, ValueError):
            message = {"ok": False, "error": "USB helper unavailable. Try after a reboot."}
    print(json.dumps(message), flush=True)
    return int(not message["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
