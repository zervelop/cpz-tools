"""Signed, pull-only cable packages. The local controller supplies all paths."""
import hashlib
import http.client
import json
import re
import socket
import subprocess
import time

PORT = 8765
MAX_DEB = 32 * 1024 * 1024
MAX_MANIFEST = 4096
SELF_PACKAGE = "usbeth"
SELF_PURPOSE = "usbtools-update"
OPENSSL = "/usr/bin/openssl"


class Invalid(RuntimeError):
    pass


class NotOffered(Invalid):
    pass


class CableHTTP(http.client.HTTPConnection):
    iface = b"usbeth0\0"
    device_ip = "172.31.254.2"
    host_ip = "172.31.254.1"

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.iface)
        self.sock.bind((self.device_ip, 0))
        self.sock.connect((self.host_ip, PORT))


class DirectEthernetHTTP(CableHTTP):
    """For an onboard port enrolled into the dedicated direct-link namespace."""
    iface = b"cpz-wired\0"
    device_ip = "172.31.253.2"
    host_ip = "172.31.253.1"


def retrieve(name, path, limit, transport=CableHTTP, *, progress=None):
    deadline = time.monotonic() + 10
    conn = transport(transport.host_ip, PORT, timeout=3)
    try:
        conn.request("GET", "/" + name, headers={"Connection": "close"})
        with conn.getresponse() as response:
            if response.status == 404 and name == "signer.der":
                raise NotOffered("The host did not supply a key.")
            length = response.getheader("Content-Length", "")
            if (response.status != 200 or not re.fullmatch(r"[0-9]{1,9}", length)
                    or not 0 < int(length) <= limit or response.getheader("Transfer-Encoding")):
                raise Invalid("The host did not offer a valid cable package.")
            total = 0
            with path.open("xb") as output:
                while total < int(length):
                    if time.monotonic() >= deadline:
                        raise Invalid("Cable transfer took too long.")
                    block = response.read1(min(65536, int(length) - total))
                    if not block:
                        raise Invalid("Cable transfer ended early.")
                    output.write(block)
                    total += len(block)
                    if progress is not None:
                        progress(total)
    except (OSError, http.client.HTTPException):
        raise Invalid("Could not read an offer from the USB host.") from None
    finally:
        conn.close()


def verify(folder, key):
    if not key.is_file():
        raise Invalid("No trusted cable signing key is configured.")
    manifest, signature = folder / "manifest.json", folder / "manifest.sig"
    raw = manifest.read_bytes()
    if len(raw) > MAX_MANIFEST or signature.stat().st_size != 64:
        raise Invalid("Invalid cable manifest.")
    key_format = ["-keyform", "DER"] if key.suffix == ".der" else []
    p = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(key),
                        *key_format, "-rawin", "-in", str(manifest), "-sigfile", str(signature)],
                       capture_output=True, timeout=5, check=False)
    if p.returncode:
        raise Invalid("Cable package signature is not trusted.")
    try:
        m = json.loads(raw)
        required = {"package", "version", "architecture", "bytes", "sha256", "expires"}
        if not isinstance(m, dict) or not required <= set(m) <= required | {"purpose", "computer"}:
            raise ValueError
        if "computer" in m and (not isinstance(m["computer"], str) or
                                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}", m["computer"])):
            raise ValueError
        if m["package"] == SELF_PACKAGE:
            if m.get("purpose") != SELF_PURPOSE or m["architecture"] != "arm64":
                raise ValueError
        elif "purpose" in m or m["package"] == "usbtools":
            raise ValueError
        if (not re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,79}", m["package"])
                or not re.fullmatch(r"[0-9][A-Za-z0-9.+:~\-]{0,63}", m["version"])
                or m["architecture"] not in ("arm64", "all")
                or type(m["bytes"]) is not int or not 0 < m["bytes"] <= MAX_DEB
                or not re.fullmatch(r"[0-9a-f]{64}", m["sha256"])
                or type(m["expires"]) is not int or not time.time() < m["expires"] <= time.time() + 86400):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise Invalid("The signed offer is invalid, expired or not marked as a zervelop tools update.") from None
    return m


def offer_id(folder):
    return hashlib.sha256((folder / "manifest.json").read_bytes()).hexdigest()


def is_self_update(manifest):
    return manifest.get("package") == SELF_PACKAGE and manifest.get("purpose") == SELF_PURPOSE


def inspect_deb(folder, m):
    deb = folder / "app.deb"
    if deb.stat().st_size != m["bytes"]:
        raise Invalid("Cable package size does not match the signed offer.")
    with deb.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != m["sha256"]:
        raise Invalid("Cable package checksum does not match the signed offer.")
    p = subprocess.run(["/usr/bin/dpkg-deb", "--showformat=${Package}|${Version}|${Architecture}",
                        "--show", str(deb)], capture_output=True, timeout=5, check=False)
    expected = "|".join(m[k] for k in ("package", "version", "architecture"))
    if p.returncode or p.stdout != expected.encode():
        raise Invalid("Debian package metadata does not match the signed offer.")
    return deb
