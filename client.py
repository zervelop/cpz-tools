"""Bridge from the unprivileged Gh0st page to a local socket."""
import json
import socket
import sys


def main():
    data = sys.stdin.buffer.read(4096)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(42)
        try:
            sock.connect("/run/usbeth.sock")
            sock.sendall(data + b"\n")
            with sock.makefile("rb") as stream:
                line = stream.readline(4097)
            message = json.loads(line)
        except (OSError, ValueError):
            message = {"ok": False, "error": "USB helper unavailable. Try after a reboot."}
    print(json.dumps(message), flush=True)
    return int(not message["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
