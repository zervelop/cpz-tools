"""Fixed-address, paired-peer DHCP and private relay client."""
import re
import socket
from pathlib import Path

from cable import DirectEthernetHTTP as transport, Invalid, NotOffered

CONFIG = Path("/etc/usbtools/direct-ethernet.json")
RELAY = Path("/run/usbeth-wired/relay.sock")
SERVICE = "usbtools-wired.service"


def mac_address(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise ValueError("Expected a hardware address.")
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
        raise ValueError("Expected a unicast hardware address.")
    return value.lower()


def dhcp_config(peer_mac, interface=None):
    mac = mac_address(peer_mac)
    if interface is None:
        interface = transport.iface.rstrip(b"\0").decode("ascii")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface):
        raise ValueError("Invalid Ethernet interface name.")
    return f"""port=0
interface={interface}
except-interface=lo
bind-interfaces
dhcp-range={transport.device_ip},static,255.255.255.252,1h
dhcp-host={mac},id:*,{transport.host_ip}
dhcp-ignore=tag:!known
dhcp-lease-max=1
leasefile-ro
no-ping
dhcp-option=option:router
dhcp-option=option:dns-server
dhcp-option=12
user=nobody
"""


def phase():
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(.35)
            sock.connect(str(RELAY))
            sock.sendall(b"status\n")
            with sock.makefile("rb") as stream:
                return {b"connected\n": "Connected", b"waiting\n": "Waiting"}.get(stream.readline(24), "Off")
    except OSError:
        return "Off"


def retrieve(name, path, limit, *, progress=None):
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(15)
            sock.connect(str(RELAY))
            sock.sendall(name.encode("ascii") + b"\n")
            with sock.makefile("rb") as data:
                header = data.readline(16)
                if header == b"missing\n" and name == "signer.der":
                    raise NotOffered("The host did not supply a key.")
                if header in (b"", b"unavailable\n"):
                    raise Invalid("Could not read an offer from the Ethernet host.")
                if not re.fullmatch(rb"[0-9]{1,9}\n", header) or not 0 < int(header) <= limit:
                    raise Invalid("The host did not offer a valid cable package.")
                remaining = int(header)
                with path.open("xb") as output:
                    while remaining:
                        block = data.read1(min(remaining, 65536))
                        if not block:
                            raise Invalid("Ethernet transfer ended early.")
                        output.write(block)
                        remaining -= len(block)
                        if progress is not None:
                            progress(int(header) - remaining)
    except OSError:
        raise Invalid("Could not read an offer from the Ethernet host.") from None
