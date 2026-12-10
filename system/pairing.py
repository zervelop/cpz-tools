"""Identify the built-in RJ45 port and observe DHCP on an isolated direct cable."""
import json
from pathlib import Path
import re
import secrets
import socket
import time

import wired

PAIR_SERVICE = "usbtools-wired-pair.service"
PAIR_RUN = Path("/run/usbeth-wired-pair")
RESULT = PAIR_RUN / "result.json"
ERROR = Path("/run/usbeth/wired-error")
MESSAGES = {
    "hub": "Built-in USB hub not found. Check Host mode.",
    "port": "Built-in Ethernet adapter not detected on hub port 1.",
    "mac": "Built-in Ethernet adapter lacks a permanent MAC.",
    "ambiguous": "More than one built-in Ethernet interface found.",
    "busy": "Ethernet already has an address or route.",
    "namespace": "Could not start isolated Ethernet.",
    "moved": "Could not move the port into isolated Ethernet.",
    "worker": "The isolated Ethernet helper did not start.",
    "settings": "Could not configure the isolated Ethernet interface.",
    "socket": "Could not listen for Ethernet pairing requests.",
    "worker-ready": "The Ethernet helper started but did not become ready.",
    "pair-worker-exit": "Ethernet discovery stopped unexpectedly. Reopen this screen to retry.",
    "pair-link-lost": "Ethernet disconnected during discovery. Check Host mode and the cable.",
    "enrollment": "The saved Ethernet port identity could not be verified.",
}


class SetupError(ValueError):
    def __init__(self, code):
        super().__init__(MESSAGES[code])
        self.code = code


def config_for(state):
    return wired.CONFIG if wired.CONFIG.is_file() else state / "direct-ethernet.json"


def candidate():
    try:
        return json.loads(RESULT.read_text())
    except FileNotFoundError:
        return {}


def onboard(net, hub):
    """M5Stack routes RJ45 to internal hub port 1; ports 2–4 are external."""
    try:
        hub = hub.resolve(strict=True)
    except FileNotFoundError:
        raise SetupError("hub") from None
    matches = []
    for nic in net.iterdir():
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", nic.name):
            continue
        try:
            dev = (nic / "device").resolve(strict=True)
            child = hub.name + ".1"
            if (dev.parent != hub / child or not dev.name.startswith(child + ":")
                    or (nic / "type").read_text().strip() != "1"):
                continue
            dynamic = (nic / "addr_assign_type").read_text().strip() != "0"
            driver = (dev / "driver").resolve(strict=True).name
            mac = wired.mac_address((nic / "address").read_text().strip())
            data = {"usb_interface": dev.name, "driver": driver, "device_mac": mac}
            if dynamic:
                usb_id = ":".join((dev.parent / f).read_text().strip()
                                  for f in ("idVendor", "idProduct"))
                if not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", usb_id):
                    raise SetupError("mac")
                data["usb_id"] = usb_id
            matches.append((nic.name, data))
        except (OSError, ValueError):
            continue
    if len(matches) > 1:
        raise SetupError("ambiguous")
    if not matches:
        raise SetupError("port")
    return matches[0]


def same_port(saved, live):
    fields = ("usb_interface", "driver")
    if "usb_id" in saved:
        return all(saved.get(k) == live.get(k) for k in (*fields, "usb_id"))
    return "usb_id" not in live and all(saved.get(k) == live.get(k)
                                        for k in (*fields, "device_mac"))


def dhcp_peer(frame):
    # Only plain Ethernet, bounded IPv4/UDP, DHCP requests, and matching
    # Ethernet/BOOTP hardware addresses. No payload is saved.
    if len(frame) < 14 + 20 + 8 + 244 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
        return None
    offset = 14 + (frame[14] & 15) * 4
    if offset < 34 or frame[23] != 17 or frame[20] & 0x3f or frame[21]:
        return None
    if frame[offset:offset+4] != b"\x00\x44\x00\x43":
        return None
    length = int.from_bytes(frame[offset+4:offset+6], "big")
    if length < 252 or offset + length > len(frame):
        return None
    bootp = frame[offset+8:offset+length]
    if (bootp[:3] != b"\x01\x01\x06" or bootp[28:34] != frame[6:12]
            or bootp[236:240] != b"\x63\x82\x53\x63"):
        return None
    i = 240
    while i < len(bootp):
        kind = bootp[i]
        i += 1
        if kind == 0:
            continue
        if kind == 255 or i >= len(bootp):
            return None
        size = bootp[i]
        i += 1
        if i + size > len(bootp):
            return None
        if kind == 53 and size == 1 and bootp[i] in (1, 3):
            try:
                return wired.mac_address(frame[6:12].hex(":"))
            except ValueError:
                return None
        i += size
    return None


def watch(sock, identity, result, duration=35):
    peers = set()
    end = time.monotonic() + duration
    while time.monotonic() < end:
        sock.settimeout(max(.01, end - time.monotonic()))
        try:
            raw = sock.recv(1600)
        except TimeoutError:
            break
        mac = dhcp_peer(raw)
        if mac is None or mac == identity["device_mac"]:
            continue
        peers.add(mac)
        if len(peers) > 1:
            break
        end = min(end, time.monotonic() + 2.0)
    proposal = {"error": "No computer asked for an IP. Reconnect the cable and try again."}
    if len(peers) > 1:
        proposal = {"error": "More than one computer detected. Use a direct cable."}
    elif peers:
        proposal = {"config": {**identity, "peer_mac": peers.pop()}, "ticket": secrets.token_hex(16)}
    result.seek(0)
    json.dump(proposal, result)
    result.truncate()
    result.flush()
