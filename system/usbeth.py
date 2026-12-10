"""Fixed-purpose USB Ethernet controller; no arbitrary commands or paths."""
import ctypes
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import struct
import subprocess
import sys
import time

CONFIG = Path("/sys/kernel/config/usb_gadget")
GADGET = CONFIG / "zervelop-usbeth"
UDCS = Path("/sys/class/udc")
NET = Path("/sys/class/net")
HUB = Path("/sys/bus/usb/devices/1-1")
RUN = Path("/run/usbeth")
IFACE = "usbeth0"
PREFIX = "172.31.254.0/30"
DEVICE_IP = "172.31.254.2/30"
HOST_IP = "172.31.254.1/30"
IP = "/usr/sbin/ip"
SYSTEMCTL = "/usr/bin/systemctl"
DHCP = "usbeth-dhcp.service"
TABLE = "zervelop_usbeth"
CONFIG_NAME = "c.1"
FUNC = "ecm.usbeth"
LANG = "0x409"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
FIREWALL = f"""
table inet {TABLE} {{
    chain ingress {{
        type filter hook input priority -15; policy accept;
        iifname "{IFACE}" ip saddr 172.31.254.1 ip daddr 172.31.254.2 icmp type {{ echo-request, echo-reply }} accept
        iifname "{IFACE}" ip saddr {{ 0.0.0.0, 172.31.254.1 }} ip daddr {{ 255.255.255.255, 172.31.254.3, 172.31.254.2 }} udp sport 68 udp dport 67 accept
        iifname "{IFACE}" drop
    }}
    chain routes {{
        type filter hook forward priority -15; policy accept;
        iifname "{IFACE}" drop
        oifname "{IFACE}" drop
    }}
}}
"""


class Problem(RuntimeError):
    pass


def run(*args, data=None, allow=False):
    p = subprocess.run(args, input=data, stdin=None if data is not None else subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, env=ENV)
    if p.returncode and not allow:
        raise Problem("Could not configure the USB link.")
    return p


def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def put(path, value):
    path.write_text(value + "\n")


def make(path):
    path.mkdir(exist_ok=True)


def ask_ip(*args):
    p = run(IP, "-j", *args, allow=True)
    if p.returncode:
        return []
    data = json.loads(p.stdout)
    return data if isinstance(data, list) else []


def controller():
    return sorted(p.name for p in UDCS.glob("*")
                  if re.fullmatch(r"[A-Za-z0-9_.:-]+", p.name))


def owner(udc):
    for g in CONFIG.glob("*"):
        if g != GADGET and read(g / "UDC") == udc:
            return g.name
    return ""


def availability():
    # Like Gh0st Keyboard, arm the gadget whenever the device controller
    # exists. The host hub is a live status hint, not a gate on binding.
    if not CONFIG.is_dir():
        return "USB gadget support unavailable"
    names = controller()
    if not names:
        return "USB device controller unavailable"
    if len(names) != 1:
        return "USB controller is ambiguous"
    if owner(names[0]):
        return "Another USB gadget is active"
    return ""


def subnet_free():
    network = ipaddress.ip_network(PREFIX)
    routes = json.loads(run(IP, "-j", "-4", "route", "show", "table", "all").stdout)
    if not isinstance(routes, list):
        raise Problem("Could not check subnet availability.")
    for row in routes:
        dest = row.get("dst", "default")
        if dest == "default" or row.get("dev") == IFACE:
            continue
        try:
            if network.overlaps(ipaddress.ip_network(dest, strict=False)):
                return False
        except ValueError:
            continue
    return True


def macs():
    mid = read(Path("/etc/machine-id"))
    if not re.fullmatch(r"[0-9a-f]{32}", mid):
        raise Problem("Device ID is unavailable.")
    h = hashlib.sha256(("usbeth/v1/" + mid).encode()).digest()
    return [":".join(f"{b:02x}" for b in bytes([2]) + h[i:i+5]) for i in (0, 5)]


def nft(statement, allow=False):
    # Use the library, not the nftables daemon or its global boot rules.
    lib = ctypes.CDLL("libnftables.so.1")
    lib.nft_ctx_new.argtypes = [ctypes.c_uint]
    lib.nft_ctx_new.restype = ctypes.c_void_p
    for symbol in ("nft_ctx_buffer_output", "nft_ctx_buffer_error", "nft_ctx_free"):
        getattr(lib, symbol).argtypes = [ctypes.c_void_p]
    lib.nft_ctx_free.restype = None
    lib.nft_run_cmd_from_buffer.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.nft_run_cmd_from_buffer.restype = ctypes.c_int
    ctx = lib.nft_ctx_new(0)
    if not ctx:
        raise Problem("Could not allocate a USB firewall context.")
    try:
        lib.nft_ctx_buffer_output(ctx)
        lib.nft_ctx_buffer_error(ctx)
        rc = lib.nft_run_cmd_from_buffer(ctx, statement.encode())
    finally:
        lib.nft_ctx_free(ctx)
    if rc and not allow:
        raise Problem("Could not configure the USB firewall.")
    return rc == 0


def firewall_present():
    return nft(f"list table inet {TABLE}", allow=True)


def create_firewall():
    if firewall_present():
        raise Problem("A firewall table already uses the usbeth name.")
    nft(FIREWALL)
    try:
        put(RUN / "firewall-owned", "1")
    except OSError:
        nft(f"delete table inet {TABLE}", allow=True)
        raise


def build(udc):
    root = GADGET
    root.mkdir()
    for name, value in {"idVendor": "0x0525", "idProduct": "0xa4a1",
                        "bcdUSB": "0x0200", "bcdDevice": "0x0100"}.items():
        put(root / name, value)
    strings = root / "strings" / LANG
    make(strings)
    put(strings / "manufacturer", "zervelop")
    put(strings / "product", "usbeth")
    put(strings / "serialnumber", "usbeth")
    cfg = root / "configs" / CONFIG_NAME
    make(cfg)
    put(cfg / "bmAttributes", "0xc0")
    put(cfg / "MaxPower", "100")
    cstr = cfg / "strings" / LANG
    make(cstr)
    put(cstr / "configuration", "Private USB Ethernet")
    func = root / "functions" / FUNC
    make(func)
    put(func / "ifname", "usbeth%d")
    dev, host = macs()
    put(func / "dev_addr", dev)
    put(func / "host_addr", host)
    # Refuse to bind if a gadget claimed the controller while we were building.
    if owner(udc):
        raise Problem("Another USB gadget took the controller.")
    (cfg / FUNC).symlink_to(func)
    put(root / "UDC", udc)
    for _ in range(25):
        if (NET / IFACE).exists() and read(NET / IFACE / "address") == dev:
            break
        time.sleep(0.04)
    else:
        raise Problem("The usbeth interface did not appear.")
    run(IP, "-4", "address", "add", DEVICE_IP, "dev", IFACE)
    run(IP, "link", "set", "dev", IFACE, "up")


def dhcp_active():
    return run(SYSTEMCTL, "--quiet", "is-active", DHCP, allow=True).returncode == 0


def stop():
    if (RUN / "gadget-owned").exists():
        run(SYSTEMCTL, "--no-ask-password", "stop", DHCP)
    if GADGET.exists():
        if GADGET.is_symlink() or not (RUN / "gadget-owned").exists():
            raise Problem("An unknown gadget is using the usbeth name.")
        if read(GADGET / "UDC"):
            put(GADGET / "UDC", "")
            if read(GADGET / "UDC"):
                raise Problem("The USB controller is still busy.")
        cfg = GADGET / "configs" / CONFIG_NAME
        (cfg / FUNC).unlink(missing_ok=True)
        for p in (cfg/"strings"/LANG, cfg, GADGET/"functions"/FUNC, GADGET/"strings"/LANG, GADGET):
            try:
                p.rmdir()
            except FileNotFoundError:
                pass
    (RUN / "gadget-owned").unlink(missing_ok=True)
    # Do not remove the guard while the gadget might still carry traffic.
    if (RUN / "firewall-owned").exists():
        if firewall_present():
            nft(f"delete table inet {TABLE}")
        (RUN / "firewall-owned").unlink(missing_ok=True)


def start():
    if read(GADGET / "UDC"):
        raise Problem("USB Ethernet is already enabled.")
    hint = availability()
    if hint:
        raise Problem(hint + ".")
    if (NET / IFACE).exists() or GADGET.exists() or (RUN / "gadget-owned").exists():
        raise Problem("usbeth exists already. Turn it off first.")
    if not subnet_free():
        raise Problem("The USB subnet overlaps another connection.")
    create_firewall()
    try:
        put(RUN / "gadget-owned", "1")
        build(controller()[0])
        if (run(SYSTEMCTL, "--no-ask-password", "start", DHCP, allow=True).returncode
                or not dhcp_active()):
            raise Problem("Could not start DHCP for the USB cable.")
    except (OSError, Problem, IndexError, subprocess.SubprocessError):
        try:
            stop()
        except (OSError, Problem, subprocess.SubprocessError):
            raise Problem("Link setup failed. The firewall was left on; reboot to clear it.") from None
        raise


def peers(rows):
    out = []
    for row in rows:
        try:
            addr = ipaddress.IPv4Address(row.get("dst", ""))
        except ValueError:
            continue
        mac = row.get("lladdr", "")
        states = row.get("state", [])
        if isinstance(states, str):
            states = [states]
        if (str(addr) != HOST_IP.split("/")[0] or not re.fullmatch(r"[0-9a-f:]{17}", mac)
                or not states or {"FAILED", "INCOMPLETE", "NOARP"} & set(states)):
            continue
        out.append({"ip": str(addr), "mac": mac, "state": states[0].lower()})
    return out[:8]


def link_phase(state, carrier):
    # Match Gh0st Keyboard's ordering: the hub only implies Host when
    # the controller says "not attached", not while it is enumerating.
    if state == "configured":
        return "Connected" if carrier else "USB enumerated"
    if state == "suspended":
        return "Host asleep"
    if state == "not attached" and HUB.exists():
        return "Switch is in Host"
    return "Waiting for cable" if state else "USB controller unavailable"


def status():
    udc = read(GADGET / "UDC")
    if not udc:
        hint = availability()
        stale = (RUN / "gadget-owned").exists() or (RUN / "firewall-owned").exists()
        return {"enabled": False, "can_toggle": stale or not bool(hint), "stale": stale,
                "hint": "Turn off to clear stalled setup" if stale else hint,
                "phase": "Needs cleanup" if stale else "Off", "peers": [], "host_ip": HOST_IP}
    u = UDCS / udc
    dev = NET / IFACE
    state = read(u / "state")
    carrier = read(dev / "carrier") == "1"
    phase = link_phase(state, carrier)
    link = ask_ip("-4", "address", "show", "dev", IFACE)
    addresses = [f"{a['local']}/{a['prefixlen']}" for row in link for a in row.get("addr_info", [])
                 if a.get("family") == "inet" and "local" in a and "prefixlen" in a]
    count = {}
    for key in ("rx_bytes", "tx_bytes"):
        val = read(dev / "statistics" / key)
        count[key] = int(val) if val.isdecimal() else 0
    return {"enabled": True, "can_toggle": True, "phase": phase, "hint": "",
            "addresses": addresses, "speed": read(u / "current_speed"), "mac": read(dev/"address"),
            "host_ip": HOST_IP, "peers": peers(ask_ip("-4", "neigh", "show", "dev", IFACE)) if phase == "Connected" else [],
            "firewall": firewall_present(), "dhcp": dhcp_active(), **count}


def verified_user(conn):
    _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if not 1000 <= uid < 60000:
        raise Problem("A device administrator is required.")
    account = pwd.getpwuid(uid)
    if grp.getgrnam("sudo").gr_gid not in os.getgrouplist(account.pw_name, account.pw_gid):
        raise Problem("A device administrator is required.")
    return account.pw_name


def authenticate(user, password):
    if not isinstance(password, str) or not password.isprintable() or not 0 < len(password.encode()) <= 240:
        raise Problem("Enter the device password.")
    previous = RUN / "last-auth-attempt"
    if previous.exists() and time.time() - previous.stat().st_mtime < 4:
        raise Problem("Wait 4 seconds before retrying.")
    previous.touch()
    try:
        p = subprocess.run(["/usr/bin/pamtester", "usbeth", user, "authenticate", "acct_mgmt"],
                           input=(password + "\n").encode(), stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=20, env=ENV)
    except (OSError, subprocess.TimeoutExpired):
        raise Problem("Device password verification unavailable.") from None
    if p.returncode:
        raise Problem("Device password not accepted.")


def request(conn, user):
    conn.settimeout(5)
    with conn.makefile("rb") as stream:
        payload = stream.readline(4097)
    if len(payload) > 4096 or not payload.endswith(b"\n"):
        raise Problem("Invalid request.")
    obj = json.loads(payload)
    if not isinstance(obj, dict):
        raise Problem("Invalid request.")
    action = obj.get("action")
    if action == "status" and set(obj) == {"action"}:
        return status()
    if action in ("enable", "disable") and set(obj) == {"action", "password"}:
        authenticate(user, obj["password"])
        (start if action == "enable" else stop)()
        return status()
    raise Problem("Invalid request.")


def main():
    os.umask(0o077)
    if sys.argv[1:] == ["--cleanup"] and os.geteuid() == 0:
        stop()
        return 0
    if sys.argv[1:]:
        return 2
    with socket.socket(fileno=os.dup(0)) as conn:
        try:
            reply = {"ok": True, "status": request(conn, verified_user(conn))}
        except Problem as e:
            reply = {"ok": False, "error": str(e)}
        except (OSError, KeyError, ValueError, subprocess.SubprocessError):
            reply = {"ok": False, "error": "USB operation failed. Check the cable and switch."}
        try:
            conn.sendall((json.dumps(reply) + "\n").encode())
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
