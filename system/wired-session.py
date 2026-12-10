"""Supervisor and private-network relay for one enrolled Cardputer RJ45 port."""
import grp
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cable
import keys
import pairing
import wired

CONFIG = pairing.config_for(Path("/var/lib/usbeth"))
RUN = Path("/run/usbeth-wired")
NET = Path("/sys/class/net")
USB = Path("/sys/bus/usb/devices")
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = {"PATH": PATH, "LC_ALL": "C"}


def command(binary, *args):
    return subprocess.check_output([binary, *args], env=ENV, timeout=3)


def link(*args):
    return json.loads(command("ip", "-j", *args))


def enrollment():
    with CONFIG.open("rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Unsafe Ethernet enrollment file.")
        config = json.loads(file.read(2049))
    required = {"usb_interface", "driver", "device_mac", "peer_mac"}
    if not isinstance(config, dict) or set(config) not in (required, required | {"usb_id"}):
        raise ValueError("Invalid Ethernet enrollment.")
    if "usb_id" in config and not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", config["usb_id"]):
        raise ValueError("Invalid Ethernet chipset ID.")
    if not re.fullmatch(r"1-1\.[0-9]+:[0-9]+\.[0-9]+", config["usb_interface"]):
        raise ValueError("Enrollment must identify a port on the built-in USB hub.")
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", config["driver"]):
        raise ValueError("Invalid Ethernet driver name.")
    for key in ("device_mac", "peer_mac"):
        config[key] = wired.mac_address(config[key])
    if "usb_id" not in config and config["peer_mac"] == config["device_mac"]:
        raise ValueError("The paired port must have a different MAC.")
    return config


def find_port(config):
    if "usb_id" in config:
        iface, live = pairing.onboard(NET, USB / "1-1")
        if not pairing.same_port(config, live):
            raise pairing.SetupError("enrollment")
        return iface
    usb = (USB / config["usb_interface"]).resolve(strict=True)
    matches = []
    for nic in NET.iterdir():
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", nic.name):
            continue
        if (nic / "device").resolve() != usb:
            continue
        if ((usb / "driver").resolve().name == config["driver"]
                and (nic / "type").read_text().strip() == "1"
                and (nic / "address").read_text().strip() == config["device_mac"]
                and (nic / "addr_assign_type").read_text().strip() == "0"):
            matches.append(nic.name)
    if len(matches) != 1:
        raise ValueError("The enrolled Ethernet port is unavailable.")
    return matches[0]


def assert_idle(iface):
    row, = link("addr", "show", "dev", iface)
    if row.get("master") or any(
            not ipaddress.ip_address(a["local"]).is_link_local
            for a in row.get("addr_info", [])):
        raise pairing.SetupError("busy")
    for family in ("-4", "-6"):
        rows = link(family, "route", "show", "table", "all", "dev", iface)
        if any(not r.get("dst", "").startswith(("fe80:", "ff00:")) for r in rows):
            raise pairing.SetupError("busy")


def serve(client, iface, transport, dhcp):
    client.settimeout(2)
    with client.makefile("rb") as request:
        name = request.readline(32)
    if name == b"status\n":
        flags = link("link", "show", "dev", iface)[0]["flags"]
        client.sendall(b"connected\n" if "LOWER_UP" in flags else b"waiting\n")
        return
    limits = {b"manifest.json\n": cable.MAX_MANIFEST, b"manifest.sig\n": 64,
              b"app.deb\n": cable.MAX_DEB, b"signer.der\n": keys.DER_SIZE}
    if name not in limits or dhcp.poll() is not None:
        return
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "download"
        try:
            cable.retrieve(name.strip().decode("ascii"), target, limits[name], transport)
        except cable.NotOffered:
            client.sendall(b"missing\n")
            return
        except cable.Invalid as exc:
            # No remote data or raw errors are passed to the local client.
            client.sendall(b"unavailable\n" if "Could not read" in str(exc) else b"invalid\n")
            return
        with target.open("rb") as stream:
            client.sendall(f"{target.stat().st_size}\n".encode("ascii"))
            remaining = target.stat().st_size
            while remaining:
                block = stream.read(min(remaining, 65536))
                client.sendall(block)
                remaining -= len(block)


def worker():
    iface, peer = sys.stdin.readline().strip().split()
    transport = type("WiredPort", (cable.DirectEthernetHTTP,), {"iface": iface.encode() + b"\0"})
    command("sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv4.ip_forward=0")
    command("ip", "addr", "add", transport.device_ip + "/30", "dev", iface)
    command("ip", "link", "set", "dev", iface, "up")
    command("ip", "neigh", "replace", transport.host_ip, "lladdr", peer,
            "nud", "permanent", "dev", iface)
    (RUN / "dnsmasq.conf").write_text(wired.dhcp_config(peer, iface))
    nobody = pwd.getpwnam("nobody")
    dhcp = subprocess.Popen(["dnsmasq", "--keep-in-foreground", "--conf-file=" + str(RUN / "dnsmasq.conf"),
                             "--group=" + grp.getgrgid(nobody.pw_gid).gr_name,
                             "--pid-file=" + str(RUN / "dnsmasq.pid")], env=ENV)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(RUN / "relay.sock"))
            server.listen(2)
            server.settimeout(1)
            # Only the root control helper can reach the already-bound socket.
            os.setgroups([])
            os.setgid(nobody.pw_gid)
            os.setuid(nobody.pw_uid)
            time.sleep(.15)
            if dhcp.poll() is not None:
                raise RuntimeError("DHCP failed to start.")
            print("ready", flush=True)
            was_connected = False
            while dhcp.poll() is None:
                flags = link("link", "show", "dev", iface)[0]["flags"]
                if "LOWER_UP" in flags:
                    was_connected = True
                elif was_connected:
                    break
                try:
                    client, _ = server.accept()
                except TimeoutError:
                    continue
                with client:
                    try:
                        serve(client, iface, transport, dhcp)
                    except (OSError, subprocess.SubprocessError):
                        pass
    finally:
        if dhcp.poll() is None:
            dhcp.terminate()
            dhcp.wait(timeout=3)


def pair_worker():
    iface, identity = json.loads(sys.stdin.readline())
    try:
        command("sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv4.ip_forward=0")
    except (OSError, subprocess.SubprocessError):
        print("settings", flush=True)
        raise
    # A port moved into a new namespace is down. Binding AF_PACKET
    # before raising it leaves a pending ENETDOWN on the socket.
    try:
        command("ip", "link", "set", "dev", iface, "up")
    except (OSError, subprocess.SubprocessError):
        print("settings", flush=True)
        raise
    nobody = pwd.getpwnam("nobody")
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sock:
        try:
            sock.bind((iface, 0x0800))
        except OSError:
            print("socket", flush=True)
            raise
        with (pairing.PAIR_RUN / "pending").open("w+") as report:
            os.setgroups([])
            os.setgid(nobody.pw_gid)
            os.setuid(nobody.pw_uid)
            print("ready", flush=True)
            try:
                pairing.watch(sock, identity, report)
            except OSError:
                print("pair-link-lost", flush=True)
                raise


def supervise(pair=False):
    hub = USB / "1-1"
    if pair:
        iface, config = pairing.onboard(NET, hub)
    else:
        config = enrollment()
        iface = find_port(config)
    assert_idle(iface)
    # Close the session if the controlling unit stops, including after upgrades.
    child = subprocess.Popen(["unshare", "--net", sys.executable, "-I", __file__, "--pair-worker" if pair else "--worker"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env=ENV, text=True)
    try:
        deadline = time.monotonic() + 2
        net = os.readlink("/proc/self/ns/net")
        while os.readlink(f"/proc/{child.pid}/ns/net") == net:
            if time.monotonic() > deadline:
                raise pairing.SetupError("namespace")
            time.sleep(.02)
        if (pairing.onboard(NET, hub) != (iface, config) if pair else find_port(config) != iface):
            raise ValueError("The enrolled Ethernet port changed during setup.")
        assert_idle(iface)
        try:
            command("ip", "link", "set", "dev", iface, "netns", str(child.pid))
        except (OSError, subprocess.SubprocessError):
            raise pairing.SetupError("moved") from None
        child.stdin.write((json.dumps([iface, config]) if pair else iface + " " + config["peer_mac"]) + "\n")
        child.stdin.close()
        if not select.select([child.stdout], [], [], 4)[0]:
            raise pairing.SetupError("worker-ready")
        ready = child.stdout.readline().strip()
        if ready != "ready":
            raise pairing.SetupError(ready if ready in {"settings", "socket"} else "worker")
        if pair:
            (pairing.PAIR_RUN / "active").touch()
        notify_socket = os.environ.get("NOTIFY_SOCKET")
        if notify_socket:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notification:
                notification.connect("\0" + notify_socket[1:] if notify_socket.startswith("@") else notify_socket)
                notification.sendall(b"READY=1")
        code = child.wait()
        if pair:
            if code:
                reason = child.stdout.read().strip()
                raise pairing.SetupError("pair-link-lost" if reason == "pair-link-lost" else "pair-worker-exit")
            (pairing.PAIR_RUN / "pending").replace(pairing.RESULT)
            # Keep the root-owned result available until confirmation or expiry.
            time.sleep(60)
        return code
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=3)


def drive_service(pair):
    try:
        return supervise(pair)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        code = error.code if isinstance(error, pairing.SetupError) else ("worker" if pair else "enrollment")
        try:
            (pairing.ERROR.parent / "wired-error.new").write_text(code)
            (pairing.ERROR.parent / "wired-error.new").replace(pairing.ERROR)
        except OSError:
            pass
        raise


if __name__ == "__main__":
    os.umask(0o077)
    def shutdown(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, shutdown)
    if sys.argv[1:] == ["--worker"]:
        worker()
    elif sys.argv[1:] == ["--pair-worker"]:
        pair_worker()
    elif sys.argv[1:] == ["--pair"]:
        raise SystemExit(drive_service(pair=True))
    elif not sys.argv[1:]:
        raise SystemExit(drive_service(pair=False))
    else:
        raise SystemExit(2)
