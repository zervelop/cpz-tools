"""Fixed-purpose USB Ethernet controller; no arbitrary commands or paths."""
import ctypes
import fcntl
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
import shutil
import tempfile

# -I omits the script directory; only load our installed companion module.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cable
import keys
import pairing
import wired

CONFIG = Path("/sys/kernel/config/usb_gadget")
GADGET = CONFIG / "zervelop-usbeth"
UDCS = Path("/sys/class/udc")
NET = Path("/sys/class/net")
HUB = Path("/sys/bus/usb/devices/1-1")
RUN = Path("/run/usbeth")
PUBLIC_PROGRESS = Path("/run/usbtools-progress/install.json")
STATE = Path("/var/lib/usbeth")
IFACE = "usbeth0"
PREFIX = "172.31.254.0/30"
DEVICE_IP = "172.31.254.2/30"
HOST_IP = "172.31.254.1/30"
IP = "/usr/sbin/ip"
SYSTEMCTL = "/usr/bin/systemctl"
DHCP = "usbeth-dhcp.service"
INSTALL = "usbtools-install.service"
KEY = Path("/etc/usbtools/trusted.pem")
TABLE = "zervelop_usbeth"
CONFIG_NAME = "c.1"
FUNC = "ecm.usbeth"
LANG = "0x409"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
FIREWALL = f"""
table inet {TABLE} {{
    chain leases {{
    }}
    chain installs {{
    }}
    chain ingress {{
        type filter hook input priority -15; policy accept;
        iifname "{IFACE}" ip saddr 172.31.254.1 ip daddr 172.31.254.2 icmp type {{ echo-request, echo-reply }} accept
        iifname "{IFACE}" jump leases
        iifname "{IFACE}" jump installs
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


def run(*args, data=None, allow=False, timeout=5):
    p = subprocess.run(args, input=data, stdin=None if data is not None else subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, env=ENV)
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


def usb_role():
    # The controller may remain bound while the switch changes. Prefer
    # live enumeration, then the built-in hub, not the gadget's UDC file.
    names = controller()
    if len(names) != 1:
        return "unknown"
    state = read(UDCS / names[0] / "state")
    if state in {"attached", "powered", "default", "addressed", "configured", "suspended"}:
        return "slave"
    if HUB.exists():
        return "host"
    if state == "not attached":
        return "slave"
    return "unknown"


def require_setup_mode(action):
    if action not in ("enable", "installer-prepare", "wired-prepare", "wired-pair-start", "wired-pair-confirm"):
        return
    expected = "host" if action.startswith("wired-") else "slave"
    if usb_role() != expected:
        raise Problem(f"Switch to {expected.title()} mode first.")
    if expected == "host" and read(GADGET / "UDC"):
        raise Problem("Turn off USBEth first.")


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


def require_link():
    if not read(GADGET / "UDC") or not (RUN / "firewall-owned").exists() or not firewall_present():
        raise Problem("Turn on USB Ethernet first.")


def dhcp_rule(on):
    command = f"flush chain inet {TABLE} leases"
    if on:
        command += (f"\nadd rule inet {TABLE} leases ip saddr {{ 0.0.0.0, 172.31.254.1 }} "
                    "ip daddr { 255.255.255.255, 172.31.254.3, 172.31.254.2 } "
                    "udp sport 68 udp dport 67 accept")
    nft(command)


def dhcp_toggle(on):
    require_link()
    if not on:
        run(SYSTEMCTL, "--no-ask-password", "stop", DHCP)
        dhcp_rule(False)
        return
    dhcp_rule(True)
    try:
        if (run(SYSTEMCTL, "--no-ask-password", "start", DHCP, allow=True).returncode
                or not dhcp_active()):
            raise Problem("Could not start DHCP for the USB cable.")
    except (OSError, Problem, subprocess.SubprocessError):
        dhcp_rule(False)
        raise


def dhcp_wanted():
    return read(STATE / "dhcp") != "off"


def dhcp_preference(on):
    # This is a local administrator preference, not a boot-time daemon switch.
    with tempfile.TemporaryDirectory(dir=STATE) as tmp:
        pending = Path(tmp) / "dhcp"
        put(pending, "on" if on else "off")
        if read(GADGET / "UDC"):
            dhcp_toggle(on)
        pending.replace(STATE / "dhcp")


def installer_toggle(on):
    require_link()
    marker = RUN / "installer"
    if on == marker.exists():
        return
    command = f"flush chain inet {TABLE} installs"
    if on:
        command += (f"\nadd rule inet {TABLE} installs ip saddr 172.31.254.1 "
                    f"ip daddr 172.31.254.2 tcp sport {cable.PORT} ct state established accept")
        put(marker, "1")
        try:
            nft(command)
        except (OSError, Problem):
            marker.unlink(missing_ok=True)
            raise
    else:
        nft(command)
        marker.unlink()


def prepare_installer():
    keys.clear_once(RUN, False)
    started = not read(GADGET / "UDC")
    if started:
        start()
    try:
        installer_toggle(True)
    except (OSError, Problem, subprocess.SubprocessError):
        if started:
            stop()
        raise


def cancel_installer():
    keys.clear_once(RUN, False)
    # A verified local admin can close the temporary network permission.
    # Leave Ethernet (and its DHCP preference) unchanged.
    if read(GADGET / "UDC") and (RUN / "installer").exists():
        installer_toggle(False)


def require_installer():
    require_link()
    if not (RUN / "installer").exists():
        raise Problem("Turn on Cable Installer first.")
    if read(NET / IFACE / "carrier") != "1":
        raise Problem("Connect the USB Ethernet cable first.")


def start_wired_service(unit, default):
    pairing.ERROR.unlink(missing_ok=True)
    p = run(SYSTEMCTL, "--no-ask-password", "start", unit, timeout=10, allow=True)
    if p.returncode:
        if b"not found" in p.stderr.lower():
            raise Problem("The Ethernet service is missing. Reinstall the update.")
        raise Problem(pairing.MESSAGES.get(read(pairing.ERROR), default))


def prepare_wired():
    keys.clear_once(RUN, True)
    if usb_role() != "host":
        raise Problem("Switch the Cardputer to Host mode to use its Ethernet port.")
    if not pairing.config_for(STATE).is_file():
        raise Problem("The Ethernet port and host must be paired first.")
    if read(GADGET / "UDC"):
        raise Problem("Turn off USB Ethernet and switch the Cardputer to Host mode.")
    start_wired_service(wired.SERVICE, "Ethernet service did not start.")


def prepare_pair():
    if usb_role() != "host" or read(GADGET / "UDC"):
        raise Problem("Switch to Host mode and turn off USB Ethernet first.")
    if pairing.config_for(STATE).is_file() or wired.phase() != "Off":
        raise Problem("The Ethernet port is already paired or in use.")
    try:
        pairing.onboard(NET, HUB)
    except pairing.SetupError as e:
        raise Problem(str(e)) from None
    start_wired_service(pairing.PAIR_SERVICE, "Pairing service did not start.")


def finish_pair(ticket):
    if not isinstance(ticket, str) or not re.fullmatch(r"[a-f0-9]{32}", ticket):
        raise Problem("Invalid pairing. Try again.")
    proposal = pairing.candidate()
    if proposal.get("ticket") != ticket or pairing.config_for(STATE).exists():
        raise Problem("The pairing request changed or expired. Try again.")
    if usb_role() != "host" or read(GADGET / "UDC"):
        raise Problem("Switch to Host mode and turn off USB Ethernet first.")
    config = proposal["config"]
    try:
        _, local = pairing.onboard(NET, HUB)
    except (OSError, ValueError):
        raise Problem("The built-in Ethernet port is unavailable.") from None
    if not pairing.same_port(config, local):
        raise Problem("The Ethernet port changed. Try pairing again.")
    run(SYSTEMCTL, "--no-ask-password", "stop", pairing.PAIR_SERVICE)
    keys.save(pairing.config_for(STATE), config)


def stop_wired():
    keys.clear_once(RUN, True)
    p = run(SYSTEMCTL, "--no-ask-password", "stop", pairing.PAIR_SERVICE, wired.SERVICE, allow=True)
    if p.returncode:
        raise Problem("Could not stop the Ethernet session.")
    pairing.ERROR.unlink(missing_ok=True)


def paired_computer(config):
    try:
        with config.open("rb") as file:
            raw = file.read(2049)
        if len(raw) <= 2048:
            saved = json.loads(raw)
            if isinstance(saved, dict):
                return wired.mac_address(saved.get("peer_mac"))
    except (OSError, ValueError):
        pass
    return None


def forget_wired(mac):
    config = pairing.config_for(STATE)
    if config != STATE / "direct-ethernet.json":
        raise Problem("This pairing is managed by the system administrator.")
    if not isinstance(mac, str) or paired_computer(config) != mac:
        raise Problem("The paired computer changed. Check the current entry.")
    if (RUN / "install-ready").exists():
        raise Problem("Wait for the installation to finish before unpairing.")
    stop_wired()
    config.unlink()


def transport_for(use_wired):
    if use_wired:
        if wired.phase() != "Connected":
            raise Problem("Connect the Ethernet cable first.")
        return wired.retrieve
    require_installer()
    return cable.retrieve


def approvals():
    return keys.Approvals(STATE, RUN, KEY)


def preview(use_wired=False):
    retrieve = transport_for(use_wired)
    with tempfile.TemporaryDirectory(dir=RUN) as tmp:
        m, fingerprint, label, token = keys.read_offer(Path(tmp), retrieve, KEY)
        book = approvals()
        known = book.approved()
        allowed = fingerprint in known or book.allowed_once(token, use_wired)
        check_installed_version(m)
        return {"package": m["package"], "version": m["version"],
                "self_update": cable.is_self_update(m), "offer": token,
                "key": fingerprint, "computer": known.get(fingerprint, label),
                "approved": allowed, "saved_key": fingerprint in known}


def approve_signer(offer, use_wired, remember):
    retrieve = transport_for(use_wired)
    with tempfile.TemporaryDirectory(dir=RUN) as tmp:
        m, fingerprint, label, token = keys.read_offer(Path(tmp), retrieve, KEY)
        if token != offer:
            raise Problem("The offer or signing key changed. Check the fingerprint again.")
        check_installed_version(m)
        book = approvals()
        if remember:
            book.remember(fingerprint, label)
        else:
            book.grant_once(token, use_wired, m["expires"])


def queue_install(offer, use_wired=False, progress=None, trust=None, attempt=None):
    retrieve = transport_for(use_wired)
    if not isinstance(offer, str) or not keys.KEY_ID.fullmatch(offer):
        raise Problem("Invalid offer. Preview the package again.")
    stage = RUN / "install-ready"
    unit = run(SYSTEMCTL, "show", "--property=ActiveState", "--value", INSTALL)
    if stage.exists() or unit.stdout.strip() not in (b"inactive", b"failed"):
        raise Problem("A cable install is already queued.")
    with tempfile.TemporaryDirectory(dir=RUN) as tmp:
        folder = Path(tmp)
        m, fingerprint, label, token = keys.read_offer(folder, retrieve, KEY)
        if token != offer:
            raise Problem("The offer or signing key changed. Preview the package again.")
        book = approvals()
        once = fingerprint not in book.approved()
        if once and trust not in ("once", "always") and not book.allowed_once(token, use_wired):
            raise Problem("Approve this computer's key before installing.")
        check_installed_version(m)
        if progress is None:
            retrieve("app.deb", folder / "app.deb", m["bytes"])
        else:
            report = download_reporter(m["bytes"], progress)
            report(0)
            retrieve("app.deb", folder / "app.deb", m["bytes"], progress=report)
        # Signed length and hash validation still gate all installation.
        cable.inspect_deb(folder, m)
        if once and trust == "always":
            book.remember(fingerprint, label)
        if once:
            book.clear(use_wired)
        put(folder / "approved-offer", token)
        if attempt:
            put(folder / "progress-id", attempt)
        put(folder / "progress", "queued")
        (RUN / "install-result").unlink(missing_ok=True)
        folder.rename(stage)
        try:
            run(SYSTEMCTL, "--no-ask-password", "--no-block", "start", INSTALL)
        except (OSError, Problem, subprocess.SubprocessError):
            shutil.rmtree(stage)
            raise


def download_reporter(expected, emit):
    last, last_time = -1, 0.0

    def report(received):
        nonlocal last, last_time
        percent = min(100, received * 100 // expected)
        now = time.monotonic()
        if percent > last and (percent in (0, 100) or now - last_time >= .15):
            last, last_time = percent, now
            emit({"download": percent})

    return report


def publish_progress(attempt, phase, **details):
    if not re.fullmatch(r"[a-f0-9]{32}", attempt):
        return
    # The only public file is a bounded status record, not the staged package,
    # credentials or approval state. Replace atomically for concurrent reads.
    if not PUBLIC_PROGRESS.parent.is_dir():
        return
    pending = PUBLIC_PROGRESS.with_suffix(".new")
    try:
        put(pending, json.dumps({"attempt": attempt, "phase": phase, **details}))
        pending.chmod(0o644)
        pending.replace(PUBLIC_PROGRESS)
    except OSError:
        pending.unlink(missing_ok=True)


def install_phase(stage, phase, attempt=""):
    pending = stage / "progress.new"
    put(pending, phase)
    pending.replace(stage / "progress")
    publish_progress(attempt, phase)


def check_installed_version(m):
    package, version = m["package"], m["version"]
    current = run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}|${Version}",
                  package, allow=True)
    installed, _, installed_version = current.stdout.decode().partition("|")
    if current.returncode == 0 and installed == "installed":
        operator = "le" if cable.is_self_update(m) else "lt"
        comparison = run("/usr/bin/dpkg", "--compare-versions", version, operator,
                         installed_version, allow=True).returncode
        if comparison != 1:
            raise Problem("zervelop tools is already on this version or newer." if cable.is_self_update(m)
                          else "Newer version already installed.")
    elif cable.is_self_update(m):
        raise Problem("zervelop tools is not installed cleanly. Reinstall it locally first.")


def install_staged():
    stage = RUN / "install-ready"
    if not stage.is_dir():
        return 1
    result, rc = "Install failed. See the zervelop tools installer journal.", 1
    offer = read(stage / "approved-offer")
    attempt = read(stage / "progress-id")
    restart = False
    try:
        install_phase(stage, "verify", attempt)
        m = cable.verify(stage, stage / "signer.der")
        if offer != keys.token_for(stage):
            raise Problem("The staged package no longer matches the approved offer.")
        deb = cable.inspect_deb(stage, m)
        package, version = m["package"], m["version"]
        check_installed_version(m)
        install_phase(stage, "dependencies", attempt)
        simulate = subprocess.run(["/usr/bin/apt-get", "--simulate", "--no-remove",
                                   "install", str(deb)], capture_output=True, text=True,
                                  timeout=20, env=ENV)
        for line in simulate.stdout.splitlines():
            if line.startswith(("Inst ", "Conf ", "Remv ", "Purg ")):
                if line.split()[0] in ("Remv", "Purg") or line.split()[1].split(":")[0] != package:
                    raise Problem("Install dependencies separately using Gh0st first.")
        if simulate.returncode:
            raise Problem("Install dependencies separately using Gh0st first.")
        install_phase(stage, "apply", attempt)
        subprocess.run(["/usr/bin/dpkg", "--install", str(deb)], check=True,
                       timeout=105, env={**ENV, "DEBIAN_FRONTEND": "noninteractive"})
        install_phase(stage, "confirm", attempt)
        installed = subprocess.run(["/usr/bin/dpkg-query", "-W",
                                    "-f=${db:Status-Status}|${Version}", package],
                                   capture_output=True, text=True, check=True, env=ENV)
        if installed.stdout == f"installed|{version}":
            label = "zervelop tools" if cable.is_self_update(m) else package
            result, rc = f"Installed {label} {version}.", 0
            restart = cable.is_self_update(m)
    except (Problem, cable.Invalid) as e:
        result = str(e)
    except (OSError, subprocess.SubprocessError) as e:
        print(str(e), file=sys.stderr)
    finally:
        put(RUN / "install-result", result)
        shutil.rmtree(stage)
        publish_progress(attempt, "failed" if rc else "done", result=result, restart=restart)
    return rc


def stop():
    keys.clear_once(RUN, False)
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
    (RUN / "installer").unlink(missing_ok=True)
    # Do not remove the guard while the gadget might still carry traffic.
    if (RUN / "firewall-owned").exists():
        if firewall_present():
            nft(f"delete table inet {TABLE}")
        (RUN / "firewall-owned").unlink(missing_ok=True)


def start():
    if wired.phase() != "Off":
        raise Problem("Close the direct Ethernet installer before starting USB Ethernet.")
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
    except (OSError, Problem, IndexError, subprocess.SubprocessError):
        try:
            stop()
        except (OSError, Problem, subprocess.SubprocessError):
            raise Problem("Link setup failed. The firewall was left on; reboot to clear it.") from None
        raise

    if dhcp_wanted():
        try:
            dhcp_toggle(True)
        except (OSError, Problem, subprocess.SubprocessError) as e:
            # Keep the isolated Ethernet link available for static addressing.
            print(f"USB DHCP could not start: {e}", file=sys.stderr)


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


def pairing_failure():
    code = read(pairing.ERROR)
    if code in {"pair-worker-exit", "pair-link-lost"}:
        return pairing.MESSAGES[code]
    return None


def status():
    wired_phase = wired.phase()
    udc = read(GADGET / "UDC")
    proposal = pairing.candidate()
    stage = RUN / "install-ready"
    config = pairing.config_for(STATE)
    paired = config.is_file()
    extras = {"wired": {"paired": paired, "phase": wired_phase,
                         "paired_mac": paired_computer(config) if paired else None,
                         "pairing_managed": paired and config != STATE / "direct-ethernet.json",
                         "pairing": (pairing.PAIR_RUN / "active").is_file(),
                         "installer": wired_phase != "Off", "mode": usb_role(),
                         "usb_active": bool(udc),
                         "peer": proposal.get("config", {}).get("peer_mac"),
                         "pair_ticket": proposal.get("ticket"),
                         "pair_error": proposal.get("error") or pairing_failure()}, "install_phase": read(stage / "progress"),
              "install_result": ("Installing…" if stage.exists()
                                  else read(RUN / "install-result")),
              "installer": (RUN / "installer").exists(),
              "dhcp_wanted": dhcp_wanted()}
    if not udc:
        hint = availability()
        stale = (RUN / "gadget-owned").exists() or (RUN / "firewall-owned").exists()
        return {"enabled": False, "can_toggle": stale or not bool(hint), "stale": stale,
                "hint": "Turn off to clear stalled setup" if stale else hint,
                "phase": "Needs cleanup" if stale else "Off", "peers": [], "host_ip": HOST_IP, **extras}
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
            "firewall": firewall_present(), "dhcp": dhcp_active(), **count, **extras}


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


def request(conn, user, progress=None):
    conn.settimeout(5)
    with conn.makefile("rb") as stream:
        payload = stream.readline(4097)
    if len(payload) > 4096 or not payload.endswith(b"\n"):
        raise Problem("Invalid request.")
    obj = json.loads(payload)
    if not isinstance(obj, dict):
        raise Problem("Invalid request.")
    action = obj.get("action")
    if action == "keys" and set(obj) == {"action"}:
        return {"keys": approvals().entries()}
    if action == "forget-key" and set(obj) == {"action", "key", "password"}:
        authenticate(user, obj["password"])
        approvals().forget(obj["key"])
        return {"keys": approvals().entries()}
    if action in ("trust-once", "trust-always", "wired-trust-once", "wired-trust-always") and set(obj) == {"action", "offer", "password"}:
        authenticate(user, obj["password"])
        approve_signer(obj["offer"], action.startswith("wired-"), action.endswith("-always"))
        return status()
    if action == "status" and set(obj) == {"action"}:
        return status()
    if action in ("preview", "wired-preview") and set(obj) == {"action"}:
        return {"preview": preview(use_wired=action == "wired-preview")}
    if action == "wired-cancel" and set(obj) == {"action"}:
        stop_wired()
        return status()
    if action == "installer-cancel" and set(obj) == {"action"}:
        cancel_installer()
        return status()
    if action == "wired-forget" and set(obj) == {"action", "mac", "password"}:
        authenticate(user, obj["password"])
        forget_wired(obj["mac"])
        return status()
    if action == "wired-pair-confirm" and set(obj) == {"action", "ticket", "password"}:
        require_setup_mode(action)
        authenticate(user, obj["password"])
        require_setup_mode(action)
        finish_pair(obj["ticket"])
        return status()
    changes = {"wired-pair-start": prepare_pair, "wired-prepare": prepare_wired, "enable": start, "disable": stop, "installer-prepare": prepare_installer,
               "dhcp-on": lambda: dhcp_preference(True), "dhcp-off": lambda: dhcp_preference(False),
               "installer-on": lambda: installer_toggle(True), "installer-off": lambda: installer_toggle(False)}
    if isinstance(action, str) and action in changes and set(obj) == {"action", "password"}:
        require_setup_mode(action)
        authenticate(user, obj["password"])
        require_setup_mode(action)
        changes[action]()
        return status()
    if action in ("install", "wired-install"):
        fields = {"action", "password", "offer"}
        if (fields <= set(obj) <= fields | {"progress", "trust", "attempt"}
                and ("progress" not in obj or obj["progress"] is True)
                and ("trust" not in obj or obj["trust"] in ("once", "always"))
                and ("attempt" not in obj or (isinstance(obj["attempt"], str)
                     and re.fullmatch(r"[a-f0-9]{32}", obj["attempt"])))):
            authenticate(user, obj["password"])
            opts = {"progress": progress} if obj.get("progress") else {}
            for field in ("trust", "attempt"):
                if field in obj:
                    opts[field] = obj[field]
            queue_install(obj["offer"], use_wired=action == "wired-install", **opts)
            return status()
    raise Problem("Invalid request.")


def main():
    os.umask(0o077)
    if sys.argv[1:] == ["--install-staged"] and os.geteuid() == 0:
        # The upgrade preinst stops the socket and its handlers. Wait for
        # the accepting handler to finish sending its acknowledgement.
        with (RUN / "request-lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
        return install_staged()
    if sys.argv[1:] == ["--cleanup"] and os.geteuid() == 0:
        stop()
        return 0
    if sys.argv[1:]:
        return 2
    with (RUN / "request-lock").open("a") as lock, socket.socket(fileno=os.dup(0)) as conn:
        fcntl.flock(lock, fcntl.LOCK_EX)
        def emit(frame):
            try:
                conn.sendall((json.dumps(frame) + "\n").encode())
            except OSError:
                # Progress is advisory; losing the UI must not interrupt an approved install.
                pass

        try:
            reply = {"ok": True, "status": request(conn, verified_user(conn), emit)}
        except (Problem, cable.Invalid) as e:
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
