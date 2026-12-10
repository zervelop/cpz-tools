"""Gh0st OS USB Ethernet controls and monitor."""
from collections import deque
import json
import secrets
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "vendor"))
import gh0st_app as g

INSTALL_PROGRESS = Path("/run/usbtools-progress/install.json")
INSTALL_ACTIONS = ("install", "wired-install")
NO_UPDATE_MESSAGES = {
    "Could not read an offer from the USB host.",
    "Could not read an offer from the Ethernet host.",
    "zervelop tools is already on this version or newer.",
}
PASSWORD_REJECTIONS = {"Device password not accepted.", "Enter the device password."}
INSTALL_STEPS = {
    "queued": (0, "Preparing…"),
    "verify": (1, "Verifying package…"),
    "dependencies": (2, "Checking dependencies…"),
    "apply": (3, "Applying package…"),
    "confirm": (4, "Checking installed version…"),
}


def installed_version():
    try:
        return (HERE / "version").read_text(encoding="ascii").strip()
    except OSError:
        # Running a source checkout in the Gh0st simulator.
        try:
            return next((line.removeprefix("Version: ").strip()
                         for line in (HERE / "control").read_text().splitlines()
                         if line.startswith("Version: ")), "")
        except OSError:
            return ""


def size(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return (str(int(n)) if unit == "B" else f"{n:.1f}") + " " + unit
        n /= 1024


class UsbEth(g.Page):
    def __init__(self):
        self.list = g.List(stopping=True)
        self.view = "status"
        self.version = installed_version()
        self.wired = False
        self.link = {}
        self.id = 0
        self.clock = 0
        self.poll_ms = 0
        self.download = 0
        self.install_password_request = None
        self.install_password_error = ""
        self.install_attempt = None
        self.install_deadline = 0
        self.install_state = {}
        self.answer = None
        self.action = ""
        self.message = ""
        self.setup_asked = False
        self.pair_asked = False
        self.pair_started = False
        self.pair_ticket = None
        self.pair_peer = None
        self.dialog_open = False
        self.seen_offers = set()
        self.chimed_offers = deque(maxlen=64)
        self.trust_offer = None
        self.remember_signer = False
        self.computers = []
        self.focus_key = None
        self.close_pending = ""
        self.mode_check = None

    def title(self):
        return {"status": "zervelop tools", "installer": self.install_title(),
                "ethernet": "USBEth", "details": "Connection details",
                "trust": self.install_title(), "trust-key": "Key fingerprint",
                "pair-review": "Pair computer?", "keys": "Approved computers", "key": "Signing key",
                "paired-ethernet": "Paired Ethernet computer"}[self.view]

    def install_title(self):
        return "Ethernet install" if self.wired else "USBEth install"

    def install_status(self):
        return self.link.get("wired", {}) if self.wired else self.link

    def install_action(self, usb, ethernet):
        return ethernet if self.wired else usb

    def mode_blocker(self, wired):
        current = self.link.get("wired", {}).get("mode")
        expected = "host" if wired else "slave"
        return "" if current == expected else f"Switch to {expected.title()} mode"

    def check_mode_before_password(self, cx, wired, authorised):
        """Refresh the switch state after the user accepts the setup prompt."""
        if self.id:
            self.dialog_open = False
            self.setup_asked = self.pair_asked = False
            return
        self.dialog_open = True
        self.mode_check = (self.view, wired, authorised)
        self.issue(cx, "status")
        if not self.id:
            self.mode_check = None
            self.dialog_open = False
            self.setup_asked = self.pair_asked = False

    def icon(self):
        return "network"

    def about(self):
        return "Manage USB Ethernet, automatic addressing and signed cable installs."

    def start(self, cx):
        self.refresh(cx)
        self.poll(cx)

    def poll(self, cx):
        interval = 350 if self.install_deadline or self.link.get("install_result") == "Installing…" else 4000
        if self.clock and self.poll_ms != interval:
            cx.cancel(self.clock)
            self.clock = 0
        if not self.clock:
            self.clock = cx.every(interval, self.tick)
            self.poll_ms = interval

    def tick(self, cx):
        if cx.in_front:
            self.refresh(cx)

    def front(self, front, cx):
        if front:
            self.poll(cx)
            self.refresh(cx)
        elif self.clock:
            cx.cancel(self.clock)
            self.clock = 0

    def commands(self, cmds):
        if self.view == "status":
            cmds.action(self.show_connection, "Connection details")

    def show_connection(self, cx, step):
        self.goto(cx, "details")

    def refresh(self, cx):
        if self.view == "installer" and self.install_password_error:
            return
        if self.install_deadline:
            self.refresh_install(cx)
            return
        if self.view == "installer" and self.install_state.get("phase") in ("done", "failed"):
            return
        if not self.dialog_open and self.view in ("status", "details", "ethernet", "installer", "paired-ethernet"):
            self.issue(cx, "status")

    def refresh_install(self, cx):
        try:
            with INSTALL_PROGRESS.open("rb") as file:
                update = json.loads(file.read(1025))
        except (OSError, ValueError):
            update = None
        if (isinstance(update, dict) and update.get("attempt") == self.install_attempt
                and update.get("phase") in (*INSTALL_STEPS, "done", "failed")):
            if update != self.install_state:
                self.install_state = update
                cx.redraw()
            if update["phase"] in ("done", "failed"):
                self.install_deadline = 0
                self.link = {}
                self.poll(cx)
                return
        if time.monotonic() >= self.install_deadline:
            self.install_deadline = 0
            self.link = {}
            self.install_state = {"phase": "failed", "result": "Could not confirm the install. Reopen the app to check its version."}
            self.poll(cx)
            cx.redraw()

    def goto(self, cx, view):
        self.view = view
        self.list = g.List(stopping=True)
        cx.redraw()

    @staticmethod
    def fingerprint(key):
        return " ".join(key[i:i+8] for i in range(0, len(key), 8))

    def show_keys(self, cx):
        self.message = ""
        self.goto(cx, "keys")
        self.issue(cx, "keys")

    def show_paired_ethernet(self, cx):
        self.message = ""
        self.goto(cx, "paired-ethernet")
        self.refresh(cx)

    def forget_paired_ethernet(self, cx):
        mac = self.link.get("wired", {}).get("paired_mac")
        if not mac or self.dialog_open:
            return

        def authorised(cx, answer):
            self.dialog_open = False
            if answer.yes and self.view == "paired-ethernet":
                self.issue(cx, "wired-forget", mac=mac, password=answer.text)

        def agreed(cx, answer):
            if answer.yes:
                cx.ask(g.Dialog.device_password(), authorised)
            else:
                self.dialog_open = False

        self.dialog_open = True
        cx.ask(g.Dialog.confirm("Forget Ethernet pairing?", mac + " will need to pair again.",
                                yes="Forget", danger=True), agreed)

    def show_key(self, cx, entry):
        self.focus_key = entry
        self.goto(cx, "key")

    def toggle_remember_signer(self, cx):
        self.remember_signer = not self.remember_signer
        cx.redraw()

    def decide_trust(self, cx, approve):
        offer = self.trust_offer
        remember = self.remember_signer
        self.trust_offer = None
        self.remember_signer = False
        if not offer:
            return
        self.goto(cx, "installer")
        if not approve:
            self.seen_offers.add(offer["offer"])
            cx.toast("Offer rejected.")
            return
        self.request_install_password(cx, offer, trust="always" if remember else "once")

    def request_install_password(self, cx, offer, **fields):
        self.seen_offers.add(offer["offer"])
        self.dialog_open = True
        action = self.install_action("install", "wired-install")
        self.install_password_request = None
        self.install_password_error = ""

        def authorised(cx, answer):
            self.dialog_open = False
            if answer.yes and self.view == "installer":
                self.install_password_request = (offer, fields)
                self.issue(cx, action, offer=offer["offer"], password=answer.text, **fields)
                if not self.id:
                    self.install_password_request = None

        cx.ask(g.Dialog.device_password(), authorised)

    def retry_install_password(self, cx):
        if self.install_password_request:
            offer, fields = self.install_password_request
            self.request_install_password(cx, offer, **fields)

    def forget_key(self, cx):
        entry = self.focus_key

        def authorised(cx, answer):
            self.dialog_open = False
            if answer.yes and self.view == "key":
                self.issue(cx, "forget-key", key=entry["key"], password=answer.text)

        def agreed(cx, answer):
            if answer.yes:
                cx.ask(g.Dialog.device_password(), authorised)
            else:
                self.dialog_open = False

        self.dialog_open = True
        cx.ask(g.Dialog.confirm("Forget this key?", "Future offers from this computer will ask again.",
                                yes="Forget", danger=True), agreed)

    def show_close_app(self):
        return (self.install_state.get("phase") == "done"
                and self.install_state.get("restart") is True)

    def rows(self):
        if self.view == "installer":
            if self.install_password_error:
                return [(g.Row.link("Try again", icon="lock"), self.retry_install_password)]
            return ([(g.Row.link("Close app", icon="power"), lambda cx: cx.quit())]
                    if self.show_close_app() else [])
        if self.view == "trust":
            return [
                (g.Row.link("Approve", icon="check"), lambda cx: self.decide_trust(cx, True)),
                (g.Row.link("Reject", icon="x", danger=True), lambda cx: self.decide_trust(cx, False)),
                (g.Row.text("Always approve from this device", icon="check" if self.remember_signer else "square"),
                 self.toggle_remember_signer),
                (g.Row.link("View fingerprint", icon="info"), lambda cx: self.goto(cx, "trust-key")),
            ]
        if self.view == "pair-review":
            return [
                (g.Row.link("Pair computer", icon="check"), self.confirm_pairing),
                (g.Row.link("Cancel", icon="minus"), self.cancel_pairing),
                (g.Row.info("Wired MAC", self.pair_peer or "—"), None),
            ]
        if self.view == "keys":
            return [(g.Row.link("Paired Ethernet computer", icon="network"), self.show_paired_ethernet)] + [
                (g.Row.link(e["name"], value=e["key"][:8], icon="lock"),
                 lambda cx, entry=e: self.show_key(cx, entry)) for e in self.computers]
        if self.view == "paired-ethernet":
            state = self.link.get("wired")
            if state is None:
                return []
            if not state.get("paired"):
                return [(g.Row.link("Pair a computer", icon="network"),
                         lambda cx: self.open_installer(cx, wired=True))]
            mac = state.get("paired_mac")
            rows = [
                (g.Row.info("Wired MAC", mac or "Unavailable"), None),
                (g.Row.info("Installer", state.get("phase", "Off")), None),
            ]
            if mac and not state.get("pairing_managed"):
                rows.append((g.Row.link("Forget pairing", icon="minus"), self.forget_paired_ethernet))
            return rows
        if self.view == "key":
            return [(g.Row.link("Forget key", icon="minus"), self.forget_key)]
        s = self.link
        ethernet = s.get("enabled", False)
        ready = s.get("can_toggle", False)
        dhcp = s.get("dhcp", False)
        dhcp_wanted = s.get("dhcp_wanted", True)
        phase = s.get("phase", "Checking…")
        if self.view == "details":
            addresses = ", ".join(s.get("addresses", []))
            peers = s.get("peers", [])
            return [
                (g.Row.info("Link", phase), None),
                (g.Row.info("Cardputer", addresses or "—"), None),
                (g.Row.info("USB peer", peers[0]["ip"] if peers else "Not detected",
                            note=peers[0]["mac"] if peers else ""), None),
                (g.Row.info("Speed", s.get("speed") or "—"), None),
                (g.Row.info("Traffic", f"↓ {size(s.get('rx_bytes', 0))}  ↑ {size(s.get('tx_bytes', 0))}"),
                 None),
                (g.Row.info("Firewall", "Active" if s.get("firewall") else "—"), None),
            ]
        if self.view == "ethernet":
            title = "Clear stalled link" if s.get("stale") else "USB Ethernet"
            mode_blocker = self.mode_blocker(False) if s and not (ethernet or s.get("stale")) else ""
            ready = ready and not mode_blocker
            details = mode_blocker or s.get("hint") or "Checking USB controller…"
            dhcp_on = bool(ethernet and dhcp)
            return [
                (g.Row.link(title, value=phase, icon="power" if ready else "", disabled="" if ready else details),
                 self.toggle if ready else None),
                (g.Row.link("DHCP server", value="On" if dhcp_on else "Off",
                            icon="settings" if s else "",
                            disabled="" if s else "Checking USB settings…"),
                 (lambda cx: self.feature(cx, "dhcp", "DHCP server", dhcp_wanted)) if s else None),
            ]
        return [
            (g.Row.link("USBEth install", icon="download"), self.open_installer),
            (g.Row.link("Ethernet install", icon="download"),
             lambda cx: self.open_installer(cx, wired=True)),
            (g.Row.link("USBEth", value=phase, icon="network"),
             lambda cx: self.goto(cx, "ethernet")),
            (g.Row.link("Approved computers", icon="monitor"), self.show_keys),
        ]

    def draw(self, ui):
        if self.view == "installer":
            self.draw_installer(ui)
            return
        if self.view == "trust" and self.trust_offer:
            offer = self.trust_offer
            name = "zervelop tools" if offer.get("self_update") else offer["package"]
            ui.text(f"Install {name} v{offer['version']}?")
        if self.view == "trust-key" and self.trust_offer:
            offer = self.trust_offer
            ui.heading(offer["computer"])
            key = offer["key"]
            for i in range(0, len(key), 16):
                ui.text(self.fingerprint(key[i:i+16]))
            return
        elif self.view == "key" and self.focus_key:
            ui.heading(self.focus_key["name"])
            fingerprint = self.fingerprint(self.focus_key["key"])
            ui.text(fingerprint[:35])
            ui.text(fingerprint[36:])
        elif self.view == "keys" and not self.computers and not self.id:
            ui.text("No approved signing keys.")
        elif self.view == "paired-ethernet":
            state = self.link.get("wired")
            if state is None:
                ui.text("Checking Ethernet pairing…")
            elif not state.get("paired"):
                ui.text("No computer is paired to RJ45.")
            elif state.get("pairing_managed"):
                ui.text("Managed by the system administrator.")
        if self.message:
            ui.text(self.message)
        ui.list(self.list, [row for row, _ in self.rows()])
        if self.view == "status" and self.version:
            area = ui.area()
            ui.draw_text(g.Face.SMALL, area.x + 6, area.y + area.h - 5,
                         f"zervelop tools v{self.version}", ui.color(g.Role.MUTED))

    def draw_installer(self, ui):
        status = self.install_status()
        result = self.link.get("install_result", "")
        if self.install_password_error:
            ui.heading(self.install_password_error)
            ui.list(self.list, [row for row, _ in self.rows()])
            return
        if self.action in INSTALL_ACTIONS and self.id:
            ui.heading("Downloading")
            ui.progress(f"{self.download}% downloaded", self.download)
            return
        if self.install_state.get("phase") in ("done", "failed"):
            complete = self.install_state["phase"] == "done"
            ui.heading("Installed" if complete else "Install not confirmed")
            if complete:
                ui.progress("Complete", 100)
            else:
                ui.text(self.install_state.get("result", ""))
            if self.show_close_app():
                ui.note("Reopen zervelop tools to finish.")
                ui.list(self.list, [row for row, _ in self.rows()])
            return
        if self.install_deadline or result == "Installing…":
            phase = self.install_state.get("phase") or self.link.get("install_phase")
            step, label = INSTALL_STEPS.get(phase, INSTALL_STEPS["queued"])
            ui.heading("Installing")
            ui.progress(label, step * 20)
            return

        icon, detail = "network", ""
        if not self.link:
            icon, label = "settings", "Setting up..."
        elif self.mode_blocker(self.wired):
            icon, label = "info", self.mode_blocker(self.wired)
        elif self.wired and status.get("usb_active"):
            icon, label = "info", "Turn off USBEth first"
        elif self.wired and not status.get("paired"):
            if self.pair_started and status.get("pair_error"):
                icon, label = "info", "Pairing failed"
                detail = status["pair_error"]
            elif status.get("pairing"):
                label = "Looking for computer…"
            elif self.pair_started:
                icon, label = "info", "Pairing stopped"
                detail = "Reopen this screen to retry."
            else:
                label = "Pair Ethernet"
        elif not status.get("installer"):
            icon, label = "settings", "Setting up..."
        elif status.get("phase") != "Connected":
            label = "Connect Ethernet cable" if self.wired else "Connect USB-C (right)"
        else:
            icon, label = "refresh-cw", "Waiting..."
        # The helper keeps a historical install result after reopening the
        # app. Only the current attempt may show completion information.
        detail = detail or self.message
        if detail:
            ui.heading(label)
            ui.text(detail)
        elif icon in ("settings", "refresh-cw"):
            self.draw_splash(ui, icon, label)
        else:
            ui.message(icon, label)

    @staticmethod
    def draw_splash(ui, icon, label):
        # Preserve Gh0st's centred icon, then draw its caption separately:
        # the stock message widget always uses muted body text.
        area = ui.area()
        ui.message(icon, "")
        face = g.Face.TITLE
        x = area.x + (area.w - ui.measure(face, label)) // 2
        ui.draw_text(face, x, area.y + area.h // 2 + 27, label, 0xFFFF)

    def open_installer(self, cx, wired=False):
        self.wired = wired
        self.setup_asked = self.pair_asked = self.pair_started = False
        self.install_state = {}
        self.install_password_request = None
        self.install_password_error = ""
        self.pair_ticket = None
        self.seen_offers.clear()
        self.message = ""
        self.goto(cx, "installer")
        self.refresh(cx)

    def advance_installer(self, cx):
        if self.view != "installer" or self.dialog_open or not cx.in_front:
            return
        status = self.install_status()
        if not self.link or self.link.get("install_result") == "Installing…":
            return
        if self.mode_blocker(self.wired) or (self.wired and status.get("usb_active")):
            return
        if self.wired and not status.get("paired"):
            self.advance_pairing(cx, status)
            return
        if status.get("installer"):
            if status.get("phase") == "Connected":
                self.issue(cx, self.install_action("preview", "wired-preview"))
            return
        if self.setup_asked:
            return
        if not self.wired and not status.get("enabled") and not status.get("can_toggle"):
            self.message = status.get("hint") or "USB Ethernet is unavailable."
            return
        self.setup_asked = self.dialog_open = True

        def authorised(cx, answer):
            self.dialog_open = False
            if answer.yes and self.view == "installer":
                self.issue(cx, self.install_action("installer-prepare", "wired-prepare"), password=answer.text)
            else:
                self.back(cx)

        def agreed(cx, answer):
            if answer.yes:
                self.check_mode_before_password(cx, self.wired, authorised)
            else:
                self.dialog_open = False
                self.back(cx)

        explanation = ("Turn on USB Ethernet and Cable Installer?" if not status.get("enabled") else
                       "Allow signed app offers from the USB host?")
        if self.wired:
            explanation = "Use the paired Ethernet port? This opens a private link in Host mode."
        cx.ask(g.Dialog.confirm(self.install_title(), explanation, yes="Enable"), agreed)

    def advance_pairing(self, cx, status):
        # The backend diagnostic survives restarts of the app. Only block
        # the attempt started on this screen; a new Find clears old errors.
        if self.pair_started and status.get("pair_error"):
            return
        ticket = status.get("pair_ticket")
        if ticket and ticket != self.pair_ticket:
            self.pair_ticket = ticket
            self.pair_peer = status["peer"]
            self.message = ""
            self.goto(cx, "pair-review")
            return
        if status.get("pairing") or self.pair_asked:
            return
        self.pair_asked = True
        self.dialog_open = True

        def authorised(cx, answer):
            self.dialog_open = False
            if answer.yes and self.view == "installer":
                self.issue(cx, "wired-pair-start", password=answer.text)
            else:
                self.back(cx)

        def agreed(cx, answer):
            if answer.yes:
                self.check_mode_before_password(cx, True, authorised)
            else:
                self.dialog_open = False
                self.back(cx)

        cx.ask(g.Dialog.confirm("Find wired computer?", "Use a direct cable.", yes="Find", no="Cancel"), agreed)

    def cancel_pairing(self, cx):
        self.goto(cx, "installer")
        self.back(cx)

    def confirm_pairing(self, cx):
        ticket = self.pair_ticket
        self.dialog_open = True

        def authorised(cx, answer):
            self.dialog_open = False
            if answer.yes and self.view == "pair-review":
                self.goto(cx, "installer")
                self.issue(cx, "wired-pair-confirm", ticket=ticket, password=answer.text)

        self.check_mode_before_password(cx, True, authorised)

    def key(self, key, cx):
        if self.view == "trust-key" or (self.view == "installer" and not (self.show_close_app() or self.install_password_error)):
            return
        selected = self.list.key(key)
        if selected and selected.kind == g.Action.OPEN and not self.id:
            choices = self.rows()
            if 0 <= selected.index < len(choices) and choices[selected.index][1]:
                choices[selected.index][1](cx)

    def back(self, cx):
        if self.view == "trust-key":
            self.goto(cx, "trust")
            return False
        if self.view == "pair-review":
            self.cancel_pairing(cx)
            return False
        if self.view == "trust":
            self.decide_trust(cx, False)
            return False
        if self.view in ("key", "paired-ethernet"):
            self.message = ""
            self.goto(cx, "keys")
            return False
        if self.view == "installer":
            self.install_password_request = None
            self.install_password_error = ""
            if self.install_deadline or (self.id and self.action in INSTALL_ACTIONS):
                cx.toast("Installation is in progress.")
                return False
            if self.install_state.get("phase") in ("done", "failed"):
                # Old transport state may describe the cable before the helper restarted.
                self.link = {}
                self.install_state = {}
                self.goto(cx, "status")
                self.refresh(cx)
                return False
            if (self.install_status().get("installer") or self.install_status().get("pairing") or self.pair_started or
                    (self.id and self.action in ("installer-prepare", "wired-prepare", "wired-pair-start", "wired-pair-confirm"))):
                self.close_pending = self.install_action("installer-cancel", "wired-cancel")
            self.message = ""
            self.goto(cx, "status")
            if self.close_pending and not self.id:
                op, self.close_pending = self.close_pending, ""
                self.issue(cx, op)
        elif self.view != "status":
            self.goto(cx, "status")
        return False

    def toggle(self, cx):
        on = self.link.get("enabled") or self.link.get("stale")
        if not self.link.get("can_toggle"):
            return
        if not on and (blocked := self.mode_blocker(False)):
            cx.toast(blocked)
            return
        action = "disable" if on else "enable"

        def checked(cx, answer):
            self.dialog_open = False
            if answer.yes:
                self.issue(cx, action, password=answer.text)

        def agreed(cx, answer):
            if answer.yes:
                if on:
                    cx.ask(g.Dialog.device_password(), checked)
                else:
                    self.check_mode_before_password(cx, False, checked)
            else:
                self.dialog_open = False

        phrase = "Disconnect the USB network link?" if on else "Start the private USB cable link?"
        self.dialog_open = True
        cx.ask(g.Dialog.confirm("USB Ethernet", phrase, yes="Continue"), agreed)

    def feature(self, cx, name, label, on):
        action = name + ("-off" if on else "-on")

        def authorised(cx, answer):
            if answer.yes:
                self.issue(cx, action, password=answer.text)

        def agreed(cx, answer):
            if answer.yes:
                cx.ask(g.Dialog.device_password(), authorised)

        cx.ask(g.Dialog.confirm("zervelop tools", ("Turn off " if on else "Turn on ") + label + "?",
                                yes="Continue"), agreed)

    def approve_offer(self, cx, offer):
        if (self.view != "installer" or not cx.in_front or self.dialog_open
                or offer["offer"] in self.seen_offers):
            return
        if offer["offer"] not in self.chimed_offers:
            self.chimed_offers.append(offer["offer"])
            cx.sound(g.Sound.NOTICE)
        if offer.get("saved_key") is True:
            self.request_install_password(cx, offer)
        else:
            self.trust_offer = offer
            self.remember_signer = False
            self.message = ""
            self.goto(cx, "trust")

    def issue(self, cx, op, **fields):
        if self.id:
            return
        self.action = op
        self.answer = None
        if op in INSTALL_ACTIONS:
            self.download = 0
            self.install_attempt = secrets.token_hex(16)
            fields["attempt"] = self.install_attempt
            self.install_state = {}
        self.id = cx.spawn_with_input(["/usr/bin/python3", str(HERE / "client.py")],
                                      json.dumps(dict(action=op, **fields)).encode())
        if not self.id:
            self.message = "Could not start USB helper."
            cx.redraw()

    def job(self, job, event, cx):
        if job != self.id:
            return
        if event.kind == g.JobEvent.LINE:
            try:
                reply = json.loads(event.line)
            except ValueError:
                return
            if not isinstance(reply, dict):
                return
            percent = reply.get("download")
            if self.action in INSTALL_ACTIONS and type(percent) is int and self.download <= percent <= 100:
                self.download = percent
                cx.redraw()
            elif "ok" in reply:
                self.answer = reply
        elif event.kind == g.JobEvent.DONE:
            self.id = 0
            answer = self.answer or {}
            action = self.action
            ok = answer.get("ok") and event.code == 0
            error = answer.get("error", "")
            retry_password = (not ok and action in INSTALL_ACTIONS and self.view == "installer"
                              and bool(self.install_password_request) and error in PASSWORD_REJECTIONS)
            if action in INSTALL_ACTIONS and not retry_password:
                self.install_password_request = None
            if retry_password:
                self.install_password_error = ("Incorrect device password" if error == "Device password not accepted."
                                               else "Enter the device password")
                self.list = g.List(stopping=True)
            elif ok:
                result = answer["status"]
                if action in ("preview", "wired-preview"):
                    self.message = ""
                    self.approve_offer(cx, result["preview"])
                elif action in ("keys", "forget-key"):
                    self.computers = result["keys"]
                    self.message = ""
                    if action == "forget-key" and self.view == "key":
                        self.goto(cx, "keys")
                else:
                    self.link = result
                    if action == "wired-pair-start":
                        self.pair_started = True
                    if action != "status":
                        self.message = ""
                    if action in INSTALL_ACTIONS and self.install_attempt:
                        self.install_deadline = time.monotonic() + 160
                        if cx.in_front:
                            self.refresh_install(cx)
                    if cx.in_front:
                        self.poll(cx)
                    if action == "wired-forget":
                        cx.toast("Ethernet pairing forgotten.")
                    if action == "status" and self.view not in ("installer", "paired-ethernet"):
                        self.message = ""
            elif action in ("preview", "wired-preview"):
                error = answer.get("error", "")
                # A missing offer or an already-installed self-update is idle.
                self.message = "" if error in NO_UPDATE_MESSAGES else error
            else:
                self.message = error or "USB operation failed."
                if action in ("installer-prepare", "wired-prepare", "wired-pair-start", "wired-pair-confirm"):
                    if error in ("Switch to Host mode first.", "Switch to Slave mode first.", "Turn off USBEth first."):
                        self.setup_asked = self.pair_asked = False
                        self.pair_ticket = None
                        self.message = ""
                        if cx.in_front:
                            cx.toast(error)
                if error in PASSWORD_REJECTIONS and cx.in_front:
                    cx.toast(self.message)
            if action == "status" and self.mode_check:
                view, wired, authorised = self.mode_check
                self.mode_check = None
                blocked = self.mode_blocker(wired)
                if ok and wired and self.link.get("wired", {}).get("usb_active"):
                    blocked = blocked or "Turn off USBEth first"
                if ok and not blocked and self.view == view and cx.in_front:
                    cx.ask(g.Dialog.device_password(), authorised)
                else:
                    self.dialog_open = False
                    self.setup_asked = self.pair_asked = False
                    if self.view == "pair-review" and blocked:
                        self.pair_ticket = None
                        self.goto(cx, "installer")
                    if blocked and cx.in_front:
                        self.message = ""
                        cx.toast(blocked)
                cx.redraw()
                if not self.close_pending:
                    return
            if self.close_pending:
                op, self.close_pending = self.close_pending, ""
                self.issue(cx, op)
            elif ok and (action in ("status", "installer-prepare", "wired-prepare", "wired-pair-start", "wired-pair-confirm") or "trust-" in action):
                self.advance_installer(cx)
            cx.redraw()


if __name__ == "__main__":
    raise SystemExit(g.run(UsbEth(), app_id="usbtools"))
