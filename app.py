"""Gh0st OS USB Ethernet controls and monitor."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "vendor"))
import gh0st_app as g


def size(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return (str(int(n)) if unit == "B" else f"{n:.1f}") + " " + unit
        n /= 1024


class UsbEth(g.Page):
    def __init__(self):
        self.list = g.List(stopping=True)
        self.view = "status"
        self.link = {}
        self.id = 0
        self.clock = 0
        self.answer = None
        self.action = ""
        self.message = ""

    def title(self):
        return {"status":"USB Tools", "peers":"USB peers", "guide":"Cable setup",
                "details":"Link details"}[self.view]

    def icon(self):
        return "network"

    def about(self):
        return "Private USB-C cable link with automatic IPv4 for one host. Use Slave mode. No SSH, sharing or forwarding is enabled."

    def start(self, cx):
        self.refresh(cx)
        self.poll(cx)

    def poll(self, cx):
        if not self.clock:
            self.clock = cx.every(4000, self.tick)

    def tick(self, cx):
        if cx.in_front and self.view != "guide":
            self.refresh(cx)

    def front(self, front, cx):
        if front:
            self.poll(cx)
            self.refresh(cx)
        elif self.clock:
            cx.cancel(self.clock)
            self.clock = 0

    def commands(self, cmds):
        if not self.id and self.view != "guide":
            cmds.action(self.refresh_key, "Refresh", keys="r", chip=(7,"rotate-cw","Refresh"))

    def refresh_key(self, cx, step):
        self.refresh(cx)

    def refresh(self, cx):
        self.issue(cx, "status")

    def goto(self, cx, view):
        self.view = view
        self.list = g.List(stopping=True)
        cx.redraw()

    def rows(self):
        s = self.link
        if self.view == "peers":
            return [(g.Row.info(p["ip"], p["state"], note=p["mac"]), None)
                    for p in s.get("peers", [])] or [
                    (g.Row.info("No peers seen", "", note="Ping from the host first."), None)]
        if self.view == "details":
            return [(g.Row.info("Interface", "usbeth0"), None),
                    (g.Row.info("USB speed", s.get("speed") or "—"), None),
                    (g.Row.info("Device MAC", s.get("mac") or "—"), None),
                    (g.Row.info("RX", size(s.get("rx_bytes", 0))), None),
                    (g.Row.info("TX", size(s.get("tx_bytes", 0))), None),
                    (g.Row.info("Firewall", "Active" if s.get("firewall") else "—"), None),
                    (g.Row.info("DHCP", "Active" if s.get("dhcp") else
                                "Unavailable" if s.get("enabled") else "Off"), None)]
        can = s.get("can_toggle", False)
        toggled = s.get("enabled", False)
        cleanup = s.get("stale", False)
        disabled = "" if can else (s.get("hint") or "Waiting for USB helper")
        return [(g.Row.link(("Clear stalled link" if cleanup else
                            "Turn off USB Ethernet" if toggled else "Turn on USB Ethernet"),
                            icon="power", disabled=disabled), self.toggle if can else None),
                (g.Row.info("Link", s.get("phase", "Checking…"), note=s.get("hint", "")), None),
                (g.Row.info("Cardputer IP", ", ".join(s.get("addresses", [])) or "—"), None),
                (g.Row.link("DHCP server", value="On" if s.get("dhcp") else "Off",
                            disabled="" if toggled else "Enable Ethernet first."),
                 lambda cx: self.feature(cx, "dhcp", "DHCP server", s.get("dhcp"))),
                (g.Row.link("Cable Installer", value="On" if s.get("installer") else "Off",
                            disabled=("Enable Ethernet first." if not toggled else
                                      "No trusted key" if not s.get("trusted") else "")),
                 lambda cx: self.feature(cx, "installer", "Cable Installer", s.get("installer"))),
                (g.Row.link("Check for offered app",
                            disabled="" if s.get("installer") else "Enable Cable Installer first."),
                 lambda cx: self.issue(cx, "preview")),
                *(([(g.Row.info("Install", s["install_result"]), None)] if s.get("install_result") else [])),
                (g.Row.link("USB peers", value=str(len(s.get("peers", []))), icon="network"),
                 lambda cx: self.goto(cx, "peers")),
                (g.Row.link("Link details", icon="info"), lambda cx: self.goto(cx, "details")),
                (g.Row.link("Cable setup", icon="settings"), lambda cx: self.goto(cx, "guide"))]

    def draw(self, ui):
        if self.view == "guide":
            ui.text("Eject any USB drive first.")
            ui.text("Set Slave; use right USB-C.")
            ui.text("Enable DHCP for auto host IP.")
            ui.text("Otherwise: 172.31.254.1/30.")
            ui.text("Cardputer: 172.31.254.2")
            ui.text("No gateway or DNS.")
            return
        if self.message:
            ui.text(self.message)
        ui.list(self.list, [row for row, _ in self.rows()])

    def key(self, key, cx):
        selected = self.list.key(key)
        if selected and selected.kind == g.Action.OPEN and self.view != "guide" and not self.id:
            choices = self.rows()
            if 0 <= selected.index < len(choices) and choices[selected.index][1]:
                choices[selected.index][1](cx)

    def back(self, cx):
        if self.view != "status":
            self.goto(cx, "status")
        return False

    def toggle(self, cx):
        on = self.link.get("enabled") or self.link.get("stale")
        if not self.link.get("can_toggle"):
            return
        action = "disable" if on else "enable"

        def checked(cx, answer):
            if answer.yes:
                self.issue(cx, action, password=answer.text)

        def agreed(cx, answer):
            if answer.yes:
                cx.ask(g.Dialog.device_password(), checked)

        phrase = "Disconnect the USB network link?" if on else "Start the private USB cable link?"
        cx.ask(g.Dialog.confirm("USB Ethernet", phrase, yes="Continue"), agreed)

    def feature(self, cx, name, label, on):
        if not self.link.get("enabled") or (name == "installer" and not self.link.get("trusted")):
            return
        action = name + ("-off" if on else "-on")

        def authorised(cx, answer):
            if answer.yes:
                self.issue(cx, action, password=answer.text)

        def agreed(cx, answer):
            if answer.yes:
                cx.ask(g.Dialog.device_password(), authorised)

        cx.ask(g.Dialog.confirm("USB Tools", ("Turn off " if on else "Turn on ") + label + "?",
                                yes="Continue"), agreed)

    def approve_offer(self, cx, offer):
        def authorised(cx, answer):
            if answer.yes:
                self.issue(cx, "install", offer=offer["offer"], password=answer.text)

        def agreed(cx, answer):
            if answer.yes:
                cx.ask(g.Dialog.device_password(), authorised)

        caption = f"{offer['package']} {offer['version']}"
        cx.ask(g.Dialog.confirm("Install signed app?", caption, yes="Install"), agreed)

    def issue(self, cx, op, **fields):
        if self.id:
            return
        self.action = op
        self.answer = None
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
                self.answer = json.loads(event.line)
            except ValueError:
                pass
        elif event.kind == g.JobEvent.DONE:
            self.id = 0
            answer = self.answer or {}
            if answer.get("ok") and event.code == 0:
                result = answer["status"]
                self.message = ""
                if self.action == "preview":
                    self.approve_offer(cx, result["preview"])
                else:
                    self.link = result
                    if self.action == "install":
                        cx.toast(self.link.get("install_result") or "Install queued.")
            elif self.action == "status" and not self.link:
                self.message = answer.get("error", "USB status unavailable.")
            else:
                self.message = answer.get("error", "Could not change the USB link.")
            cx.redraw()


if __name__ == "__main__":
    raise SystemExit(g.run(UsbEth(), app_id="usbtools"))
