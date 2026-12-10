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
        return {"status": "USB Tools", "installer": "Cable Installer",
                "ethernet": "Ethernet", "details": "Connection"}[self.view]

    def icon(self):
        return "network"

    def about(self):
        return "Manage USB Ethernet, automatic addressing and signed cable installs."

    def start(self, cx):
        self.refresh(cx)
        self.poll(cx)

    def poll(self, cx):
        if not self.clock:
            self.clock = cx.every(4000, self.tick)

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
        if not self.id:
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
        ethernet = s.get("enabled", False)
        ready = s.get("can_toggle", False)
        installer = s.get("installer", False)
        dhcp = s.get("dhcp", False)
        dhcp_wanted = s.get("dhcp_wanted", True)
        phase = s.get("phase", "Checking…")
        if self.view == "installer":
            blocked = ("Turn on Ethernet first" if not ethernet else
                       "No trusted key" if not s.get("trusted") else "")
            search_blocked = ("Turn on Cable Installer" if not installer else
                              "Connect the cable first" if phase != "Connected" else "")
            return [
                (g.Row.link("Cable Installer", value="On" if installer else "Off",
                            icon="power", disabled=blocked),
                 None if blocked else lambda cx: self.feature(cx, "installer", "Cable Installer", installer)),
                (g.Row.link("Check for an app", icon="search", disabled=search_blocked),
                 None if search_blocked else lambda cx: self.issue(cx, "preview")),
                (g.Row.info("Last install", "", note=s.get("install_result") or "No installs this session"),
                 None),
            ]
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
            details = s.get("hint") or "Checking USB controller…"
            dhcp_note = ("Saved for when Ethernet is on" if not ethernet else
                         "Could not start. Turn off and back on to retry."
                         if dhcp_wanted and not dhcp else "")
            return [
                (g.Row.link(title, value=phase, icon="power", disabled="" if ready else details),
                 self.toggle if ready else None),
                (g.Row.link("DHCP server", value="On" if dhcp_wanted else "Off",
                            icon="settings", note=dhcp_note,
                            disabled="" if s else "Checking USB settings…"),
                 (lambda cx: self.feature(cx, "dhcp", "DHCP server", dhcp_wanted)) if s else None),
            ]
        return [
            (g.Row.link("Ethernet", value=phase, icon="network"),
             lambda cx: self.goto(cx, "ethernet")),
            (g.Row.link("Install apps", value="On" if installer else "Off", icon="download"),
             lambda cx: self.goto(cx, "installer")),
            (g.Row.link("Connection", icon="info"), lambda cx: self.goto(cx, "details")),
        ]

    def draw(self, ui):
        if self.message:
            ui.text(self.message)
        ui.list(self.list, [row for row, _ in self.rows()])

    def key(self, key, cx):
        selected = self.list.key(key)
        if selected and selected.kind == g.Action.OPEN and not self.id:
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
        if name == "installer" and (not self.link.get("enabled") or not self.link.get("trusted")):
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

        if offer.get("self_update"):
            caption = f"Version {offer['version']}. The USB link will disconnect after download."
            cx.ask(g.Dialog.confirm("Update USB Tools?", caption, yes="Update"), agreed)
        else:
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
