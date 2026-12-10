"""Exercise view construction with the actual Gh0st SDK row API."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("usbtools_app", Path(__file__).resolve().parents[1] / "app.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


class Views(unittest.TestCase):
    def setUp(self):
        with patch.object(app.g, "List", return_value=object()):
            self.page = app.UsbEth()

    def test_home_is_a_short_summary_even_when_connected(self):
        for status in ({}, {"enabled": True, "dhcp": True, "phase": "Connected",
                            "can_toggle": True, "installer": True, "install_result": "Installed."}):
            self.page.link = status
            items = self.page.rows()
            self.assertEqual([row._label for row, _ in items],
                             ["Ethernet", "Install apps"])
            self.assertEqual(items[0][0]._value, status.get("phase", "Checking…"))
            self.assertTrue(items[0][1])

    def test_ethernet_page_groups_switch_and_dhcp(self):
        self.page.view = "ethernet"
        self.page.link = {"enabled": False, "can_toggle": True}
        rows = self.page.rows()
        self.assertEqual([row._label for row, _ in rows], ["USB Ethernet", "DHCP server"])
        self.assertEqual(rows[1][0]._value, "Off")
        self.assertEqual(rows[1][0]._note, "Auto-start on")
        self.assertTrue(rows[1][1])
        self.page.link["dhcp_wanted"] = False
        self.assertEqual(self.page.rows()[1][0]._value, "Off")
        self.assertEqual(self.page.rows()[1][0]._note, "Auto-start off")
        self.page.link.update(enabled=True, dhcp=True, dhcp_wanted=True)
        self.assertEqual(self.page.rows()[1][0]._value, "On")
        self.page.link.update(enabled=False)
        self.assertEqual(self.page.rows()[1][0]._value, "Off")

    def test_refresh_is_automatic_without_a_button(self):
        from unittest.mock import Mock
        cx = Mock(in_front=True)
        with patch.object(self.page, "refresh") as refresh:
            self.page.poll(cx)
            self.page.tick(cx)
            refresh.assert_called_once_with(cx)
            cx.every.assert_called_once_with(4000, self.page.tick)
        commands = Mock()
        self.page.commands(commands)
        commands.action.assert_called_once_with(self.page.show_connection, "Connection")

    def test_hidden_menu_connection_opens_diagnostics(self):
        from unittest.mock import Mock
        cx = Mock()
        with patch.object(app.g, "List", return_value=object()):
            self.page.show_connection(cx, None)
        self.assertEqual(self.page.view, "details")
        cx.redraw.assert_called_once()

    def test_offer_action_only_available_on_a_connected_and_enabled_installer(self):
        self.page.view = "installer"
        for installer, phase, expected in (
            (False, "Connected", False), (True, "Waiting for cable", False), (True, "Connected", True)
        ):
            self.page.link = {"enabled": True, "installer": installer, "trusted": True, "phase": phase}
            rows = self.page.rows()
            self.assertEqual(bool(rows[1][1]), expected)
            self.assertEqual(rows[2][0]._note, "No installs this session")

    def test_diagnostics_are_on_the_connection_page(self):
        self.page.view = "details"
        self.page.link = {"phase": "Connected", "peers": [{"ip": "172.31.254.1", "mac": "02:11:22:33:44:55"}],
                          "addresses": ["172.31.254.2/30"], "firewall": True, "rx_bytes": 1024}
        values = {row._label: row._value for row, _ in self.page.rows()}
        self.assertEqual(values["USB peer"], "172.31.254.1")
        self.assertEqual(values["Cardputer"], "172.31.254.2/30")
        self.assertEqual(values["Firewall"], "Active")


if __name__ == "__main__":
    unittest.main()
