"""Exercise view construction with the actual Gh0st SDK row API."""
import importlib.util
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("usbtools_app", Path(__file__).resolve().parents[1] / "app.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


class Views(unittest.TestCase):
    def setUp(self):
        with patch.object(app.g, "List", return_value=object()):
            self.page = app.UsbEth()

    def test_download_progress_does_not_replace_the_final_reply(self):
        page = self.page
        page.action, page.id = "wired-install", 123
        cx, ui = Mock(in_front=True), Mock()
        line = app.g.JobEvent.LINE
        page.job(123, Mock(kind=line, line='{"download":37}'), cx)
        page.job(123, Mock(kind=line, line='{"download":24}'), cx)
        page.draw_installer(ui)
        ui.progress.assert_called_once_with("37% downloaded", 37)
        self.assertIsNone(page.answer)
        page.job(123, Mock(kind=line, line='{"ok":true,"status":{"install_result":"Installing…","install_phase":"dependencies"}}'), cx)
        page.job(123, Mock(kind=app.g.JobEvent.DONE, code=0), cx)
        ui.reset_mock()
        page.draw_installer(ui)
        ui.progress.assert_called_once_with("Checking dependencies…", 40)
        self.assertEqual(page.id, 0)

    def test_forget_wired_entry_uses_confirmed_mac_and_device_password(self):
        self.page.view = "keys"
        self.assertEqual(self.page.rows()[0][0]._label, "Paired Ethernet computer")
        self.page.view = "paired-ethernet"
        mac = "02:00:00:00:00:03"
        self.page.link = {"wired": {"paired": True, "paired_mac": mac, "phase": "Off"}}
        cx = Mock(in_front=True)
        with patch.object(self.page, "issue") as issue:
            self.assertEqual(self.page.rows()[0][0]._value, mac)
            self.page.rows()[-1][1](cx)
            cx.ask.call_args.args[1](cx, Mock(yes=True))
            issue.assert_not_called()
            cx.ask.call_args.args[1](cx, Mock(yes=True, text="fixture"))
            issue.assert_called_once_with(cx, "wired-forget", mac=mac, password="fixture")
        self.page.link["wired"]["pairing_managed"] = True
        self.assertEqual(len(self.page.rows()), 2)
        self.page.link["wired"] = {"paired": False}
        self.assertEqual(self.page.rows()[0][0]._label, "Pair a computer")

    def test_install_progress_survives_missing_helper_and_only_offers_close_for_current_attempt(self):
        page = self.page
        page.view, page.install_attempt, page.install_deadline = "installer", "5" * 32, float("inf")
        cx, ui = Mock(in_front=True), Mock()
        with tempfile.TemporaryDirectory() as folder:
            progress = Path(folder) / "install.json"
            with patch.object(app, "INSTALL_PROGRESS", progress), patch.object(page, "issue") as issue:
                def record(phase, attempt=None, **kw):
                    progress.write_text(json.dumps({"attempt": attempt or page.install_attempt,
                                                    "phase": phase, **kw}))
                    page.refresh(cx)

                page.refresh(cx)
                record("done", "a" * 32, restart=True)
                cx.ask.assert_not_called()
                record("dependencies")
                record("apply")
                page.draw_installer(ui)
                ui.progress.assert_called_once_with("Applying package…", 60)
                record("confirm")
                cx.ask.assert_not_called()
                record("done", restart=True, result="Installed zervelop tools 1.0.0.")
                issue.assert_not_called()
                cx.ask.assert_not_called()
                cx.quit.assert_not_called()
                ui.reset_mock()
                page.draw_installer(ui)
                ui.progress.assert_called_once_with("Complete", 100)
                self.assertEqual(ui.list.call_args.args[1][0]._label, "Close app")
                page.list = Mock()
                page.list.key.return_value = Mock(kind=app.g.Action.OPEN, index=0)
                page.key(Mock(), cx)
                cx.quit.assert_called_once()

    def test_failed_install_never_prompts_to_restart(self):
        self.page.view, self.page.install_attempt, self.page.install_deadline = "installer", "5" * 32, float("inf")
        cx = Mock(in_front=True)
        with tempfile.TemporaryDirectory() as folder:
            progress = Path(folder) / "install.json"
            progress.write_text(json.dumps({"attempt": "5" * 32, "phase": "failed",
                                            "result": "Install failed.", "restart": False}))
            with patch.object(app, "INSTALL_PROGRESS", progress):
                self.page.refresh(cx)
                cx.ask.assert_not_called()
                self.assertEqual(self.page.install_state["phase"], "failed")
                self.assertEqual(self.page.rows(), [])
                cx.quit.assert_not_called()

    def test_only_actionable_rows_have_icons(self):
        self.page.computers = [{"name": "Pi4", "key": "a" * 64}]
        for state in ({}, {"enabled": True, "can_toggle": True,
                           "wired": {"paired": True, "paired_mac": "02:00:00:00:00:03"}},
                      {"can_toggle": False, "wired": {"paired": False}}):
            self.page.link = state
            for view in ("status", "ethernet", "keys", "paired-ethernet", "key", "details", "trust", "pair-review"):
                self.page.view = view
                for row, action in self.page.rows():
                    self.assertEqual(bool(row._icon), bool(action), (view, row._label))

    def test_main_footer_shows_the_packaged_version_at_the_bottom(self):
        self.page.version = "3.2.1"
        ui = Mock()
        ui.area.return_value = app.g.Rect(2, 18, 316, 130)
        self.page.draw(ui)
        ui.draw_text.assert_called_once_with(app.g.Face.SMALL, 8, 143,
                                             "zervelop tools v3.2.1", ui.color.return_value)
        self.assertLess(next(i for i, call in enumerate(ui.mock_calls) if call[0] == "list"),
                        next(i for i, call in enumerate(ui.mock_calls) if call[0] == "draw_text"))
        ui.reset_mock()
        self.page.view = "details"
        self.page.draw(ui)
        ui.draw_text.assert_not_called()

    def test_app_title_and_launcher_label(self):
        self.assertEqual(self.page.title(), "zervelop tools")
        desktop = Path(app.__file__).with_name("usbtools.desktop").read_text()
        self.assertIn("Name=zervelop", desktop.splitlines())
        self.assertIn("Exec=/usr/share/APPLaunch/bin/usbtools", desktop.splitlines())

    def test_home_is_a_short_summary_even_when_connected(self):
        for status in ({}, {"enabled": True, "dhcp": True, "phase": "Connected",
                            "can_toggle": True, "installer": True, "install_result": "Installed."}):
            self.page.link = status
            items = self.page.rows()
            self.assertEqual([row._label for row, _ in items],
                             ["USBEth install", "Ethernet install", "USBEth", "Approved computers"])
            self.assertEqual(items[2][0]._value, status.get("phase", "Checking…"))
            self.assertEqual(items[3][0]._icon, "monitor")
            self.assertTrue(items[0][1])

    def test_ethernet_page_groups_switch_and_dhcp(self):
        self.page.view = "ethernet"
        self.page.link = {"enabled": False, "can_toggle": True}
        rows = self.page.rows()
        self.assertEqual([row._label for row, _ in rows], ["USB Ethernet", "DHCP server"])
        self.assertEqual(rows[1][0]._value, "Off")
        self.assertFalse(rows[1][0]._note)
        self.assertTrue(rows[1][1])
        self.page.link["dhcp_wanted"] = False
        self.assertEqual(self.page.rows()[1][0]._value, "Off")
        self.assertFalse(self.page.rows()[1][0]._note)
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
        commands.action.assert_called_once_with(self.page.show_connection, "Connection details")

    def test_hidden_menu_connection_opens_diagnostics(self):
        from unittest.mock import Mock
        cx = Mock()
        with patch.object(app.g, "List", return_value=object()):
            self.page.show_connection(cx, None)
        self.assertEqual(self.page.view, "details")
        cx.redraw.assert_called_once()

    @staticmethod
    def splash_ui():
        ui = Mock()
        ui.area.return_value = Mock(x=0, y=18, w=320, h=132)
        ui.measure.return_value = 188
        return ui

    def assert_centered_status(self, ui, icon, label):
        ui.message.assert_called_once_with(icon, "")
        ui.draw_text.assert_called_once_with(app.g.Face.TITLE, 66, 111, label, 0xFFFF)
        ui.heading.assert_not_called()
        ui.text.assert_not_called()

    def test_setup_splash_uses_only_one_status_line(self):
        self.page.view = "installer"
        for wired, state in (
            (False, {}),
            (False, {"enabled": True, "installer": False, "wired": {"mode": "slave"}}),
            (True, {"wired": {"mode": "host", "paired": True, "installer": False}}),
        ):
            with self.subTest(wired=wired, state=state):
                self.page.wired, self.page.link = wired, state
                ui = self.splash_ui()
                self.page.draw(ui)
                self.assert_centered_status(ui, "settings", "Setting up...")

    def test_waiting_screen_checks_without_a_button(self):
        self.page.view = "installer"
        self.page.link = {"enabled": True, "installer": True, "trusted": True, "phase": "Connected", "wired": {"mode": "slave"}}
        cx, ui = Mock(in_front=True), self.splash_ui()
        with patch.object(self.page, "issue") as issue:
            self.page.advance_installer(cx)
            issue.assert_called_once_with(cx, "preview")
        self.page.draw(ui)
        self.assert_centered_status(ui, "refresh-cw", "Waiting...")

    def test_wired_waiting_splash_uses_only_one_status_line(self):
        self.page.view, self.page.wired = "installer", True
        self.page.link = {"wired": {"paired": True, "mode": "host", "installer": True, "phase": "Connected"}}
        ui = self.splash_ui()
        self.page.draw(ui)
        self.assert_centered_status(ui, "refresh-cw", "Waiting...")

    def test_previous_install_and_same_version_offer_keep_both_splashes_clean(self):
        page = self.page
        page.view = "installer"
        history = "Installed zervelop tools 0.8.12."
        for wired in (False, True):
            for prepared in (False, True):
                with self.subTest(wired=wired, prepared=prepared):
                    page.wired = wired
                    state = {"mode": "host", "paired": True, "installer": prepared, "phase": "Connected"}
                    page.link = {"install_result": history, **({"wired": state} if wired else {**state, "wired": {"mode": "slave"}})}
                    page.id, page.action = 42, "wired-preview" if wired else "preview"
                    page.answer = {"ok": False, "error": "zervelop tools is already on this version or newer."}
                    page.job(42, Mock(kind=app.g.JobEvent.DONE, code=1), Mock())
                    ui = self.splash_ui()
                    page.draw(ui)
                    self.assert_centered_status(ui, *(
                        ("refresh-cw", "Waiting...") if prepared
                        else ("settings", "Setting up...")
                    ))

    def test_real_offer_error_is_still_visible(self):
        page = self.page
        page.view = "installer"
        page.link = {"installer": True, "phase": "Connected"}
        page.id, page.action = 42, "preview"
        page.answer = {"ok": False, "error": "Offer signature invalid."}
        page.job(42, Mock(kind=app.g.JobEvent.DONE, code=1), Mock())
        ui = Mock()
        page.draw(ui)
        ui.text.assert_called_once_with("Offer signature invalid.")

    def test_chimes_once_for_new_offers_only_when_presented(self):
        page = self.page
        page.view = "installer"
        cx = Mock(in_front=False)
        known = {"offer": "one", "package": "fixture", "version": "1", "approved": True, "saved_key": True}
        unknown = dict(known, offer="two", key="key", approved=False, saved_key=False)
        page.approve_offer(cx, known)
        cx.sound.assert_not_called()
        cx.in_front = True
        page.approve_offer(cx, known)
        cx.sound.assert_called_once_with(app.g.Sound.NOTICE)
        page.dialog_open = False
        page.approve_offer(cx, known)
        cx.sound.assert_called_once()
        with patch.object(page, "goto"):
            page.approve_offer(cx, unknown)
            page.approve_offer(cx, unknown)
        self.assertEqual(cx.sound.call_count, 2)
        cx.sound.assert_called_with(app.g.Sound.NOTICE)

    def test_setup_prompts_once_before_running_password_gated_prepare(self):
        self.page.view = "installer"
        self.page.link = {"enabled": False, "can_toggle": True, "installer": False, "trusted": True, "wired": {"mode": "slave"}}
        cx = Mock(in_front=True)
        self.page.check_mode_before_password = lambda cx, wired, callback: cx.ask(app.g.Dialog.device_password(), callback)
        with patch.object(self.page, "issue") as issue:
            self.page.advance_installer(cx)
            self.page.advance_installer(cx)
            cx.ask.assert_called_once()
            cx.ask.call_args.args[1](cx, Mock(yes=True))
            issue.assert_not_called()
            cx.ask.call_args.args[1](cx, Mock(yes=True, text="fixture"))
            issue.assert_called_once_with(cx, "installer-prepare", password="fixture")

    def test_rejected_offer_does_not_prompt_again_or_install(self):
        self.page.view = "installer"
        cx = Mock(in_front=True)
        offer = {"package": "fixture", "version": "1.0", "offer": "f" * 64}
        with patch.object(self.page, "issue") as issue:
            self.page.approve_offer(cx, offer)
            self.page.rows()[1][1](cx)
            self.page.approve_offer(cx, offer)
            self.assertEqual(self.page.view, "installer")
            cx.ask.assert_not_called()
            issue.assert_not_called()

    def test_back_stops_listening_without_stopping_ethernet(self):
        self.page.view = "installer"
        self.page.link = {"enabled": True, "installer": True}
        cx = Mock()
        with patch.object(app.g, "List", return_value=object()), patch.object(self.page, "issue") as issue:
            self.page.back(cx)
            issue.assert_called_once_with(cx, "installer-cancel")
        self.assertEqual(self.page.view, "status")

    def test_wired_requires_pairing_and_backs_out_without_touching_usb(self):
        self.page.view, self.page.wired = "installer", True
        self.page.link = {"trusted": True, "installer": True, "phase": "Connected", "wired": {"mode": "host"}}
        cx, ui = Mock(in_front=True), Mock()
        self.page.draw(ui)
        ui.message.assert_called_once_with("network", "Pair Ethernet")
        with patch.object(self.page, "advance_pairing") as pairing:
            self.page.advance_installer(cx)
            pairing.assert_called_once()
        cx.ask.assert_not_called()
        self.page.link["wired"] = {"paired": True, "mode": "host", "installer": True, "phase": "Connected"}
        with patch.object(app.g, "List", return_value=object()), patch.object(self.page, "issue") as issue:
            self.page.advance_installer(cx)
            issue.assert_called_once_with(cx, "wired-preview")
            issue.reset_mock()
            self.page.back(cx)
            issue.assert_called_once_with(cx, "wired-cancel")
        self.assertEqual(self.page.view, "status")

    def test_live_mode_is_rechecked_before_the_setup_password(self):
        page = self.page
        for wired, initial, changed in ((False, "slave", "host"), (True, "host", "slave")):
            with self.subTest(wired=wired):
                page.view, page.wired = "installer", wired
                page.setup_asked = page.dialog_open = False
                page.link = {"can_toggle": True, "wired": {"mode": initial, "paired": True}}
                cx = Mock(in_front=True)
                cx.spawn_with_input.return_value = 42
                page.advance_installer(cx)
                cx.ask.call_args.args[1](cx, Mock(yes=True))
                cx.ask.assert_called_once()
                self.assertEqual(page.action, "status")
                page.answer = {"ok": True, "status": {"wired": {"mode": changed, "paired": True}}}
                page.job(42, Mock(kind=app.g.JobEvent.DONE, code=0), cx)
                cx.ask.assert_called_once()
                cx.toast.assert_called_once_with(f"Switch to {initial.title()} mode")
                self.assertFalse(page.dialog_open)
                self.assertFalse(page.setup_asked)

    def test_usb_offered_mode_must_be_slave_but_off_is_always_available(self):
        page = self.page
        cx = Mock(in_front=True)
        page.view = "installer"
        page.link = {"can_toggle": True, "wired": {"mode": "host"}}
        page.advance_installer(cx)
        cx.ask.assert_not_called()
        page.view = "ethernet"
        self.assertIsNone(page.rows()[0][1])
        page.toggle(cx)
        cx.ask.assert_not_called()
        page.link["enabled"] = True
        self.assertIsNotNone(page.rows()[0][1])
        page.toggle(cx)
        cx.ask.call_args.args[1](cx, Mock(yes=True))
        self.assertEqual(cx.ask.call_args.args[0].kind, app.g.Dialog.device_password().kind)

    def test_wired_waits_for_host_before_setup(self):
        self.page.view, self.page.wired = "installer", True
        self.page.link = {"wired": {"paired": False, "mode": "slave"}}
        cx, ui = Mock(in_front=True), Mock()
        self.page.draw(ui)
        ui.message.assert_called_once_with("info", "Switch to Host mode")
        self.page.advance_installer(cx)
        cx.ask.assert_not_called()
        self.page.link["wired"].update(mode="host", paired=True, usb_active=True)
        self.page.advance_installer(cx)
        cx.ask.assert_not_called()
        self.page.link["wired"]["usb_active"] = False
        self.page.advance_installer(cx)
        cx.ask.assert_called_once()

    def test_wired_pairing_does_not_silently_return_to_start(self):
        self.page.view, self.page.wired = "installer", True
        self.page.pair_started = True
        self.page.link = {"wired": {"paired": False, "mode": "host"}}
        ui = Mock()
        self.page.draw(ui)
        ui.heading.assert_called_once_with("Pairing stopped")
        self.assertIn("retry", ui.text.call_args.args[0])

    def test_fresh_wired_screen_can_retry_a_persisted_failure(self):
        self.page.view, self.page.wired = "installer", True
        self.page.link = {"wired": {"paired": False, "mode": "host", "pair_error": "Previous failure."}}
        self.page.pair_started = True
        ui, cx = Mock(), Mock(in_front=True)
        self.page.check_mode_before_password = lambda cx, wired, callback: cx.ask(app.g.Dialog.device_password(), callback)
        self.page.draw(ui)
        ui.heading.assert_called_once_with("Pairing failed")
        ui.text.assert_called_once_with("Previous failure.")
        self.page.advance_installer(cx)
        cx.ask.assert_not_called()
        with (patch.object(self.page, "goto"), patch.object(self.page, "refresh"),
              patch.object(self.page, "issue") as issue):
            self.page.open_installer(cx, wired=True)
            self.page.advance_installer(cx)
            cx.ask.assert_called_once()
            cx.ask.call_args.args[1](cx, Mock(yes=True))
            cx.ask.call_args.args[1](cx, Mock(yes=True, text="fixture"))
            issue.assert_called_once_with(cx, "wired-pair-start", password="fixture")

    def test_pairing_wizard_never_saves_without_confirming_exact_candidate(self):
        self.page.view, self.page.wired = "installer", True
        self.page.link = {"wired": {"paired": False, "mode": "host"}}
        cx = Mock(in_front=True)
        self.page.check_mode_before_password = lambda cx, wired, callback: cx.ask(app.g.Dialog.device_password(), callback)
        with patch.object(app.g, "List", return_value=object()), patch.object(self.page, "issue") as issue:
            self.page.advance_installer(cx)
            cx.ask.call_args.args[1](cx, Mock(yes=True))
            cx.ask.call_args.args[1](cx, Mock(yes=True, text="fixture"))
            issue.assert_called_once_with(cx, "wired-pair-start", password="fixture")
            issue.reset_mock()
            self.page.link["wired"].update(pairing=True, pair_ticket="abc", peer="02:00:00:00:00:01")
            self.page.advance_installer(cx)
            self.assertEqual(self.page.view, "pair-review")
            self.assertEqual(self.page.rows()[2][0]._value, "02:00:00:00:00:01")
            self.page.rows()[0][1](cx)
            issue.assert_not_called()
            cx.ask.call_args.args[1](cx, Mock(yes=True, text="fixture"))
            issue.assert_called_once_with(cx, "wired-pair-confirm", password="fixture", ticket="abc")

    def test_unknown_signer_checkbox_only_saves_after_approval_and_password(self):
        offer = {"package": "fixture", "version": "1", "offer": "a" * 64, "key": "b" * 64,
                 "computer": "Pi4", "approved": True, "saved_key": False}
        for remember in (False, True):
            with self.subTest(remember=remember), patch.object(self.page, "issue") as issue:
                page = self.page
                page.view, page.wired = "installer", True
                page.seen_offers.clear()
                cx = Mock(in_front=True)
                page.approve_offer(cx, offer)
                self.assertEqual(page.view, "trust")
                rows = page.rows()
                self.assertEqual([row._label for row, _ in rows], [
                    "Approve", "Reject", "Always approve from this device", "View fingerprint"])
                reject = rows[1][0]
                self.assertEqual(reject._icon, "x")
                self.assertTrue(reject._flags & app.g._ROW_DANGER)
                self.assertEqual(rows[2][0]._icon, "square")
                ui = Mock()
                page.draw(ui)
                ui.text.assert_called_once_with("Install fixture v1?")
                if remember:
                    rows[2][1](cx)
                    self.assertEqual(page.rows()[2][0]._icon, "check")
                cx.ask.assert_not_called()
                issue.assert_not_called()
                rows[3][1](cx)
                self.assertEqual(page.view, "trust-key")
                page.back(cx)
                self.assertEqual(page.remember_signer, remember)
                page.rows()[0][1](cx)
                issue.assert_not_called()
                cx.ask.assert_called_once()
                cx.ask.call_args.args[1](cx, Mock(yes=True, text="fixture"))
                issue.assert_called_once_with(cx, "wired-install", offer="a" * 64,
                                              password="fixture", trust="always" if remember else "once")

    def test_saved_key_chimes_then_opens_password_without_confirmation(self):
        for accept in (False, True):
            with self.subTest(accept=accept), patch.object(self.page, "issue") as issue:
                self.page.view = "installer"
                self.page.seen_offers.clear()
                self.page.chimed_offers.clear()
                offer = {"package": "fixture", "version": "1", "offer": "a" * 64,
                         "key": "b" * 64, "computer": "Pi4", "approved": True, "saved_key": True}
                cx = Mock(in_front=True)
                self.page.approve_offer(cx, offer)
                self.assertEqual(self.page.view, "installer")
                self.assertEqual([call[0] for call in cx.mock_calls], ["sound", "ask"])
                self.assertEqual(cx.ask.call_args.args[0].kind, app.g.Dialog.device_password().kind)
                issue.assert_not_called()
                cx.ask.call_args.args[1](cx, Mock(yes=accept, text="fixture"))
                if accept:
                    issue.assert_called_once_with(cx, "install", offer="a" * 64, password="fixture")
                else:
                    issue.assert_not_called()
                self.page.approve_offer(cx, offer)
                cx.ask.assert_called_once()

    def test_wrong_install_password_stays_visible_and_retries_same_offer(self):
        page = self.page
        page.view, page.wired = "installer", True
        offer = {"offer": "a" * 64, "saved_key": True}
        cx = Mock(in_front=True)
        cx.spawn_with_input.return_value = 42
        page.request_install_password(cx, offer, trust="always")
        cx.ask.call_args.args[1](cx, Mock(yes=True, text="wrong-fixture"))
        page.job(42, Mock(kind=app.g.JobEvent.LINE,
                          line='{"ok":false,"error":"Device password not accepted."}'), cx)
        page.job(42, Mock(kind=app.g.JobEvent.DONE, code=1), cx)
        self.assertEqual(page.install_password_request, (offer, {"trust": "always"}))
        self.assertNotIn("wrong-fixture", repr(page.install_password_request))
        with patch.object(page, "issue") as issue:
            page.refresh(cx)
            issue.assert_not_called()
            ui = Mock()
            page.draw(ui)
            ui.heading.assert_called_once_with("Incorrect device password")
            row, retry = page.rows()[0]
            self.assertEqual(row._label, "Try again")
            retry(cx)
            cx.ask.call_args.args[1](cx, Mock(yes=True, text="correct-fixture"))
            issue.assert_called_once_with(cx, "wired-install", offer=offer["offer"],
                                          password="correct-fixture", trust="always")

    def test_approved_key_management_shows_fingerprint_and_forget(self):
        entry = {"name": "Pi4", "key": "a" * 64}
        self.page.view = "keys"
        self.page.computers = [entry]
        rows = self.page.rows()
        self.assertEqual(rows[1][0]._label, "Pi4")
        cx = Mock()
        with patch.object(app.g, "List", return_value=object()), patch.object(self.page, "issue") as issue:
            rows[1][1](cx)
            self.assertEqual(self.page.focus_key, entry)
            self.page.rows()[0][1](cx)
            cx.ask.call_args.args[1](cx, Mock(yes=True))
            issue.assert_not_called()
            cx.ask.call_args.args[1](cx, Mock(yes=True, text="fixture"))
            issue.assert_called_once_with(cx, "forget-key", key=entry["key"], password="fixture")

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
