import importlib.util
import json
from pathlib import Path
import socket
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("usbeth_service", PROJECT/"system/usbeth.py")
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class UsbEth(unittest.TestCase):
    def request(self, obj):
        c, s = socket.socketpair()
        with c, s:
            c.sendall(json.dumps(obj).encode()+b"\n")
            return u.request(s, "fixture")

    def test_forget_wired_requires_password_and_current_peer(self):
        mac = "02:00:00:00:00:03"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config = root / "direct-ethernet.json"
            config.write_text(json.dumps({"peer_mac": mac}))
            signers = root / "signers.json"
            signers.write_text("unchanged")
            with (patch.object(u, "STATE", root), patch.object(u, "RUN", root),
                  patch.object(u.wired, "CONFIG", root / "external.json"),
                  patch.object(u, "status", return_value={"wired": {"paired": False}}),
                  patch.object(u, "stop_wired") as stop, patch.object(u, "authenticate") as auth):
                request = {"action": "wired-forget", "mac": mac, "password": "fixture"}
                auth.side_effect = u.Problem("Wrong password.")
                with self.assertRaisesRegex(u.Problem, "Wrong password"):
                    self.request(request)
                auth.side_effect = None
                with self.assertRaisesRegex(u.Problem, "changed"):
                    self.request({**request, "mac": "02:00:00:00:00:04"})
                (root / "install-ready").mkdir()
                with self.assertRaisesRegex(u.Problem, "installation"):
                    self.request(request)
                (root / "install-ready").rmdir()
                external = root / "external.json"
                external.write_text(config.read_text())
                with self.assertRaisesRegex(u.Problem, "system administrator"):
                    self.request(request)
                external.unlink()
                stop.side_effect = u.Problem("Cable still active.")
                with self.assertRaisesRegex(u.Problem, "still active"):
                    self.request(request)
                self.assertTrue(config.is_file())
                stop.reset_mock(side_effect=True)
                self.assertEqual(self.request(request), {"wired": {"paired": False}})
                stop.assert_called_once()
                self.assertFalse(config.exists())
                self.assertEqual(signers.read_text(), "unchanged")

    def test_pairing_failure_is_read_after_service_stops(self):
        with tempfile.TemporaryDirectory() as folder:
            marker = Path(folder) / "wired-error"
            with patch.object(u.pairing, "ERROR", marker):
                self.assertIsNone(u.pairing_failure())
                marker.write_text("pair-link-lost")
                self.assertIn("disconnected", u.pairing_failure())
                marker.write_text("enrollment")
                self.assertIsNone(u.pairing_failure())

    def test_status_does_not_auth_or_mutate(self):
        with (patch.object(u,"status",return_value={"enabled":False}),
              patch.object(u,"authenticate") as auth, patch.object(u,"start") as start):
            self.assertEqual(self.request({"action":"status"}), {"enabled":False})
            auth.assert_not_called()
            start.assert_not_called()

    def test_toggle_verifies_password_and_has_no_extra_arguments(self):
        with (patch.object(u,"status",return_value={"enabled":True}), patch.object(u,"usb_role",return_value="slave"),
              patch.object(u,"authenticate") as auth, patch.object(u,"start") as start):
            with self.assertRaises(u.Problem):
                self.request({"action":"enable","password":"fixture","interface":"eth0"})
            auth.assert_not_called()
            auth.side_effect = u.Problem("wrong password")
            with self.assertRaises(u.Problem):
                self.request({"action":"enable","password":"fixture"})
            start.assert_not_called()
            auth.side_effect = None
            self.assertTrue(self.request({"action":"enable","password":"fixture"})["enabled"])
            start.assert_called_once()

    def test_peer_status_is_for_the_private_link(self):
        inputs = [{"dst": "172.31.254.1", "state": ["REACHABLE"], "lladdr": "02:ab:cd:ef:00:01"},
                  {"dst": "172.31.254.1", "state": ["FAILED"], "lladdr": "02:ab:cd:ef:00:01"},
                  {"dst": "10.0.0.2", "state": ["REACHABLE"], "lladdr": "02:ab:cd:ef:00:01"}]
        got = u.peers(inputs)
        self.assertEqual(got, [{"ip":"172.31.254.1","state":"reachable","mac":"02:ab:cd:ef:00:01"}])

    def test_real_hardware_is_never_touched_by_the_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t/"config"/"keyboard").mkdir(parents=True)
            (t/"udc"/"fixture.usb").mkdir(parents=True)
            (t/"net").mkdir()
            foreign = t/"config"/"keyboard"/"UDC"
            with (patch.object(u,"HUB",t/"hub"),patch.object(u,"UDCS",t/"udc"),
                  patch.object(u,"CONFIG",t/"config"),patch.object(u,"GADGET",t/"config"/"own"),
                  patch.object(u,"NET",t/"net"),patch.object(u,"RUN",t),
                  patch.object(u,"create_firewall") as fw,patch.object(u,"build") as build,
                  patch.object(u,"run",return_value=SimpleNamespace(returncode=0)) as cmd,
                  patch.object(u,"STATE",t), patch.object(u,"dhcp_toggle") as dhcp):
                foreign.write_text("fixture.usb\n")
                with self.assertRaisesRegex(u.Problem,"Another"):
                    u.start()
                self.assertEqual(foreign.read_text(),"fixture.usb\n")
                fw.assert_not_called()
                build.assert_not_called()
                foreign.write_text("")
                (t/"hub").mkdir()
                # The host hub must not block an otherwise available UDC.
                self.assertEqual(u.availability(), "")
                with patch.object(u,"subnet_free",return_value=False):
                    with self.assertRaisesRegex(u.Problem,"overlaps"):
                        u.start()
                    fw.assert_not_called()
                with patch.object(u,"subnet_free",return_value=True):
                    u.start()
                    fw.assert_called_once()
                    build.assert_called_once_with("fixture.usb")
                    # No preference file yet: Ethernet enables DHCP by default.
                    dhcp.assert_called_once_with(True)
                    cmd.assert_not_called()
                    u.stop()
                    self.assertEqual(cmd.call_args.args,
                                     (u.SYSTEMCTL, "--no-ask-password", "stop", u.DHCP))

    def test_dhcp_preference_can_be_changed_with_ethernet_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            with (patch.object(u, "STATE", t), patch.object(u, "GADGET", t / "gadget"),
                  patch.object(u, "dhcp_toggle") as toggle):
                self.assertTrue(u.dhcp_wanted())
                u.dhcp_preference(False)
                self.assertFalse(u.dhcp_wanted())
                toggle.assert_not_called()
                (t / "gadget").mkdir()
                (t / "gadget" / "UDC").write_text("fixture")
                u.dhcp_preference(True)
                self.assertTrue(u.dhcp_wanted())
                toggle.assert_called_once_with(True)

    def test_dhcp_uses_its_own_toggle_and_rolls_back_failed_start(self):
        with (patch.object(u, "require_link"), patch.object(u, "dhcp_rule") as rules,
              patch.object(u, "run", return_value=SimpleNamespace(returncode=1))):
            with self.assertRaisesRegex(u.Problem, "Could not start DHCP"):
                u.dhcp_toggle(True)
            self.assertEqual([c.args for c in rules.call_args_list], [(True,), (False,)])

    def test_progress_reports_signed_byte_count_and_is_rate_limited(self):
        report = []
        with patch.object(u.time, "monotonic", side_effect=[1, 1.01, 1.2, 1.21]):
            sender = u.download_reporter(1000, report.append)
            for received in (0, 10, 600, 1000):
                sender(received)
        self.assertEqual(report, [{"download": 0}, {"download": 60}, {"download": 100}])

    def test_install_progress_marker_is_atomic(self):
        with tempfile.TemporaryDirectory() as folder:
            stage = Path(folder)
            for phase in ("queued", "verify", "dependencies", "apply", "confirm"):
                u.install_phase(stage, phase)
                self.assertEqual(u.read(stage / "progress"), phase)
                self.assertFalse((stage / "progress.new").exists())

    def test_install_reports_apply_before_socket_shutdown_and_only_completes_after_version_check(self):
        for result_version, expected_rc in (("1.2.3", 0), ("1.2.2", 1)):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                stage = root / "install-ready"
                stage.mkdir(mode=0o700)
                (stage / "approved-offer").write_text("a" * 64)
                (stage / "progress-id").write_text("b" * 32)
                public = root / "install.json"
                manifest = {"package": "usbeth", "version": "1.2.3", "purpose": "usbtools-update"}

                def command(args, **opts):
                    phase = json.loads(public.read_text())["phase"]
                    if args[0].endswith("/apt-get"):
                        self.assertEqual(phase, "dependencies")
                        return SimpleNamespace(returncode=0, stdout="")
                    if args[0].endswith("/dpkg"):
                        self.assertEqual(phase, "apply")
                        return SimpleNamespace(returncode=0)
                    self.assertEqual(phase, "confirm")
                    return SimpleNamespace(stdout=f"installed|{result_version}")

                with (patch.object(u, "RUN", root), patch.object(u, "PUBLIC_PROGRESS", public),
                      patch.object(u.cable, "verify", return_value=manifest),
                      patch.object(u.keys, "token_for", return_value="a" * 64),
                      patch.object(u.cable, "inspect_deb", return_value=stage / "app.deb"),
                      patch.object(u, "check_installed_version"), patch.object(u.subprocess, "run", side_effect=command)):
                    self.assertEqual(u.install_staged(), expected_rc)
                status = json.loads(public.read_text())
                self.assertEqual(status["attempt"], "b" * 32)
                self.assertEqual(status["phase"], "failed" if expected_rc else "done")
                self.assertEqual(status["restart"], not expected_rc)
                self.assertEqual(public.stat().st_mode & 0o777, 0o644)
                self.assertFalse(stage.exists())

    def test_approval_is_required_for_cable_install(self):
        with (patch.object(u, "authenticate") as auth, patch.object(u, "queue_install") as queue,
              patch.object(u, "status", return_value={})):
            with self.assertRaises(u.Problem):
                self.request({"action": "install", "offer": "0" * 64})
            auth.assert_not_called()
            auth.side_effect = u.Problem("wrong password")
            with self.assertRaises(u.Problem):
                self.request({"action": "install", "password": "wrong", "offer": "0" * 64})
            queue.assert_not_called()
            auth.side_effect = None
            self.request({"action": "install", "password": "fixture", "offer": "0" * 64})
            queue.assert_called_once_with("0" * 64, use_wired=False)
            queue.reset_mock()
            auth.side_effect = u.Problem("wrong password")
            combined = {"action": "wired-install", "password": "wrong",
                        "offer": "0" * 64, "trust": "always"}
            with self.assertRaisesRegex(u.Problem, "wrong password"):
                self.request(combined)
            queue.assert_not_called()
            auth.side_effect = None
            self.request(combined)
            queue.assert_called_once_with("0" * 64, use_wired=True, trust="always")

    def test_install_setup_auth_and_cancel_only_narrows_permission(self):
        with (patch.object(u, "authenticate") as auth, patch.object(u, "prepare_installer") as prepare,
              patch.object(u, "usb_role", return_value="slave"),
              patch.object(u, "cancel_installer") as cancel, patch.object(u, "status", return_value={})):
            with self.assertRaises(u.Problem):
                self.request({"action": "installer-prepare"})
            self.request({"action": "installer-prepare", "password": "fixture"})
            auth.assert_called_once_with("fixture", "fixture")
            prepare.assert_called_once()
            self.request({"action": "installer-cancel"})
            cancel.assert_called_once()
            auth.assert_called_once()

    def test_wrong_setup_role_is_refused_before_authentication(self):
        for action, mode, expected in (
            ("enable", "host", "Slave"), ("installer-prepare", "unknown", "Slave"),
            ("wired-prepare", "slave", "Host"), ("wired-pair-start", "slave", "Host"),
        ):
            with (self.subTest(action=action), patch.object(u, "usb_role", return_value=mode),
                  patch.object(u, "authenticate") as auth):
                with self.assertRaisesRegex(u.Problem, f"Switch to {expected} mode"):
                    self.request({"action": action, "password": "fixture"})
                auth.assert_not_called()

    def test_self_update_requires_a_strictly_newer_version(self):
        offer = {"package": "usbeth", "version": "0.4.0", "purpose": "usbtools-update"}
        current = SimpleNamespace(returncode=0, stdout=b"installed|0.4.0")
        with patch.object(u, "run", side_effect=[current, SimpleNamespace(returncode=0)]) as cmd:
            with self.assertRaisesRegex(u.Problem, "already on"):
                u.check_installed_version(offer)
            self.assertEqual(cmd.call_args.args[-3:], ("0.4.0", "le", "0.4.0"))
        with patch.object(u, "run", side_effect=[current, SimpleNamespace(returncode=1)]):
            u.check_installed_version({**offer, "version": "0.4.1"})

    def test_changed_offer_never_downloads_the_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            with (patch.object(u, "RUN", Path(tmp)), patch.object(u, "require_installer"),
                  patch.object(u, "run", return_value=SimpleNamespace(stdout=b"inactive")),
                  patch.object(u.keys, "read_offer", return_value=({}, "a" * 64, "peer", "1" * 64)),
                  patch.object(u.cable, "retrieve") as retrieve):
                with self.assertRaisesRegex(u.Problem, "offer or signing key changed"):
                    u.queue_install("0" * 64)
                retrieve.assert_not_called()
                self.assertFalse((Path(tmp) / "install-ready").exists())

    def test_trust_and_revoke_require_password_and_accept_no_supplied_key_file(self):
        with (patch.object(u, "authenticate") as auth, patch.object(u, "approve_signer") as approve,
              patch.object(u, "approvals") as store, patch.object(u, "status", return_value={})):
            with self.assertRaises(u.Problem):
                self.request({"action": "trust-once", "offer": "fixture"})
            with self.assertRaises(u.Problem):
                self.request({"action": "trust-once", "offer": "fixture", "password": "pw", "path": "/tmp/key"})
            auth.assert_not_called()
            auth.side_effect = u.Problem("wrong password")
            with self.assertRaises(u.Problem):
                self.request({"action": "forget-key", "password": "wrong", "key": "ab"})
            store.assert_not_called()
            approve.assert_not_called()
            auth.side_effect = None
            self.request({"action": "wired-trust-once", "offer": "fixture", "password": "pw"})
            approve.assert_called_once_with("fixture", True, False)
            self.request({"action": "forget-key", "key": "ab", "password": "pw"})
            store.return_value.forget.assert_called_once_with("ab")

    def test_pairing_selects_port_one_even_if_its_mac_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            net = t / "net"
            hub = t / "1-1"
            hub.mkdir()
            net.mkdir()
            for port in (1, 2):
                child = f"1-1.{port}"
                dev = hub / child / (child + ":1.0")
                dev.mkdir(parents=True)
                (dev.parent / "idVendor").write_text("1234")
                (dev.parent / "idProduct").write_text("5678")
                (t / "fixture_driver").mkdir(exist_ok=True)
                (dev / "driver").symlink_to(t / "fixture_driver")
                nic = net / f"eth{port}"
                nic.mkdir()
                (nic / "device").symlink_to(dev)
                (nic / "type").write_text("1")
                (nic / "address").write_text(f"02:00:00:00:00:0{port}")
                (nic / "addr_assign_type").write_text("0")
            iface, data = u.pairing.onboard(net, hub)
            self.assertEqual(iface, "eth1")
            self.assertEqual(data["usb_interface"], "1-1.1:1.0")
            (net / "eth1" / "addr_assign_type").write_text("1")
            _, dynamic = u.pairing.onboard(net, hub)
            self.assertEqual(dynamic["usb_id"], "1234:5678")
            (net / "eth1" / "address").write_text("02:00:00:aa:00:01")
            _, changed = u.pairing.onboard(net, hub)
            self.assertTrue(u.pairing.same_port(dynamic, changed))
            self.assertFalse(u.pairing.same_port(data, changed))
            self.assertFalse(u.pairing.same_port(dynamic, {**changed, "usb_id": "1234:9999"}))
            self.assertFalse(u.pairing.same_port(dynamic, {**changed, "driver": "unexpected"}))

    def test_failed_pairing_service_reports_an_actionable_error_without_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "wired-error"
            def failed(*args, **kwargs):
                marker.write_text("busy")
                return SimpleNamespace(returncode=1, stderr=b"")
            with (patch.object(u.pairing, "ERROR", marker),
                  patch.object(u, "run", side_effect=failed)):
                with self.assertRaisesRegex(u.Problem, "already has an address"):
                    u.start_wired_service(u.pairing.PAIR_SERVICE, "generic")

    def test_detects_the_live_usb_role(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub = root / "hub"
            udcs = root / "ports"
            port = udcs / "fixture"
            port.mkdir(parents=True)
            state = port / "state"
            with patch.object(u, "HUB", hub), patch.object(u, "UDCS", udcs):
                state.write_text("not attached")
                self.assertEqual(u.usb_role(), "slave")
                hub.mkdir()
                self.assertEqual(u.usb_role(), "host")
                state.write_text("configured")
                self.assertEqual(u.usb_role(), "slave")
                (udcs / "ambiguous").mkdir()
                self.assertEqual(u.usb_role(), "unknown")

    def test_status_tracks_live_switch_without_rebinding(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            hub, controllers, config, net = (t / k for k in ("hub", "udc", "config", "net"))
            gadget, port, nic = config / "own", controllers / "fixture.usb", net / u.IFACE
            for path in (hub, gadget, port, nic):
                path.mkdir(parents=True)
            (gadget / "UDC").write_text(port.name)
            with (patch.object(u, "HUB", hub), patch.object(u, "UDCS", controllers),
                  patch.object(u, "CONFIG", config), patch.object(u, "GADGET", gadget),
                  patch.object(u, "NET", net), patch.object(u, "ask_ip", return_value=[]),
                  patch.object(u, "firewall_present", return_value=True),
                  patch.object(u, "dhcp_active", return_value=True),
                  patch.object(u, "build") as build):
                def get_phase(state, carrier):
                    (port / "state").write_text(state)
                    (nic / "carrier").write_text(carrier)
                    result = self.request({"action": "status"})
                    self.assertTrue(result["enabled"])
                    self.assertTrue(result["dhcp"])
                    return result["phase"]

                self.assertEqual(get_phase("not attached", "0"), "Switch is in Host")
                hub.rmdir()
                self.assertEqual(get_phase("not attached", "0"), "Waiting for cable")
                hub.mkdir()  # A lingering hub entry must not shadow controller state.
                self.assertEqual(get_phase("powered", "0"), "Waiting for cable")
                self.assertEqual(get_phase("configured", "0"), "USB enumerated")
                self.assertEqual(get_phase("configured", "1"), "Connected")
                self.assertEqual(get_phase("suspended", "0"), "Host asleep")
                self.assertEqual(get_phase("not attached", "0"), "Switch is in Host")
                build.assert_not_called()

    def test_missing_controller_is_not_reported_as_host_mode(self):
        with (patch.object(u, "controller", return_value=[]),
              patch.object(u, "CONFIG") as config):
            config.is_dir.return_value = True
            self.assertEqual(u.availability(), "USB device controller unavailable")
            self.assertEqual(u.link_phase("", False), "USB controller unavailable")

    def test_build_writes_only_its_ecm_gadget(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            config, net = t/"config", t/"net"
            config.mkdir()
            net.mkdir()
            own = config/"own"
            cfg = own/"configs"/u.CONFIG_NAME
            nic = net/u.IFACE
            nic.mkdir()
            (nic/"address").write_text("02:00:00:00:00:01")
            mkdir = Path.mkdir

            def fixture_dir(path, *args, **kwargs):
                mkdir(path, *args, **kwargs)
                if path == own:
                    for name in ("strings", "configs", "functions"):
                        mkdir(path/name)
                if path == cfg:
                    mkdir(path/"strings")

            with (patch.object(u,"CONFIG",config), patch.object(u,"GADGET",own),
                  patch.object(u,"NET",net), patch.object(u,"macs",return_value=(
                      "02:00:00:00:00:01", "02:00:00:00:00:02")),
                  patch.object(Path,"mkdir",autospec=True,side_effect=fixture_dir),
                  patch.object(u,"run") as ip):
                u.build("fixture.usb")
                self.assertEqual((own/"UDC").read_text().strip(),"fixture.usb")
                self.assertTrue((cfg/u.FUNC).is_symlink())
                self.assertEqual((own/"functions"/u.FUNC/"ifname").read_text().strip(),"usbeth%d")
                self.assertEqual([c.args for c in ip.call_args_list],
                                 [(u.IP,"-4","address","add",u.DEVICE_IP,"dev",u.IFACE),
                                  (u.IP,"link","set","dev",u.IFACE,"up")])

    def test_subnet_conflicts(self):
        for dst in ("172.31.0.0/16","172.31.254.2/32","172.31.254.0/30"):
            with patch.object(u,"run",return_value=SimpleNamespace(stdout=json.dumps([{"dst":dst,"dev":"wlan0"}]))):
                self.assertFalse(u.subnet_free(), dst)
        with patch.object(u,"run",return_value=SimpleNamespace(stdout='[{"dst":"default","dev":"wlan0"}]')):
            self.assertTrue(u.subnet_free())


if __name__ == "__main__":
    unittest.main()
