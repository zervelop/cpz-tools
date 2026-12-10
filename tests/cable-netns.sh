#!/bin/bash
# Transport and signature checks; never run the network fixture on the host.
set -euo pipefail
test "$EUID" = 0
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
cd "$(dirname "$0")/.."
d=$(mktemp -d)
unshare --net sleep 50 &
peer=$!
offer=
trap 'test -z "$offer" || kill "$offer" 2>/dev/null || :; kill "$peer" 2>/dev/null || :; rm -r -- "$d"' EXIT
for i in {1..50}; do
    test "$(readlink /proc/"$peer"/ns/net)" != "$(readlink /proc/self/ns/net)" && break
    sleep .02
done
test -e /proc/"$peer"/ns/net
test "$(readlink /proc/"$peer"/ns/net)" != "$(readlink /proc/self/ns/net)"
ip link add usbeth0 type veth peer name fixturehost
ip link set fixturehost netns "$peer"
ip addr add 172.31.254.2/30 dev usbeth0
ip link set usbeth0 up
nsenter -t "$peer" -n ip addr add 172.31.254.1/30 dev fixturehost
nsenter -t "$peer" -n ip link set fixturehost up
openssl genpkey -algorithm ED25519 -out "$d/key" 2>/dev/null
openssl pkey -in "$d/key" -pubout -out "$d/trusted.pem"
openssl genpkey -algorithm ED25519 -out "$d/other" 2>/dev/null
openssl pkey -in "$d/other" -pubout -out "$d/wrong.pem"
printf '!<arch>\ntransport fixture only\n' >"$d/fixture.deb"
nsenter -t "$peer" -n python3 -B tools/offer.py --interface fixturehost --key "$d/key" \
    --package cable-fixture --version 1.0 "$d/fixture.deb" >"$d/host.log" 2>&1 &
offer=$!
for i in {1..50}; do grep -q Offering "$d/host.log" && break; sleep .03; done
python3 -B - "$d" <<'PY'
from pathlib import Path
import sys
from unittest.mock import patch
sys.path.insert(0, "system")
import usbeth as u

root = Path(sys.argv[1])
u.RUN = u.STATE = root
u.KEY = root / "missing.pem"
u.create_firewall()
folder = root / "received"
folder.mkdir()
try:
    u.cable.retrieve("manifest.json", folder / "blocked", u.cable.MAX_MANIFEST)
except u.cable.Invalid:
    pass
else:
    raise AssertionError("TCP was accepted with the installer off")
with patch.object(u, "require_link"):
    u.installer_toggle(True)
    u.cable.retrieve("manifest.json", folder / "manifest.json", u.cable.MAX_MANIFEST)
    u.cable.retrieve("manifest.sig", folder / "manifest.sig", 64)
    m = u.cable.verify(folder, root / "trusted.pem")
    assert (m["package"], m["version"]) == ("cable-fixture", "1.0")
    u.cable.retrieve("app.deb", folder / "app.deb", m["bytes"])
    assert (folder / "app.deb").read_bytes() == (root / "fixture.deb").read_bytes()
    try:
        u.cable.verify(folder, root / "wrong.pem")
    except u.cable.Invalid:
        pass
    else:
        raise AssertionError("Wrong key accepted")
    (folder / "app.deb").write_bytes(b"x" * m["bytes"])
    try:
        u.cable.inspect_deb(folder, m)
    except u.cable.Invalid as error:
        assert "checksum" in str(error)
    else:
        raise AssertionError("Tampered package accepted")
    from types import SimpleNamespace
    with (patch.object(u, "require_installer"), patch.object(u, "check_installed_version"),
          patch.object(u, "run", return_value=SimpleNamespace(stdout=b"inactive")),
          patch.object(u.cable, "inspect_deb"), patch.object(u.cable, "retrieve", wraps=u.cable.retrieve) as get):
        offer = u.preview()
        assert offer["approved"] is False
        assert u.approvals().entries() == []
        try:
            u.queue_install(offer["offer"])
        except u.Problem as error:
            assert "Approve" in str(error)
        else:
            raise AssertionError("An unknown key queued a package")
        assert "app.deb" not in [call.args[0] for call in get.call_args_list]
        u.approve_signer(offer["offer"], False, False)
        assert u.preview()["approved"]
        # A different valid signer on the identical manifest has a new
        # approval token and cannot reuse the original grant.
        from subprocess import check_output
        public = check_output(["openssl", "pkey", "-in", str(root / "other"),
                               "-pubout", "-outform", "DER"])
        other_sig = check_output(["openssl", "pkeyutl", "-sign", "-rawin",
                                 "-inkey", str(root / "other"),
                                 "-in", str(folder / "manifest.json")])
        def swapped(name, dest, limit):
            replacements = {"signer.der": public, "manifest.sig": other_sig}
            dest.write_bytes(replacements.get(name, (folder / "manifest.json").read_bytes()))
        with patch.object(u, "transport_for", return_value=swapped):
            second = u.preview()
            assert second["offer"] != offer["offer"] and not second["approved"]
            try:
                u.queue_install(offer["offer"], trust="always")
            except u.Problem as error:
                assert "changed" in str(error)
            else:
                raise AssertionError("A new signer reused an old grant")
        assert not u.approvals().allowed_once(offer["offer"], True)
        assert u.approvals().entries() == []
        progress = []
        u.approvals().clear(False)
        u.queue_install(offer["offer"], progress=progress.append, trust="once")
        assert progress[0] == {"download": 0} and progress[-1] == {"download": 100}
        staged = root / "install-ready"
        assert u.read(staged / "progress") == "queued"
        assert u.keys.token_for(staged) == offer["offer"]
        assert u.cable.verify(staged, staged / "signer.der")["package"] == "cable-fixture"
        assert not u.preview()["approved"]
        import shutil
        shutil.rmtree(staged)
        u.queue_install(offer["offer"], trust="always")
        assert u.approvals().entries()[0]["key"] == offer["key"]
        assert u.preview()["approved"]
        u.approvals().forget(offer["key"])
        assert u.approvals().entries() == []
        assert not u.preview()["approved"]
        # Preserve existing legacy pin until explicitly forgotten, then
        # never silently trust it again even if the file remains in /etc.
        u.KEY = root / "trusted.pem"
        assert u.preview()["approved"]
        def older_sender(name, dest, limit):
            if name == "signer.der":
                raise u.cable.NotOffered("Older sender")
            dest.write_bytes((folder / name).read_bytes())
        with patch.object(u, "transport_for", return_value=older_sender):
            assert u.preview()["approved"]
            u.approvals().forget(offer["key"])
            assert not u.preview()["approved"]
    u.installer_toggle(False)
    assert not (root / "installer").exists()
print("PASS: fixed host sender, real cable download, off-by-default firewall, wrong key and corrupt package rejection")
PY

echo "PASS: unknown key gate, transport-bound once grant, persistent trust, and legacy pin revocation"
