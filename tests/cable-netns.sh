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
u.RUN = root
u.KEY = root / "trusted.pem"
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
    m = u.cable.verify(folder, u.KEY)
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
    u.installer_toggle(False)
    assert not (root / "installer").exists()
print("PASS: fixed host sender, real cable download, off-by-default firewall, wrong key and corrupt package rejection")
PY
