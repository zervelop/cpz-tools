#!/bin/bash
# Run inside a disposable mount and network namespace: sudo unshare -mn bash ...
set -euo pipefail
test "$EUID" = 0
for ns in net mnt; do
  test "$(readlink /proc/self/ns/$ns)" != "$(readlink /proc/1/ns/$ns)"
done
cd "$(dirname "$0")/.."
d=$(mktemp -d)
chmod 0755 "$d"
mount -t tmpfs -o mode=0755 tmpfs /run
mkdir -p /run/usbeth-wired
mount -t tmpfs -o mode=0700 tmpfs /run/usbeth-wired
unshare --net sleep 55 &
peer=$!
session=
offer=
trap 'result=$?; if test "$result" != 0; then cat "$d/session.log" || :; fi; for p in "$offer" "$session" "$peer"; do test -z "$p" || kill "$p" 2>/dev/null || :; done; umount /run/usbeth-wired; rm -r -- "$d"' EXIT
for i in {1..50}; do
    test "$(readlink /proc/"$peer"/ns/net)" != "$(readlink /proc/self/ns/net)" && break
    sleep .02
done
ip link add enrolled0 type veth peer name peerwired
ip link set peerwired netns "$peer"
ip addr add 192.0.2.1/24 dev enrolled0
PYTHONPATH="$PWD/system" python3 -B - <<'PYTEST'
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
loader = SourceFileLoader("session", "system/wired-session.py")
spec = spec_from_loader(loader.name, loader)
session = module_from_spec(spec)
loader.exec_module(session)
try:
    session.assert_idle("enrolled0")
except ValueError:
    pass
else:
    raise AssertionError("An already configured port must be refused")
PYTEST
ip addr del 192.0.2.1/24 dev enrolled0
nsenter -t "$peer" -n ip link set peerwired address 02:00:00:00:00:02 up
nsenter -t "$peer" -n ip route add 172.31.253.2/32 dev peerwired
# Replace hardware discovery only; the actual supervisor moves the test NIC.
PYTHONPATH="$PWD/system" python3 -B - >"$d/session.log" 2>&1 <<'PY' &
from importlib.machinery import SourceFileLoader
from importlib.util import spec_from_loader, module_from_spec
from pathlib import Path
import signal

loader = SourceFileLoader("session", str(Path("system/wired-session.py").resolve()))
spec = spec_from_loader(loader.name, loader)
session = module_from_spec(spec)
loader.exec_module(session)
session.enrollment = lambda: {"peer_mac": "02:00:00:00:00:02"}
session.find_port = lambda _config: "enrolled0"
def done(*_):
    raise SystemExit(0)
signal.signal(signal.SIGTERM, done)
raise SystemExit(session.supervise())
PY
session=$!
for i in {1..80}; do
    test ! -S /run/usbeth-wired/relay.sock || break
    if ! kill -0 "$session" 2>/dev/null; then cat "$d/session.log"; exit 1; fi
    sleep .05
done
test -S /run/usbeth-wired/relay.sock || { cat "$d/session.log"; exit 1; }
sleep .5
test -z "$(ip -o link show dev enrolled0 2>/dev/null)"
nsenter -t "$peer" -n python3 tests/dhcp_client.py peerwired expect-lease 172.31.253
nsenter -t "$peer" -n ip addr add 172.31.253.1/30 dev peerwired
openssl genpkey -algorithm ED25519 -out "$d/key"
openssl pkey -in "$d/key" -pubout -out "$d/trusted.pem"
mkdir -p "$d/control" "$d/content"
printf 'Package: cable-fixture\nVersion: 1.0\nArchitecture: all\nMaintainer: Tests <test@example.net>\nDescription: inert fixture\n' >"$d/control/control"
(
  cd "$d"
  printf '2.0\n' >debian-binary
  tar czf control.tar.gz -C control .
  tar czf data.tar.gz -C content .
  ar rcD fixture.deb debian-binary control.tar.gz data.tar.gz
)
nsenter -t "$peer" -n python3 -B tools/offer.py --transport wired --interface peerwired   --key "$d/key" --package cable-fixture --version 1.0 --architecture all "$d/fixture.deb" >"$d/host.log" 2>&1 &
offer=$!
for i in {1..50}; do grep -q Offering "$d/host.log" && break; sleep .03; done
grep -q Offering "$d/host.log" || { cat "$d/host.log"; exit 1; }
PYTHONPATH="$PWD/system" python3 -B - "$d" <<'PY'
from pathlib import Path
import sys, hashlib, shutil
import wired, cable, keys

root = Path(sys.argv[1])
assert wired.phase() == "Connected"
manifest, fingerprint, _, token = keys.read_offer(root, wired.retrieve, root / "trusted.pem")
assert fingerprint == keys.identity(keys.legacy_der(root / "trusted.pem")) and len(token) == 64
progress = []
wired.retrieve("app.deb", root / "app.deb", manifest["bytes"], progress=progress.append)
assert progress and progress[-1] == manifest["bytes"]
assert all(a < b for a, b in zip(progress, progress[1:]))
assert hashlib.sha256((root / "app.deb").read_bytes()).hexdigest() == manifest["sha256"]
if shutil.which("dpkg-deb"):
    assert cable.inspect_deb(root, manifest).samefile(root / "app.deb")
PY
nsenter -t "$peer" -n ip link set peerwired down
for i in {1..80}; do kill -0 "$session" 2>/dev/null || break; sleep .05; done
if kill -0 "$session" 2>/dev/null; then cat "$d/session.log"; exit 1; fi
wait "$session"
session=
PYTHONPATH="$PWD/system" python3 -Bc 'import wired; assert wired.phase() == "Off"'
echo "PASS: isolated port, DHCP, signed package relay, and cable-disconnect cleanup"
