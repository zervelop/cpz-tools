#!/bin/bash
# Real packet policy test, confined to two disposable new network namespaces.
set -euo pipefail
test "$EUID" = 0
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
cd "$(dirname "$0")/.."
d=$(mktemp -d)
unshare --net /bin/sleep 40 &
peer=$!
server=
trap 'test -z "$server" || kill "$server" 2>/dev/null || :; kill "$peer" 2>/dev/null || :; rm -r -- "$d"' EXIT
for i in {1..50}; do
    test "$(readlink /proc/"$peer"/ns/net)" != "$(readlink /proc/self/ns/net)" && break
    sleep .02
done
test "$(readlink /proc/"$peer"/ns/net)" != "$(readlink /proc/self/ns/net)"
ip link add usbeth0 type veth peer name fixturehost
ip link set fixturehost netns "$peer"
ip address add 172.31.254.2/30 dev usbeth0
ip link set usbeth0 up
nsenter --target "$peer" --net ip address add 172.31.254.1/30 dev fixturehost
nsenter --target "$peer" --net ip link set fixturehost up
python3 -m http.server 45678 --bind 172.31.254.2 >"$d/listener.log" 2>&1 &
server=$!
login() {
    nsenter --target "$peer" --net python3 -c 'import socket; socket.create_connection(("172.31.254.2", 45678), timeout=0.5).close()'
}
for i in {1..30}; do login 2>/dev/null && break; sleep .05; done
login
python3 - "$d" <<'PY'
import importlib.util, sys
from pathlib import Path
spec=importlib.util.spec_from_file_location("usbeth_service","system/usbeth.py")
u=importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)
u.RUN=Path(sys.argv[1])
u.create_firewall()
assert u.firewall_present()
PY
nsenter --target "$peer" --net ping -c1 -W2 172.31.254.2
if login 2>/dev/null; then echo "Unwanted TCP accepted"; exit 1; fi
python3 - "$d" <<'PY'
import importlib.util, sys
from pathlib import Path
spec=importlib.util.spec_from_file_location("usbeth_service","system/usbeth.py")
u=importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)
u.RUN=Path(sys.argv[1])
u.stop()
assert not u.firewall_present()
PY
login
echo 'PASS: private ethernet allows expected ping, blocks TCP, and cleans up only its guard'
