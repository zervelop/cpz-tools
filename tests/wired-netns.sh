#!/bin/bash
# The prototype operates entirely inside two disposable namespaces.
set -euo pipefail
test "$EUID" = 0
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
cd "$(dirname "$0")/.."
d=$(mktemp -d)
pidfile="$d/dnsmasq.pid"
unshare --net sleep 55 &
peer=$!
offer=
dhcp=
trap 'test -z "$offer" || kill "$offer" 2>/dev/null || :; test -z "$dhcp" || kill "$dhcp" 2>/dev/null || :; kill "$peer" 2>/dev/null || :; rm -r -- "$d"' EXIT
for i in {1..50}; do
    peer_net=$(readlink /proc/"$peer"/ns/net)
    test "$peer_net" != "$(readlink /proc/self/ns/net)" && break
    sleep .02
done
test "$peer_net" != "$(readlink /proc/self/ns/net)"
ip link add cpz-wired type veth peer name peerwired
ip link set peerwired netns "$peer"
ip link set cpz-wired up
ip addr add 172.31.253.2/30 dev cpz-wired
nsenter -t "$peer" -n ip link set peerwired address 02:00:00:00:00:01 up
# The fixture's UDP client needs a return-path route before it has a lease.
nsenter -t "$peer" -n ip route add 172.31.253.2/32 dev peerwired
PYTHONPATH="$PWD/system" python3 -B -c 'import wired; print(wired.dhcp_config("02:00:00:00:00:02"))' >"$d/dnsmasq.conf"
dnsmasq --test --conf-file="$d/dnsmasq.conf"
dnsmasq --keep-in-foreground --group="$(id -gn nobody)" --pid-file="$pidfile" \
    --conf-file="$d/dnsmasq.conf" >"$d/dhcp.log" 2>&1 &
dhcp=$!
sleep .3
nsenter -t "$peer" -n python3 tests/dhcp_client.py peerwired expect-silence 172.31.253
nsenter -t "$peer" -n ip link set peerwired down
nsenter -t "$peer" -n ip link set peerwired address 02:00:00:00:00:02 up
nsenter -t "$peer" -n ip route replace 172.31.253.2/32 dev peerwired
nsenter -t "$peer" -n python3 tests/dhcp_client.py peerwired expect-lease 172.31.253
nsenter -t "$peer" -n ip addr add 172.31.253.1/30 dev peerwired
openssl genpkey -algorithm ED25519 -out "$d/key" 2>/dev/null
openssl pkey -in "$d/key" -pubout -out "$d/trusted.pem"
printf '!<arch>\nwired transport fixture only\n' >"$d/fixture.deb"
nsenter -t "$peer" -n python3 -B tools/offer.py --transport wired --interface peerwired --key "$d/key" \
    --package cable-fixture --version 1.0 "$d/fixture.deb" >"$d/host.log" 2>&1 &
offer=$!
for i in {1..50}; do grep -q Offering "$d/host.log" && break; sleep .03; done
PYTHONPATH="$PWD/system" python3 -B - "$d" <<'PY'
from pathlib import Path
import hashlib, sys
import cable

root = Path(sys.argv[1])
for name, length in (("manifest.json", cable.MAX_MANIFEST), ("manifest.sig", 64)):
    cable.retrieve(name, root / name, length, cable.DirectEthernetHTTP)
m = cable.verify(root, root / "trusted.pem")
cable.retrieve("app.deb", root / "app.deb", m["bytes"], cable.DirectEthernetHTTP)
assert hashlib.sha256((root / "app.deb").read_bytes()).hexdigest() == m["sha256"]
assert m["package"] == "cable-fixture"
print("PASS: signed offer and verified package crossed the direct Ethernet test link")
PY
