#!/bin/bash
# Run inside an isolated network namespace. No live network is modified.
set -euo pipefail
test "$EUID" = 0
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
cd "$(dirname "$0")/.."
d=$(mktemp -d)
unshare --net sleep 25 &
peer=$!
listener=
trap 'test -z "$listener" || kill "$listener" 2>/dev/null || :; kill "$peer" 2>/dev/null || :; rm -r -- "$d"' EXIT
for i in {1..50}; do
  test "$(readlink /proc/"$peer"/ns/net)" != "$(readlink /proc/self/ns/net)" && break
  sleep .02
done
test "$(readlink /proc/"$peer"/ns/net)" != "$(readlink /proc/self/ns/net)"
ip link add inbound0 type veth peer name outside0
ip link set outside0 netns "$peer"
ip link set inbound0 address 02:00:00:00:00:01 up
nsenter -t "$peer" -n ip link set outside0 address 02:00:00:00:00:02 up
nsenter -t "$peer" -n ip route add 172.31.253.2/32 dev outside0
PYTHONPATH="$PWD/system" python3 -B - "$d" <<'PY' &
import pathlib, socket, sys
import pairing
root = pathlib.Path(sys.argv[1])
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sock:
    sock.bind(("inbound0", 0x0800))
    (root / "ready").touch()
    with (root / "result").open("w+") as result:
        pairing.watch(sock, {"device_mac": "02:00:00:00:00:01"}, result, duration=7)
PY
listener=$!
for i in {1..50}; do test ! -e "$d/ready" || break; sleep .04; done
test -e "$d/ready"
nsenter -t "$peer" -n python3 tests/dhcp_client.py outside0 expect-silence 172.31.253
wait "$listener"
listener=
python3 - "$d/result" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    candidate = json.load(stream)
assert candidate["config"]["peer_mac"] == "02:00:00:00:00:02", candidate
assert len(candidate["ticket"]) == 32
print("PASS: pairing detects the DHCP sender without assigning any address")
PY
