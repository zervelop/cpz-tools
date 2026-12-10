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
ip link set inbound0 address 02:00:00:00:00:01
nsenter -t "$peer" -n ip link set outside0 address 02:00:00:00:00:02 up
nsenter -t "$peer" -n ip route add 172.31.253.2/32 dev outside0
python3 -B - "$d" >"$d/worker.log" <<'PYTEST' &
import importlib.util, io, json, pathlib, sys
spec = importlib.util.spec_from_file_location("wired_session", "system/wired-session.py")
session = importlib.util.module_from_spec(spec)
spec.loader.exec_module(session)
session.pairing.PAIR_RUN = pathlib.Path(sys.argv[1])
sys.stdin = io.StringIO(json.dumps(["inbound0", {"device_mac": "02:00:00:00:00:01"}]))
session.pair_worker()
PYTEST
listener=$!
for i in {1..50}; do grep -qx ready "$d/worker.log" && break; sleep .04; done
grep -qx ready "$d/worker.log"
nsenter -t "$peer" -n python3 tests/dhcp_client.py outside0 expect-silence 172.31.253
wait "$listener"
listener=
python3 - "$d/pending" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    candidate = json.load(stream)
assert candidate["config"]["peer_mac"] == "02:00:00:00:00:02", candidate
assert len(candidate["ticket"]) == 32
print("PASS: pairing detects the DHCP sender without assigning any address")
PY
