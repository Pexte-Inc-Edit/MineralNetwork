#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo 'Run in a disposable Linux environment as root with node, ip, wg and nft installed.' >&2
  exit 1
fi
for tool in node ip wg nft sysctl ss; do
  command -v "$tool" >/dev/null
done
cd "$(dirname "$0")/../.."
dir="$(mktemp -d)"
suffix="$BASHPID"
a="mineral-a-$suffix"
b="mineral-b-$suffix"
router="mineral-router-$suffix"
ap=""
bp=""
echo_pid=""
relay_pid=""
cleanup() {
  for pid in "$echo_pid" "$ap" "$bp" "$relay_pid"; do
    if [ -n "$pid" ]; then kill -TERM "$pid" 2>/dev/null || true; fi
  done
  for pid in "$echo_pid" "$ap" "$bp" "$relay_pid"; do
    if [ -n "$pid" ]; then wait "$pid" 2>/dev/null || true; fi
  done
  for ns in "$a" "$b" "$router"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf -- "$dir"
}
trap cleanup EXIT
wait_for_log() {
  local pattern="$1" log="$2" pid="$3"
  for attempt in $(seq 1 30); do
    if grep -q "$pattern" "$log"; then return; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.2
  done
  cat "$log" >&2
  return 1
}

wait_for_endpoint() {
  local ns="$1" address="$2"
  for attempt in $(seq 1 55); do
    if ip netns exec "$ns" wg show mineralvpn endpoints | grep -Fq "$address"; then return; fi
    sleep 0.2
  done
  ip netns exec "$ns" wg show mineralvpn endpoints
  return 1
}

wait_for_handshake() {
  for attempt in $(seq 1 55); do
    if ip netns exec "$1" wg show mineralvpn latest-handshakes |
      awk 'NF == 2 && $2 > 0 { complete=1 } END { exit !complete }'; then return; fi
    sleep 0.2
  done
  return 1
}

network_diagnostics() {
  {
    echo "$1 stage failed"
    for ns in "$a" "$b"; do
      echo "Namespace $ns"
      for field in endpoints latest-handshakes transfer; do
        ip netns exec "$ns" wg show mineralvpn "$field" || true
      done
      ip -n "$ns" route show || true
      ip -n "$ns" -6 route show || true
      ip netns exec "$ns" ss -natu || true
    done
    for log in a b traffic relay; do
      if [ -f "$dir/$log.log" ]; then cat "$dir/$log.log"; fi
    done
  } >&2
}

for ns in "$a" "$b" "$router"; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
done

ip link add "a$suffix" netns "$a" type veth peer name "ra$suffix" netns "$router"
ip link add "b$suffix" netns "$b" type veth peer name "rb$suffix" netns "$router"
ip -n "$a" address add 10.200.1.2/24 dev "a$suffix"
ip -n "$router" address add 10.200.1.1/24 dev "ra$suffix"
ip -n "$b" address add 10.200.2.2/24 dev "b$suffix"
ip -n "$router" address add 10.200.2.1/24 dev "rb$suffix"
ip -n "$a" link set "a$suffix" up
ip -n "$b" link set "b$suffix" up
ip -n "$router" link set "ra$suffix" up
ip -n "$router" link set "rb$suffix" up
ip -n "$a" route add default via 10.200.1.1
ip -n "$b" route add default via 10.200.2.1
ip netns exec "$router" sysctl -q -w net.ipv4.ip_forward=1
default_before="$(ip -n "$a" route show default)"
node tests/network/vpn-fixture.mjs "$dir"
if [ "${MINERAL_TEST_RELAY:-0}" != "0" ]; then
  node tests/network/tls-fixture.mjs "$dir"
  export NODE_EXTRA_CA_CERTS="$dir/relay-cert.pem"
fi

ip netns exec "$b" node apps/mineral-client/client.mjs run "$dir/b.json" "$dir/b.identity" >"$dir/b.log" 2>&1 &
bp="$!"
wait_for_log '"active": true' "$dir/b.log" "$bp"
ip netns exec "$b" node tests/network/traffic.mjs serve >"$dir/traffic.log" 2>&1 &
echo_pid="$!"
wait_for_log '^ready$' "$dir/traffic.log" "$echo_pid"
ip netns exec "$a" node apps/mineral-client/client.mjs run "$dir/a.json" "$dir/a.identity" >"$dir/a.log" 2>&1 &
ap="$!"
wait_for_log '"active": true' "$dir/a.log" "$ap"
ip -n "$a" route get 100.109.0.3 | grep -q 'dev mineralvpn'
ip -n "$a" -6 route get fd42:f1bf:3c10:1::3 | grep -q 'dev mineralvpn'
test "$(ip -n "$a" route show default)" = "$default_before"

if ! wait_for_handshake "$a" || ! wait_for_handshake "$b"; then
  network_diagnostics 'Direct WireGuard handshake'
  exit 1
fi
if ! ip netns exec "$a" node tests/network/traffic.mjs client; then
  network_diagnostics 'Direct traffic'
  exit 1
fi
ip netns exec "$a" node tests/network/native-service.mjs "$dir/a.json"

if [ "${MINERAL_TEST_RELAY:-0}" != "0" ]; then
  cat >"$dir/underlay.nft" <<'NFT'
table inet mineral_underlay {
  chain forward { type filter hook forward priority filter; policy accept; udp dport 51880 drop; }
}
NFT
  ip netns exec "$router" nft -f "$dir/underlay.nft"
  ip netns exec "$router" node apps/mineral-client/client.mjs relay "$dir/r.json" "$dir/r.identity" \
    "$dir/relay-cert.pem" "$dir/relay-key.pem" >"$dir/relay.log" 2>&1 &
  relay_pid="$!"
  wait_for_log '"port": 9443' "$dir/relay.log" "$relay_pid"
  node --input-type=module - "$dir" "$MINERAL_TEST_RELAY" <<'NODE'
import fs from 'node:fs';
import path from 'node:path';
const directory = process.argv[2];
const relay = JSON.parse(fs.readFileSync(path.join(directory, 'r.json'), 'utf8'));
for (const [filename, host] of [['a.json', '10.200.1.1'], ['b.json', '10.200.2.1']]) {
  const file = path.join(directory, filename);
  const config = JSON.parse(fs.readFileSync(file, 'utf8'));
  config.level = 2;
  const fullLease = (nodeId) => relay.participants.find((participant) => participant.nodeId === nodeId);
  config.localLease = fullLease(config.localLease.nodeId);
  config.peers = config.peers.map((peer) => fullLease(peer.nodeId));
  config.relay = {
    host, port: relay.port, lease: relay.localLease, peers: config.peers.map((peer) => peer.nodeId),
    strategy: process.argv[3] === '2' ? 'fallback' : 'relay',
  };
  fs.writeFileSync(file + '.tmp', JSON.stringify(config), { mode: 0o600 });
  fs.renameSync(file + '.tmp', file);
}
NODE
  wait_for_log '"level": 2' "$dir/a.log" "$ap"
  wait_for_log '"level": 2' "$dir/b.log" "$bp"
  for ns in "$a" "$b"; do
    wait_for_endpoint "$ns" '127.0.0.1:'
  done
  if ! ip netns exec "$a" node tests/network/traffic.mjs client; then
    network_diagnostics 'Relay traffic'
    exit 1
  fi
  echo 'Encrypted overlay passed through MineralRelay while direct UDP was blocked.'
  if [ "$MINERAL_TEST_RELAY" = "2" ]; then
    ip netns exec "$router" nft delete table inet mineral_underlay
    kill -TERM "$relay_pid"
    wait "$relay_pid"
    relay_pid=""
    wait_for_endpoint "$a" '10.200.2.2:51880'
    wait_for_endpoint "$b" '10.200.1.2:51880'
    ip netns exec "$a" node tests/network/traffic.mjs client
    echo 'Encrypted overlay recovered on the signed direct endpoint after relay shutdown.'
  fi
fi

node --input-type=module - "$dir/a.json" <<'NODE'
import fs from 'node:fs';
const filename = process.argv[2];
const config = JSON.parse(fs.readFileSync(filename, 'utf8'));
config.level = 5;
delete config.relay;
fs.writeFileSync(filename + '.tmp', JSON.stringify(config), { mode: 0o600 });
fs.renameSync(filename + '.tmp', filename);
NODE
wait_for_log '"level": 5' "$dir/a.log" "$ap"
test -z "$(ip netns exec "$a" wg show mineralvpn peers)"
test -z "$(ip -n "$a" route show dev mineralvpn)"
test "$(ip -n "$a" route show default)" = "$default_before"
ip netns exec "$a" node tests/network/native-service.mjs "$dir/a.json" blocked

kill -TERM "$ap"
wait "$ap"
ap=""
if ip -n "$a" link show dev mineralvpn >/dev/null 2>&1; then exit 1; fi
if ip netns exec "$a" nft list table inet mineralvpn >/dev/null 2>&1; then exit 1; fi
test "$(ip -n "$a" route show default)" = "$default_before"
echo 'WireGuard handshake, level-change isolation and teardown checks passed.'
ip netns exec "$a" node tests/network/client-manager-live.mjs "$dir/a.json" "$dir/a.identity"
