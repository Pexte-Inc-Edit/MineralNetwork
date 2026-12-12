import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { startRelayLinks } from '../../packages/mineral-relay/client.mjs';
import { listenRelay } from '../../packages/mineral-relay/server.mjs';
import { createFallbackMonitor } from '../../packages/mineral-relay/fallback.mjs';
import { loadPolicy, wireGuardConfig } from '../../packages/mineral-vpn/index.mjs';
import { vpnFixture } from './vpn-fixture.mjs';
import { createRelayTlsFiles } from './tls-fixture.mjs';

async function udpPort() {
  const socket = createSocket('udp4');
  await new Promise((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(0, '127.0.0.1', resolve);
  });
  return { socket, port: socket.address().port, close: () => socket.close() };
}

test('automatic relay fallback preserves a healthy direct route and returns to direct when the relay closes', () => {
  const start = 1_800_000_000_000;
  let ready = false;
  let handshake = 0;
  const updates = [];
  const links = {
    fallback: [{ publicKey: 'peer-key', direct: '192.0.2.1:9000', relay: '127.0.0.1:14567' }],
    isReady: () => ready,
  };
  const monitor = createFallbackMonitor(links, {
    handshakes: () => new Map([['peer-key', handshake]]),
    setEndpoint: (key, target, keepalive) => updates.push([key, target, keepalive]),
  }, start);
  monitor(start + 8000);
  assert.deepEqual(updates, []);
  ready = true;
  handshake = start / 1000 + 7;
  monitor(start + 10_000);
  assert.deepEqual(updates, []);
  monitor(start + 200_000);
  assert.deepEqual(updates, [['peer-key', '127.0.0.1:14567', 0]]);
  ready = false;
  monitor(start + 201_000);
  assert.deepEqual(updates.at(-1), ['peer-key', '192.0.2.1:9000', 25]);
});

test('TLS relay authenticates matching leases and transfers only approved peers’ WireGuard datagram frames', async (context) => {
  const { a, b, c, leaseC, profileA, profileB } = await vpnFixture();
  const { networkId, rootPublicKey } = profileA;
  const directory = mkdtempSync(join(tmpdir(), 'mineral-relay-test-'));
  context.after(() => rmSync(directory, { recursive: true, force: true }));
  const files = createRelayTlsFiles(directory);
  const tls = {
    cert: readFileSync(files.cert),
    key: readFileSync(files.key),
  };
  const server = await listenRelay({
    networkId, rootPublicKey, localLease: leaseC, host: '127.0.0.1', port: 45156,
    participants: [profileA.localLease, profileB.localLease],
    pairs: [[a.id, b.id]],
  }, c, tls);
  const cleanup = [server.close];
  try {
    const left = await udpPort();
    cleanup.unshift(left.close);
    const right = await udpPort();
    cleanup.unshift(right.close);
    const first = await loadPolicy({ ...profileA, listenPort: left.port, level: 3 }, a, { platform: 'linux' });
    const second = await loadPolicy({ ...profileB, listenPort: right.port, level: 3 }, b, { platform: 'linux' });
    const options = { host: '127.0.0.1', port: server.port, lease: leaseC };
    const trust = { networkId, rootPublicKey };
    await assert.rejects(startRelayLinks({ ...first, level: 1 }, { ...options, peers: [b.id] }, a, trust), /prohibited/);
    const leftRelay = await startRelayLinks(first, { ...options, peers: [b.id] }, a, trust, { ca: tls.cert });
    cleanup.unshift(leftRelay.close);
    assert.doesNotMatch(wireGuardConfig(leftRelay.policy, 'linux'), /PersistentKeepalive/);
    const rightRelay = await startRelayLinks(second, { ...options, peers: [a.id] }, b, trust, { ca: tls.cert });
    cleanup.unshift(rightRelay.close);
    const sample = randomBytes(48);
    sample.writeUInt32LE(4);
    const destination = Number(leftRelay.policy.peers[0].vpnEndpoint.split(':')[1]);
    const received = await new Promise((resolve, reject) => {
      const interval = setInterval(() => left.socket.send(sample, destination, '127.0.0.1'), 20);
      const deadline = setTimeout(() => {
        clearInterval(interval);
        reject(new Error('Timed out waiting for a relay datagram'));
      }, 3000);
      right.socket.once('message', (bytes) => {
        clearInterval(interval);
        clearTimeout(deadline);
        resolve(bytes);
      });
    });
    assert.deepEqual(received, sample);
  } finally {
    for (const close of cleanup) await close();
  }
});
