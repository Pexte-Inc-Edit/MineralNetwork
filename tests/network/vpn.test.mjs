import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { connect } from 'node:net';
import test from 'node:test';
import { sign } from '../../packages/mineral-protocol/index.mjs';
import { answerDNS, createZone, listenDNS, peerLabel } from '../../packages/mineral-dns/index.mjs';
import { loadPolicy, wireGuardConfig } from '../../packages/mineral-vpn/index.mjs';
import { linuxFirewall } from '../../packages/mineral-vpn/linux.mjs';
import { assertNoRouteCollisions } from '../../packages/mineral-vpn/os.mjs';
import { ipValue } from '../../packages/mineral-vpn/ip.mjs';
import { vpnFixture } from './vpn-fixture.mjs';

test('WireGuard adds individually authorized host routes only at each security level', async () => {
  const { a, leaseC, profileA } = await vpnFixture();
  const vpnConfig = { ...profileA, peers: [...profileA.peers, leaseC] };
  for (const [level, tiers] of [[1, [3]], [2, [3, 2]], [3, [2, 3]], [4, [2, 3]], [5, [2]]]) {
    const policy = await loadPolicy({ ...vpnConfig, level }, a, { platform: 'linux' });
    assert.deepEqual(policy.peers.map((peer) => peer.tier), tiers);
    const result = wireGuardConfig(policy, 'linux');
    assert.doesNotMatch(result, /(?:0\.0\.0\.0\/0|::\/0|DNS|PreUp|PostUp|Table)/);
    assert.equal((result.match(/\/32, [^\n]*\/128/g) ?? []).length, tiers.length);
    assert.match(result, /PersistentKeepalive = 25/);
  }
});

test('lease tampering, expired credentials, conflicting addresses and wrong keys are refused', async () => {
  const { a, b, leaseC, profileA, root } = await vpnFixture();
  const peer = profileA.peers[0];
  await assert.rejects(loadPolicy({ ...profileA, peers: [{ ...peer, tier: 2 }] }, a));
  await assert.rejects(loadPolicy(profileA, b));
  const platform = 'linux';
  await assert.rejects(loadPolicy(profileA, a, { now: Date.parse(peer.expiresAt), platform }));
  await assert.rejects(loadPolicy({ ...profileA, peers: [peer, peer] }, a, { platform }), /Duplicate/);
  const collision = { ...leaseC, ipv6: 'fd42:f1bf:3c10:0001:0:0:0:2' };
  delete collision.signature;
  collision.signature = await sign(root.privateKey, { purpose: 'node-lease', lease: collision });
  await assert.rejects(loadPolicy({ ...profileA, level: 3, peers: [collision] }, a, { platform }), /Duplicate/);
  const outside = { ...peer, ipv4: '192.168.1.1' };
  delete outside.signature;
  outside.signature = await sign(root.privateKey, { purpose: 'node-lease', lease: outside });
  await assert.rejects(loadPolicy({ ...profileA, peers: [outside] }, a, { platform }), /Invalid overlay/);
  assert.equal(ipValue('::ffff:192.0.2.4'), 0xffffc0000204n);
});

test('Linux firewall only opens explicit peer ports and never forwards overlay traffic', async () => {
  const { a, b, profileA, profileB } = await vpnFixture();
  const policyA = await loadPolicy(profileA, a, { platform: 'linux' });
  const policyB = await loadPolicy(profileB, b, { platform: 'linux' });
  const blocked = linuxFirewall(policyA);
  assert.match(blocked, /chain forward[^\n]+\niifname "mineralvpn" drop\noifname "mineralvpn" drop/);
  assert.match(blocked, /flags timeout/);
  assert.doesNotMatch(blocked, /dport|echo-request/);
  const allowed = linuxFirewall(policyB);
  assert.match(allowed, /100\.109\.0\.2 \} tcp dport 30047 ct state new accept/);
  assert.match(allowed, /fd42:f1bf:3c10:1::2 \} udp dport 30047 ct state new accept/);
  assert.throws(() => assertNoRouteCollisions(policyB, ['100.109.0.0/24'], 4), /overlaps/);
  assert.doesNotThrow(() => assertNoRouteCollisions(policyB, ['default', '192.168.1.0/24'], 4));
});

function question(name, type) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(1234);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const labels = name.split('.').map((label) => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)]));
  return Buffer.concat([header, ...labels, Buffer.from([0, 0, type, 0, 1])]);
}

test('MineralDNS uses authenticated peers with authoritative A, AAAA and local SRV, and refuses external names', async () => {
  const { a, b, profileA } = await vpnFixture();
  const policy = await loadPolicy({
    ...profileA, dns: { services: [{ nodeId: b.id, service: 'demo', protocol: 'tcp', port: 3200 }] },
  }, a, { platform: 'linux' });
  const zone = await createZone(policy, profileA.rootPublicKey, profileA.networkId);
  const host = peerLabel(b.id) + '.free.mineral';
  assert.match(host, /^[a-z2-7]{52}\.free\.mineral$/);
  const query = question(host, 1);
  const result = answerDNS(query, zone);
  assert.equal(result.readUInt16BE(6), 1);
  assert.deepEqual([...result.subarray(-4)], [100, 109, 0, 3]);
  assert.equal(answerDNS(question(host, 28), zone).readUInt16BE(6), 1);
  assert.equal(answerDNS(question('_demo._tcp.' + host, 33), zone).readUInt16BE(6), 1);
  assert.equal(answerDNS(question('example.com', 1), zone).readUInt16BE(2) & 15, 5);
  assert.equal(answerDNS(question('unregistered.mineral', 1), zone).readUInt16BE(2) & 15, 3);
  assert.equal(answerDNS(Buffer.from('bad'), zone), null);
  const server = await listenDNS(zone, '127.0.0.1', 45055);
  try {
      const udp = createSocket('udp4');
      const reply = await new Promise((resolve, reject) => {
        const timeout = setTimeout(() => reject(new Error('UDP DNS timed out')), 2000);
        udp.once('message', (data) => { clearTimeout(timeout); resolve(data); });
        udp.send(query, server.port, '127.0.0.1', (error) => {
          if (error) { clearTimeout(timeout); reject(error); }
        });
      }).finally(() => udp.close());
      assert.deepEqual(reply, result);
      const socket = connect(server.port, '127.0.0.1');
      const length = Buffer.alloc(2);
      length.writeUInt16BE(query.length);
      socket.setTimeout(2000, () => socket.destroy(new Error('TCP DNS timed out')));
      const tcp = await new Promise((resolve, reject) => {
        socket.once('error', reject);
        socket.once('connect', () => socket.write(Buffer.concat([length, query])));
        let data = Buffer.alloc(0);
        socket.on('data', (chunk) => {
          data = Buffer.concat([data, chunk]);
          if (data.length >= result.length + 2) resolve(data);
        });
      }).finally(() => socket.destroy());
      assert.equal(tcp.readUInt16BE(0), result.length);
      assert.deepEqual(tcp.subarray(2), result);
  } finally {
    await server.close();
  }
});
