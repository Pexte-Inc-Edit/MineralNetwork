import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateWireGuardKey } from '../../packages/mineral-vpn/index.mjs';
import { generateIdentity, sign } from '../../packages/mineral-protocol/index.mjs';

export async function vpnFixture(now = Date.now()) {
  const root = await generateIdentity();
  const networkId = 'mineral-test';
  const interval = {
    issuedAt: new Date(now - 1000).toISOString(),
    expiresAt: new Date(now + 10 * 60 * 1000).toISOString(),
  };
  const metadata = {
    protocolVersion: 1, networkId, ipv4Cidr: '100.109.0.0/24', ipv6Cidr: 'fd42:f1bf:3c10:1::/64', ...interval,
  };
  const a = { ...await generateIdentity(), wireguard: generateWireGuardKey() };
  const b = { ...await generateIdentity(), wireguard: generateWireGuardKey() };
  const c = { ...await generateIdentity(), wireguard: generateWireGuardKey() };
  async function lease(identity, slot, tier, endpoint) {
    const unsigned = {
      protocolVersion: 1, networkId, nodeId: identity.id, publicKey: identity.publicKey,
      wireguardPublicKey: identity.wireguard.publicKey, endpoint: null, vpnEndpoint: endpoint,
      ipv4: '100.109.0.' + slot, ipv6: 'fd42:f1bf:3c10:1::' + slot, tier, status: 'active', ...interval,
    };
    return { ...unsigned, signature: await sign(root.privateKey, { purpose: 'node-lease', lease: unsigned }) };
  }
  const [leaseA, leaseB, leaseC, leaseAWithoutEndpoint] = await Promise.all([
    lease(a, 2, 3, '10.200.1.2:51880'),
    lease(b, 3, 3, '10.200.2.2:51880'),
    lease(c, 4, 2, '10.200.2.3:51881'),
    lease(a, 2, 3, null),
  ]);
  const settings = {
    protocolVersion: 1, networkId, rootPublicKey: root.publicKey, level: 1, listenPort: 51880,
    metadata: { ...metadata, signature: await sign(root.privateKey, { purpose: 'network-metadata', metadata }) },
  };
  const profileA = { ...settings, localLease: leaseA, peers: [leaseB] };
  const profileB = {
    ...settings, localLease: leaseB, peers: [leaseA],
    inbound: [{ nodeIds: [a.id], port: 30049, protocol: 'tcp' },
      ...['tcp', 'udp'].map((protocol) => ({ nodeIds: [a.id], port: 30047, protocol }))],
  };
  return { a, b, c, leaseC, profileA, profileB, root, leaseAWithoutEndpoint };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const directory = process.argv[2];
  const fixture = await vpnFixture();
  const relay = {
    rootPublicKey: fixture.root.publicKey,
    networkId: fixture.profileA.networkId,
    localLease: fixture.leaseC,
    participants: [fixture.profileA.localLease, fixture.profileB.localLease],
    pairs: [[fixture.a.id, fixture.b.id]],
    host: '0.0.0.0',
    port: 9443,
  };
  // One reachable responder learns the initiator's underlay endpoint during the direct test.
  const directA = { ...fixture.profileA, localLease: fixture.leaseAWithoutEndpoint };
  const directB = { ...fixture.profileB, peers: [fixture.leaseAWithoutEndpoint] };
  for (const [name, content] of [
    ['a.identity', fixture.a], ['b.identity', fixture.b], ['a.json', directA], ['b.json', directB],
    ['r.identity', fixture.c], ['r.json', relay],
  ]) {
    writeFileSync(join(directory, name), JSON.stringify(content) + '\n', { mode: 0o600, flag: 'wx' });
  }
}
