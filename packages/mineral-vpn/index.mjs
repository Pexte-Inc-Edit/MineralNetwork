import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { verifyNetworkMetadata, verifyNodeLease } from '../mineral-protocol/index.mjs';
import { contains, ipValue, parseCIDR, parseEndpoint } from './ip.mjs';

export const tunnelName = 'mineralvpn';
const idPattern = /^[a-f0-9]{64}$/;
const windowsAck = 'firewall-reviewed';

export function tierAllowed(level, tier) {
  return (tier === 2 && level >= 2 && level <= 5) ||
    (tier === 3 && level >= 1 && level <= 4);
}

export function preferredTiers(level) {
  if (!Number.isInteger(level) || level < 1 || level > 5) throw new Error('Invalid security level');
  if (level === 1) return [3];
  if (level === 2) return [3, 2];
  if (level === 5) return [2];
  return [2, 3];
}

function keyBytes(key) {
  if (typeof key !== 'string' || !/^[a-zA-Z0-9+/]{43}=$/.test(key)) throw new Error('Invalid WireGuard key');
  const bytes = Buffer.from(key, 'base64');
  if (bytes.toString('base64') !== key || !bytes.some(Boolean)) throw new Error('Invalid WireGuard key');
  return bytes;
}

export function wireGuardPublicKey(privateKey) {
  const prefix = Buffer.from('302e020100300506032b656e04220420', 'hex');
  const key = createPrivateKey({ key: Buffer.concat([prefix, keyBytes(privateKey)]), format: 'der', type: 'pkcs8' });
  return Buffer.from(createPublicKey(key).export({ format: 'jwk' }).x, 'base64url').toString('base64');
}

export function generateWireGuardKey() {
  const bytes = randomBytes(32);
  bytes[0] &= 248;
  bytes[31] = (bytes[31] & 127) | 64;
  const privateKey = bytes.toString('base64');
  return { privateKey, publicKey: wireGuardPublicKey(privateKey) };
}

function validTime(value, name) {
  const time = Date.parse(value);
  if (typeof value !== 'string' || !Number.isFinite(time)) throw new Error('Invalid ' + name);
  return time;
}

function overlayPools(metadata) {
  const ipv4 = parseCIDR(metadata.ipv4Cidr, 4);
  const ipv6 = parseCIDR(metadata.ipv6Cidr, 6);
  const privateIPv4 = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
  const privateRanges = privateIPv4.map((cidr) => parseCIDR(cidr, 4));
  if (ipv4.prefix < 10 || ipv4.prefix > 30 || ipv6.prefix !== 64 ||
      !privateRanges.some((range) => contains(range, ipv4.first) && contains(range, ipv4.last)) ||
      ipv6.first >> 120n !== 253n) throw new Error('Disallowed overlay address space');
  return { ipv4, ipv6 };
}

function validateAddresses(lease, pools, used) {
  const ipv4 = ipValue(lease.ipv4, 4);
  const ipv6 = ipValue(lease.ipv6, 6);
  if (ipv4 <= pools.ipv4.first || ipv4 >= pools.ipv4.last ||
      ipv6 <= pools.ipv6.first || ipv6 > pools.ipv6.last) throw new Error('Invalid overlay assignment');
  keyBytes(lease.wireguardPublicKey);
  for (const value of [lease.nodeId, lease.wireguardPublicKey, '4:' + ipv4, '6:' + ipv6]) {
    if (used.has(value)) throw new Error('Duplicate overlay identity, key or address');
    used.add(value);
  }
}

export async function loadPolicy(config, identity, { now = Date.now(), platform = process.platform } = {}) {
  if (config.protocolVersion !== 1 || typeof config.networkId !== 'string' ||
      typeof config.rootPublicKey !== 'string' || !Array.isArray(config.peers) ||
      config.peers.length > 256) throw new Error('Invalid VPN configuration');
  const level = config.level ?? 5;
  const tiers = preferredTiers(level);
  await verifyNetworkMetadata(config.metadata, config.rootPublicKey, config.networkId, now);
  const pools = overlayPools(config.metadata);
  const local = config.localLease;
  await verifyNodeLease(local, config.rootPublicKey, config.networkId, now);
  if (local.status !== 'active' || local.nodeId !== identity.id || local.publicKey !== identity.publicKey ||
      identity.wireguard.publicKey !== local.wireguardPublicKey ||
      wireGuardPublicKey(identity.wireguard.privateKey) !== local.wireguardPublicKey) {
    throw new Error('Local lease does not match the active client identity');
  }
  const used = new Set();
  validateAddresses(local, pools, used);
  const peers = [];
  for (const lease of config.peers) {
    await verifyNodeLease(lease, config.rootPublicKey, config.networkId, now);
    if (lease.status !== 'active' || !tierAllowed(level, lease.tier) || !lease.wireguardPublicKey) continue;
    validateAddresses(lease, pools, used);
    if (lease.nodeId === local.nodeId) throw new Error('Local node cannot be a peer');
    peers.push({ ...lease, vpnEndpoint: parseEndpoint(lease.vpnEndpoint, pools) });
  }
  peers.sort((left, right) => tiers.indexOf(left.tier) - tiers.indexOf(right.tier));
  const listenPort = config.listenPort ?? 0;
  if (!Number.isInteger(listenPort) || listenPort < 0 || listenPort > 65535) throw new Error('Invalid listen port');
  if (local.vpnEndpoint && !listenPort) throw new Error('An advertised endpoint requires a fixed listen port');
  parseEndpoint(local.vpnEndpoint, pools);
  const inbound = config.inbound ?? [];
  if (!Array.isArray(inbound) || inbound.length > 32) throw new Error('Invalid inbound options');
  const available = new Set(peers.map(({ nodeId }) => nodeId));
  for (const rule of inbound) {
    if (!['tcp', 'udp'].includes(rule.protocol) || !Number.isInteger(rule.port) || rule.port < 1 || rule.port > 65535 ||
        !Array.isArray(rule.nodeIds) || !rule.nodeIds.length || rule.nodeIds.length > 256 ||
        !rule.nodeIds.every((id) => idPattern.test(id))) throw new Error('Invalid inbound authorization');
  }
  if (platform === 'win32' && config.windowsPolicy !== windowsAck) throw new Error('Windows firewall review is required');
  if (config.allowPing !== undefined && typeof config.allowPing !== 'boolean') throw new Error('Invalid ping option');
  const expiresAt = Math.min(
    validTime(config.metadata.expiresAt, 'metadata expiry'),
    validTime(local.expiresAt, 'local lease expiry'),
    ...peers.map((peer) => validTime(peer.expiresAt, 'peer lease expiry')),
  );
  return {
    local, peers, pools, level, expiresAt, listenPort,
    inbound: inbound.map((rule) => ({
      ...rule,
      nodeIds: [...new Set(rule.nodeIds.filter((id) => available.has(id)))],
    })),
    dns: config.dns, allowPing: config.allowPing === true,
    privateKey: identity.wireguard.privateKey,
  };
}

export function wireGuardConfig(policy, platform) {
  const lines = ['[Interface]', 'PrivateKey = ' + policy.privateKey];
  if (policy.listenPort) lines.push('ListenPort = ' + policy.listenPort);
  if (platform === 'win32') {
    lines.push('Address = ' + policy.local.ipv4 + '/32, ' + policy.local.ipv6 + '/128');
    lines.push('MTU = 1280');
  }
  for (const peer of policy.peers) {
    lines.push('', '[Peer]', 'PublicKey = ' + peer.wireguardPublicKey);
    lines.push('AllowedIPs = ' + peer.ipv4 + '/32, ' + peer.ipv6 + '/128');
    if (peer.vpnEndpoint) {
      lines.push('Endpoint = ' + peer.vpnEndpoint);
      if (!peer.relayTransport) lines.push('PersistentKeepalive = 25');
    }
  }
  return lines.join('\n') + '\n';
}
