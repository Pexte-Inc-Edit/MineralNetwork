import { randomBytes } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { isIP } from 'node:net';
import { connect } from 'node:tls';
import { sign, verify, verifyNodeLease } from '../mineral-protocol/index.mjs';
import { tierAllowed } from '../mineral-vpn/index.mjs';
import { frames, isTunnelDatagram, jsonFrame, randomNoncePattern, sendFrame, sendJson, tunnelFrame } from './framing.mjs';

export async function startRelayLinks(policy, options, identity, trust, extraTLS = {}) {
  const { peers: ids, lease, host, port, strategy = 'relay' } = options;
  if (typeof host !== 'string' || !/^[a-zA-Z0-9:.\-]{1,253}$/.test(host) || !Number.isInteger(port) ||
      port < 1 || port > 65535 || !['relay', 'fallback'].includes(strategy) ||
      !policy.listenPort || !Array.isArray(ids) || !ids.length ||
      ids.length > policy.peers.length || new Set(ids).size !== ids.length ||
      !ids.every((id) => policy.peers.some((peer) => peer.nodeId === id))) {
    throw new Error('Relay requires explicit allowed peers, a TLS host and a fixed WireGuard port');
  }
  const { networkId, rootPublicKey } = trust;
  await verifyNodeLease(lease, rootPublicKey, networkId);
  if (lease.status !== 'active' || !tierAllowed(policy.level, lease.tier) ||
      lease.nodeId === identity.id || ids.includes(lease.nodeId)) throw new Error('Relay tier or identity is prohibited');
  const proxies = new Map();
  let socket;
  let reconnect;
  let ready = false;
  let closed = false;
  const expiresAt = Math.min(policy.expiresAt, Date.parse(lease.expiresAt));
  const close = async () => {
    closed = true;
    clearTimeout(reconnect);
    socket?.destroy();
    await Promise.all([...proxies.values()].map((proxy) => new Promise((resolve) => proxy.close(resolve))));
  };
  try {
    for (const id of ids) {
      const proxy = createSocket('udp4');
      await new Promise((resolve, reject) => {
        proxy.once('error', reject);
        proxy.bind(0, '127.0.0.1', resolve);
      });
      proxies.set(id, proxy);
      const target = Buffer.from(id, 'hex');
      proxy.on('message', (bytes, source) => {
        if (ready && Date.now() < expiresAt && source.address === '127.0.0.1' &&
            source.port === policy.listenPort && isTunnelDatagram(bytes)) {
          sendFrame(socket, tunnelFrame, Buffer.concat([target, bytes]));
        }
      });
    }
  } catch (error) {
    await close();
    throw error;
  }

  function dial() {
    if (closed || Date.now() >= expiresAt) return;
    const connection = connect({
      ...extraTLS, host, port, rejectUnauthorized: true, minVersion: 'TLSv1.3',
      ...(isIP(host) ? {} : { servername: host }),
    });
    socket = connection;
    connection.setNoDelay(true);
    connection.on('error', () => connection.destroy());
    connection.setTimeout(6000, () => connection.destroy());
    const clientNonce = randomBytes(24).toString('hex');
    let challenged = false;
    connection.once('secureConnect', () => {
      sendJson(connection, { kind: 'hello', clientNonce, nodeId: identity.id });
    });
    const timeout = setTimeout(() => { if (!ready) connection.destroy(); }, 6000);
    const keepalive = setInterval(() => { if (ready) sendJson(connection, { kind: 'ping' }); }, 20_000);
    connection.once('close', () => {
      ready = false;
      clearTimeout(timeout);
      clearInterval(keepalive);
      if (!closed) reconnect = setTimeout(dial, 1500);
    });
    frames(connection, async (type, frame) => {
      if (Date.now() >= expiresAt) return connection.destroy();
      if (ready) {
        if (type === jsonFrame && frame.toString('utf8') === '{"kind":"pong"}') return;
        const data = frame.subarray(32);
        if (type !== tunnelFrame || !isTunnelDatagram(data)) return connection.destroy();
        const proxy = proxies.get(frame.subarray(0, 32).toString('hex'));
        proxy?.send(data, policy.listenPort, '127.0.0.1', () => {});
        return;
      }
      if (type !== jsonFrame) return connection.destroy();
      const message = JSON.parse(frame.toString('utf8'));
      if (!challenged && message.kind === 'challenge' && randomNoncePattern.test(message.serverNonce)) {
        const fields = { networkId, relayId: lease.nodeId, nodeId: identity.id, clientNonce, serverNonce: message.serverNonce };
        if (!await verify(lease.publicKey, { purpose: 'relay-server', ...fields }, message.signature)) return connection.destroy();
        challenged = true;
        sendJson(connection, { kind: 'auth', signature: await sign(identity.privateKey, { purpose: 'relay-client', ...fields }) });
      } else if (challenged && message.kind === 'ready') {
        ready = true;
        connection.setTimeout(60_000);
      } else {
        connection.destroy();
      }
    });
  }
  dial();
  const fallback = [];
  const selected = policy.peers.map((peer) => {
    const proxy = proxies.get(peer.nodeId);
    if (!proxy) return peer;
    const endpoint = '127.0.0.1:' + proxy.address().port;
    if (strategy === 'fallback' && peer.vpnEndpoint) {
      fallback.push({ publicKey: peer.wireguardPublicKey, direct: peer.vpnEndpoint, relay: endpoint });
      return peer;
    }
    return { ...peer, vpnEndpoint: endpoint, relayTransport: true };
  });
  return { policy: { ...policy, peers: selected, expiresAt }, close, fallback, isReady: () => ready };
}
