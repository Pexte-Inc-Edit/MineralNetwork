import { randomBytes } from 'node:crypto';
import { createServer } from 'node:tls';
import { publicKeyId, sign, verify, verifyNodeLease } from '../mineral-protocol/index.mjs';
import {
  frames, isTunnelDatagram, jsonFrame, nodeIdPattern, randomNoncePattern, sendFrame, sendJson, tunnelFrame,
} from './framing.mjs';

export async function listenRelay(settings, identity, tls, now = Date.now()) {
  const { networkId, rootPublicKey, localLease, participants, pairs, host = '127.0.0.1', port = 9443 } = settings;
  await verifyNodeLease(localLease, rootPublicKey, networkId, now);
  if (localLease.status !== 'active' || identity.id !== localLease.nodeId ||
      await publicKeyId(identity.publicKey) !== localLease.nodeId) throw new Error('Invalid MineralRelay identity');
  const phrase = { purpose: 'relay-local-key', networkId, relayId: identity.id };
  if (!await verify(identity.publicKey, phrase, await sign(identity.privateKey, phrase))) {
    throw new Error('MineralRelay identity private key is invalid');
  }
  if (!Array.isArray(participants) || participants.length > 256 || !Array.isArray(pairs) || pairs.length > 4096 ||
      !Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid MineralRelay limits');
  const catalog = new Map();
  for (const participant of participants) {
    await verifyNodeLease(participant, rootPublicKey, networkId, now);
    if (participant.status !== 'active' || !participant.wireguardPublicKey || participant.nodeId === identity.id ||
        catalog.has(participant.nodeId)) throw new Error('Invalid or duplicate relay participant');
    catalog.set(participant.nodeId, participant);
  }
  const links = new Map();
  for (const [left, right] of pairs) {
    if (!catalog.has(left) || !catalog.has(right) || left === right) throw new Error('Invalid relay pair');
    for (const [source, destination] of [[left, right], [right, left]]) {
      if (!links.has(source)) links.set(source, new Set());
      links.get(source).add(destination);
    }
  }
  const credentialsExpireAt = Date.parse(localLease.expiresAt);
  const sockets = new Set();
  const sessions = new Map();
  const server = createServer({ ...tls, minVersion: 'TLSv1.3', handshakeTimeout: 5000 }, (socket) => {
    sockets.add(socket);
    socket.setNoDelay(true);
    socket.on('error', () => socket.destroy());
    socket.once('close', () => {
      sockets.delete(socket);
      if (sessions.get(participant?.nodeId) === socket) sessions.delete(participant.nodeId);
    });
    const connectedAt = Date.now();
    socket.setTimeout(6000, () => socket.destroy());
    const timeout = setTimeout(() => { if (!ready) socket.destroy(); }, 6000);
    socket.once('close', () => clearTimeout(timeout));
    let participant;
    let authFields;
    let ready = false;
    let activeUntil;
    let allowance = 1_048_576;
    let measuredAt = connectedAt;
    let lastPing = 0;
    frames(socket, async (type, data) => {
      const time = Date.now();
      if (time >= credentialsExpireAt || (participant && time >= activeUntil)) return socket.destroy();
      if (ready) {
        if (type === jsonFrame && data.toString('utf8') === '{"kind":"ping"}') {
          if (time - lastPing >= 2000) sendJson(socket, { kind: 'pong' });
          lastPing = time;
          return;
        }
        if (type !== tunnelFrame || !isTunnelDatagram(data.subarray(32))) return socket.destroy();
        allowance = Math.min(1_048_576, allowance + (time - measuredAt) * 256);
        measuredAt = time;
        if (data.length > allowance) return;
        allowance -= data.length;
        const destination = data.subarray(0, 32).toString('hex');
        const target = sessions.get(destination);
        if (!links.get(participant.nodeId)?.has(destination) || !target ||
            time >= Date.parse(catalog.get(destination).expiresAt)) return;
        const forwarded = Buffer.concat([Buffer.from(participant.nodeId, 'hex'), data.subarray(32)]);
        sendFrame(target, tunnelFrame, forwarded);
        return;
      }
      if (type !== jsonFrame || time - connectedAt >= 6000) return socket.destroy();
      const message = JSON.parse(data.toString('utf8'));
      if (!authFields && message.kind === 'hello') {
        if (!nodeIdPattern.test(message.nodeId) || !randomNoncePattern.test(message.clientNonce) ||
            !links.has(message.nodeId)) return socket.destroy();
        participant = catalog.get(message.nodeId);
        activeUntil = Math.min(credentialsExpireAt, Date.parse(participant.expiresAt));
        if (time >= activeUntil) return socket.destroy();
        authFields = {
          networkId, relayId: identity.id, nodeId: participant.nodeId,
          clientNonce: message.clientNonce, serverNonce: randomBytes(24).toString('hex'),
        };
        sendJson(socket, {
          kind: 'challenge', serverNonce: authFields.serverNonce,
          signature: await sign(identity.privateKey, { purpose: 'relay-server', ...authFields }),
        });
      } else if (authFields && message.kind === 'auth' && await verify(participant.publicKey,
        { purpose: 'relay-client', ...authFields }, message.signature)) {
        sessions.get(participant.nodeId)?.destroy();
        sessions.set(participant.nodeId, socket);
        ready = true;
        socket.setTimeout(60_000);
        const expires = setTimeout(() => socket.destroy(), activeUntil - Date.now());
        socket.once('close', () => clearTimeout(expires));
        sendJson(socket, { kind: 'ready' });
      } else {
        socket.destroy();
      }
    });
  });
  server.maxConnections = Math.max(8, participants.length + 8);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  return {
    port: server.address().port,
    close: () => new Promise((resolve) => {
      for (const socket of sockets) socket.destroy();
      server.close(resolve);
    }),
  };
}
