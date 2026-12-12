import { createSocket } from 'node:dgram';
import { createServer } from 'node:net';
import { ipBytes } from '../mineral-vpn/ip.mjs';
import { verifySiteRecord } from '../mineral-protocol/index.mjs';

const base32 = 'abcdefghijklmnopqrstuvwxyz234567';
const supported = /^[a-z0-9-]+$/;
const A = 1;
const AAAA = 28;
const SRV = 33;

export function peerLabel(nodeId) {
  if (!/^[a-f0-9]{64}$/.test(nodeId)) throw new Error('Invalid DNS peer identity');
  let label = '';
  let leftover = 0;
  let count = 0;
  for (const byte of Buffer.from(nodeId, 'hex')) {
    leftover = (leftover << 8) | byte;
    count += 8;
    while (count >= 5) {
      count -= 5;
      label += base32[(leftover >> count) & 31];
    }
    leftover &= (1 << count) - 1;
  }
  if (count) label += base32[leftover << (5 - count)];
  return label;
}

function secondsUntil(expiresAt) {
  return Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
}

export async function createZone(policy, rootPublicKey, networkId) {
  const options = policy.dns ?? {};
  const records = new Map();
  const tiersById = new Map();
  const expiresAt = policy.expiresAt;
  const peers = [policy.local, ...policy.peers];
  for (const peer of peers) {
    const host = peerLabel(peer.nodeId) + '.free.mineral';
    const ipData = new Map([[A, ipBytes(peer.ipv4, 4)], [AAAA, ipBytes(peer.ipv6, 6)]]);
    records.set(host, { expiresAt, data: ipData });
    tiersById.set(peer.nodeId, { host, peer, ipData });
  }
  const services = options.services ?? [];
  if (!Array.isArray(services) || services.length > 256) throw new Error('Too many internal services');
  for (const service of services) {
    const target = tiersById.get(service.nodeId);
    if (typeof service.service !== 'string' || !supported.test(service.service) || service.service.length > 48 ||
        !['tcp', 'udp'].includes(service.protocol) || !Number.isInteger(service.port) ||
        service.port < 1 || service.port > 65535) throw new Error('Invalid internal service');
    if (!target) continue;
    const name = '_' + service.service + '._' + service.protocol + '.' + target.host;
    const prefix = Buffer.alloc(6);
    prefix.writeUInt16BE(service.port, 4);
    if (records.has(name)) throw new Error('Duplicate internal service record');
    records.set(name, {
      expiresAt, data: new Map([[SRV, Buffer.concat([prefix, encodeName(target.host)])]]),
    });
  }
  const sites = options.sites ?? [];
  if (!Array.isArray(sites) || sites.length > 128) throw new Error('Too many signed site mappings');
  for (const { record, nodeId } of sites) {
    await verifySiteRecord(record, rootPublicKey, networkId);
    const target = tiersById.get(nodeId);
    if (!target || target.peer.tier !== 2 || record.unpublished) continue;
    if (records.has(record.manifest.address)) throw new Error('Duplicate signed site mapping');
    records.set(record.manifest.address, {
      expiresAt: Math.min(expiresAt, Date.parse(record.expiresAt)), data: target.ipData,
    });
  }
  return records;
}

function encodeName(name) {
  const labels = name.split('.').map((label) => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)]));
  return Buffer.concat([...labels, Buffer.from([0])]);
}

function decodeQuestion(packet) {
  let offset = 12;
  const labels = [];
  for (;;) {
    const length = packet[offset++];
    if (length === 0) break;
    if (!length || length > 63 || offset + length >= packet.length || offset > 255) return null;
    const label = packet.subarray(offset, offset + length).toString('latin1').toLowerCase();
    if (!/^[_a-z0-9-]+$/.test(label)) return null;
    labels.push(label);
    offset += length;
  }
  if (offset + 4 > packet.length || offset > 267) return null;
  return {
    name: labels.join('.'), type: packet.readUInt16BE(offset),
    klass: packet.readUInt16BE(offset + 2), end: offset + 4,
  };
}

export function answerDNS(packet, records) {
  if (packet.length < 12 || packet.length > 4096 || packet.readUInt16BE(2) & 0x8000) return null;
  const question = decodeQuestion(packet);
  const flags = packet.readUInt16BE(2);
  const internal = question && /(?:^|\.)(mineral|pexte)$/.test(question.name);
  let status = 0;
  let response = Buffer.alloc(0);
  if (packet.readUInt16BE(4) !== 1 || packet.readUInt16BE(6) || packet.readUInt16BE(8) || !question) {
    status = 1;
  } else if (flags & 0x7800) {
    status = 4;
  } else if (!internal || question.klass !== 1) {
    status = 5;
  } else {
    const record = records.get(question.name);
    const ttl = record ? Math.min(30, secondsUntil(record.expiresAt)) : 0;
    const data = ttl ? record.data.get(question.type) : undefined;
    if (!ttl) status = 3;
    if (data) {
      const header = Buffer.alloc(12);
      header.writeUInt16BE(0xc00c, 0);
      header.writeUInt16BE(question.type, 2);
      header.writeUInt16BE(1, 4);
      header.writeUInt32BE(ttl, 6);
      header.writeUInt16BE(data.length, 10);
      response = Buffer.concat([header, data]);
    }
  }
  const header = Buffer.alloc(12);
  header.writeUInt16BE(packet.readUInt16BE(0));
  header.writeUInt16BE(0x8000 | (flags & 0x7900) | (internal ? 0x0400 : 0) | status, 2);
  header.writeUInt16BE(question ? 1 : 0, 4);
  header.writeUInt16BE(response.length ? 1 : 0, 6);
  return Buffer.concat([header, packet.subarray(12, question?.end ?? 12), response]);
}

export async function listenDNS(records, host, port) {
  const udp = createSocket('udp4');
  const clients = new Set();
  const tcp = createServer((socket) => {
    if (clients.size >= 64) return socket.destroy();
    clients.add(socket);
    socket.once('close', () => clients.delete(socket));
    socket.on('error', () => socket.destroy());
    socket.setTimeout(3000, () => socket.destroy());
    let pending = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      if (chunk.length + pending.length > 8192) return socket.destroy();
      pending = Buffer.concat([pending, chunk]);
      while (pending.length >= 2) {
        const size = pending.readUInt16BE();
        if (size < 12 || size > 4096) return socket.destroy();
        if (pending.length < size + 2) return;
        const reply = answerDNS(pending.subarray(2, size + 2), records);
        pending = pending.subarray(size + 2);
        if (!reply) return socket.destroy();
        const length = Buffer.alloc(2);
        length.writeUInt16BE(reply.length);
        if (!socket.write(Buffer.concat([length, reply]))) return socket.destroy();
      }
    });
  });
  udp.on('message', (packet, info) => {
    const reply = answerDNS(packet, records);
    if (reply) udp.send(reply, info.port, info.address, () => {});
  });
  try {
    await new Promise((resolve, reject) => {
      udp.once('error', reject);
      udp.bind(port, host, resolve);
    });
    await new Promise((resolve, reject) => {
      tcp.once('error', reject);
      tcp.listen(udp.address().port, host, resolve);
    });
  } catch (error) {
    udp.close();
    throw error;
  }
  return {
    port: udp.address().port,
    close: async () => {
      for (const socket of clients) socket.destroy();
      await Promise.all([
        new Promise((resolve) => udp.close(resolve)),
        new Promise((resolve) => tcp.close(resolve)),
      ]);
    },
  };
}
