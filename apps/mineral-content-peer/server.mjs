import { createServer as createHTTP } from 'node:http';
import { createServer as createHTTPS } from 'node:https';
import { mkdir, readFile, unlink, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isAddress, sign, siteIdFor, verify, verifyNodeLease, verifySiteRecord } from '../../packages/mineral-protocol/index.mjs';
import { MineralClient } from '../../packages/mineral-sdk-ts/index.mjs';
import { FileContentStore } from '../../packages/mineral-storage/index.mjs';
import { readClientIdentity } from '../../packages/mineral-vpn/identity.mjs';
import { openState } from '../pexte-server/state.mjs';

const MiB = 1024 * 1024;
const localHosts = new Set(['127.0.0.1', '::1']);
const now = () => new Date().toISOString();

function selectAddresses(config) {
  if (config.redistribute !== true) throw new Error('Peer distribution requires explicit opt-in');
  if (!Array.isArray(config.siteAddresses)) throw new Error('Select between one and 32 valid site addresses');
  const addresses = new Set(config.siteAddresses);
  if (addresses.size < 1 || addresses.size > 32 || [...addresses].some((name) => !isAddress(name))) {
    throw new Error('Select between one and 32 valid site addresses');
  }
  return addresses;
}

async function openPeer(config, addresses) {
  const quota = config.maxStorageBytes ?? 128 * MiB;
  if (!Number.isSafeInteger(quota) || quota < 1) throw new Error('Invalid peer storage quota');
  await mkdir(config.storageDir, { recursive: true, mode: 0o700 });
  const lock = join(config.storageDir, 'server.lock');
  await writeFile(lock, `${process.pid}\n`, { flag: 'wx', mode: 0o600 });
  let state;
  async function close() {
    try { state?.close(); }
    finally { await unlink(lock); }
  }
  try {
    state = openState(join(config.storageDir, 'inventory.sqlite'));
    if (state.getMeta('network')) throw new Error('Peer storage requires a separate directory from PexteServer');
    const binding = state.getMeta('peer-trust');
    if (binding && (binding.networkId !== config.networkId || binding.rootPublicKey !== config.rootPublicKey)) {
      throw new Error('Peer storage is bound to another network or root key');
    }
    state.setMeta('peer-trust', { networkId: config.networkId, rootPublicKey: config.rootPublicKey });
    const store = await new FileContentStore(join(config.storageDir, 'blobs'), { maxStorageBytes: quota, maxBlobBytes: 16 * MiB }).initialize();
    return { addresses, state, store, close };
  } catch (error) { await close(); throw error; }
}

export async function cacheSites(config) {
  const addresses = selectAddresses(config);
  const client = new MineralClient({ origin: config.sourceOrigin, networkId: config.networkId, rootPublicKey: config.rootPublicKey });
  await client.getServerLease();
  const peer = await openPeer(config, addresses);
  const result = { cached: [], unavailable: [] };
  try {
    for (const address of peer.addresses) {
      try {
        const record = await client.site(await siteIdFor(config.networkId, address));
        const current = peer.state.accept(record);
        if (!current || !record.manifest.redistribution) {
          result.unavailable.push(address);
          continue;
        }
        for (const file of record.manifest.files) {
          if (await peer.store.has(file.hash, file.size)) continue;
          await peer.store.put(file.hash, [await client.blob(file.hash, file.size)], file.size);
        }
        peer.state.accept(record, true);
        result.cached.push(address);
      } catch { result.unavailable.push(address); }
    }
  } finally { await peer.close(); }
  return result;
}

function sendJSON(response, status, value) {
  const body = JSON.stringify(value);
  response.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  response.end(body);
}

export async function createContentPeer(config) {
  const addresses = selectAddresses(config);
  const { networkId, rootPublicKey } = config;
  const rawLease = config.lease ?? JSON.parse(await readFile(config.leaseFile, 'utf8'));
  const lease = await verifyNodeLease(rawLease, rootPublicKey, networkId);
  const host = config.host ?? '127.0.0.1';
  if (lease.tier !== 3 || lease.status !== 'active' || !lease.endpoint || lease.endpoint !== config.publicOrigin) {
    throw new Error('An active tier-3 lease for the exact peer origin is required');
  }
  const identity = config.identity ?? readClientIdentity(config.serverKeyFile);
  const challenge = { purpose: 'content-peer-local-key-check', networkId, endpoint: lease.endpoint };
  if (identity.publicKey !== lease.publicKey || !(await verify(lease.publicKey, challenge, await sign(identity.privateKey, challenge)))) {
    throw new Error('The configured peer key must match the signed lease');
  }
  if (!localHosts.has(host) && (!config.tls || (host !== lease.ipv4 && host !== lease.ipv6))) {
    throw new Error('Bind to the leased virtual interface using TLS, or use loopback for local testing');
  }
  const endpoint = new URL(lease.endpoint);
  if ((endpoint.protocol === 'https:') !== Boolean(config.tls) ||
      (endpoint.protocol === 'http:' && endpoint.hostname.replace(/^\[|\]$/gu, '') !== host)) {
    throw new Error('Peer listener transport must match the signed origin');
  }
  const origins = new Set((config.corsOrigins ?? []).map((value) => {
    const url = new URL(value);
    if (url.origin !== value || !['http:', 'https:'].includes(url.protocol)) throw new Error('CORS requires exact HTTP origins');
    return value;
  }));
  const tls = config.tls && { key: await readFile(config.tls.keyFile), cert: await readFile(config.tls.certFile), minVersion: 'TLSv1.2' };
  const resources = await openPeer(config, addresses);
  const records = new Map();
  const blobs = new Map();
  try {
    for (const address of resources.addresses) {
      const id = await siteIdFor(networkId, address);
      const cached = resources.state.getSite(id);
      if (!cached) continue;
      const record = await verifySiteRecord(cached.record, rootPublicKey, networkId).catch(() => null);
      if (!record) continue;
      records.set(id, { record, ready: cached.available && record.manifest.redistribution && !record.unpublished });
      if (cached.available && record.manifest.redistribution && !record.unpublished) {
        for (const file of record.manifest.files) {
          if (!blobs.has(file.hash)) blobs.set(file.hash, []);
          blobs.get(file.hash).push({ size: file.size, expiresAt: record.expiresAt });
        }
      }
    }
  } catch (error) { await resources.close(); throw error; }
  let active = 0;
  let minute = -1;
  let transferred = 0;
  const options = { headersTimeout: 5000, requestTimeout: 8000, keepAliveTimeout: 2000, maxHeaderSize: 8192 };
  const handler = async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (origins.has(req.headers.origin)) {
      res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
      res.setHeader('Vary', 'Origin');
    }
    active += 1;
    try {
      if (active > 8) return sendJSON(res, 503, { error: { code: 'PEER_BUSY' } });
      if (lease.expiresAt <= now()) return sendJSON(res, 503, { error: { code: 'LEASE_EXPIRED' } });
      if (req.method === 'OPTIONS' && origins.has(req.headers.origin)) return res.writeHead(204, { 'Access-Control-Allow-Methods': 'GET, HEAD' }).end();
      if (!['GET', 'HEAD'].includes(req.method)) return sendJSON(res, 405, { error: { code: 'READ_ONLY' } });
      const { pathname } = new URL(req.url, 'http://peer.invalid');
      if (pathname === '/v1/server/lease') return sendJSON(res, 200, lease);
      const resolveName = /^\/v1\/resolve\/([a-z0-9.-]+)$/u.exec(pathname);
      if (resolveName && resources.addresses.has(resolveName[1])) {
        const entry = records.get(await siteIdFor(networkId, resolveName[1]));
        if (entry?.ready && entry.record.expiresAt > now()) return sendJSON(res, 200, entry.record);
      }
      const byID = /^\/v1\/sites\/([a-f0-9]{64})$/u.exec(pathname);
      if (byID) {
        const entry = records.get(byID[1]);
        if (entry && entry.record.expiresAt > now()) return sendJSON(res, 200, entry.record);
      }
      const byHash = /^\/v1\/blobs\/([a-f0-9]{64})$/u.exec(pathname);
      if (byHash) {
        const reference = blobs.get(byHash[1])?.find(({ expiresAt }) => expiresAt > now());
        if (reference) {
          const currentWindow = Math.floor(Date.now() / 60_000);
          if (currentWindow !== minute) { minute = currentWindow; transferred = 0; }
          if (transferred + reference.size > 64 * MiB) return sendJSON(res, 429, { error: { code: 'PEER_LIMIT' } });
          if (req.method === 'GET') transferred += reference.size;
          const bytes = await resources.store.read(byHash[1], reference.size);
          res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment',
            'Content-Length': reference.size, 'Content-Security-Policy': "default-src 'none'; sandbox" });
          return res.end(req.method === 'HEAD' ? undefined : bytes);
        }
      }
      return sendJSON(res, 404, { error: { code: 'NOT_CACHED' } });
    } catch {
      if (!res.headersSent && !res.destroyed) return sendJSON(res, 503, { error: { code: 'PEER_UNAVAILABLE' } });
      res.destroy();
    } finally { active -= 1; }
  };
  let server;
  try { server = tls ? createHTTPS({ ...options, ...tls }, handler) : createHTTP(options, handler); }
  catch (error) { await resources.close(); throw error; }
  server.maxConnections = 24;
  server.setTimeout(10_000);
  server.closed = new Promise((done) => {
    server.once('close', () => { void resources.close().catch(() => {}).finally(done); });
  });
  return server;
}

async function run([action, path]) {
  if (!['cache', 'serve'].includes(action) || !path) throw new Error('Usage: server.mjs cache|serve <config.json>');
  const config = JSON.parse(await readFile(path, 'utf8'));
  if (action === 'cache') {
    const result = await cacheSites(config);
    process.stdout.write(`${JSON.stringify(result)}\n`);
    if (result.unavailable.length !== 0) process.exitCode = 1;
    return;
  }
  const server = await createContentPeer(config);
  const endpoint = new URL(config.publicOrigin);
  server.listen(config.port ?? Number(endpoint.port || (endpoint.protocol === 'https:' ? 443 : 80)), config.host ?? '127.0.0.1');
  server.on('error', () => { server.close(); process.exitCode = 1; });
  process.once('SIGINT', () => server.close());
  process.once('SIGTERM', () => server.close());
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  run(process.argv.slice(2)).catch((error) => { process.stderr.write(`${error.message}\n`); process.exitCode = 1; });
}
