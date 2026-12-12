import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { timingSafeEqual } from 'node:crypto';
import { closeSync, openSync, unlinkSync, writeFileSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createSecureContext } from 'node:tls';
import { pathToFileURL } from 'node:url';
import { FileContentStore } from '../../packages/mineral-storage/index.mjs';
import {
  generateIdentity, publicKeyId, sign, verify, verifyManifest, verifyNodeLease, verifySiteRecord,
} from '../../packages/mineral-protocol/index.mjs';
import { isoNow, openState } from './state.mjs';

const MiB = 1024 * 1024;
const digestPattern = /^[a-f0-9]{64}$/u;
const loopback = new Set(['127.0.0.1', '[::1]', '::1']);
const defaultLimits = Object.freeze({ storage: 512 * MiB, blob: 16 * MiB, concurrent: 24,
  requestsPerMinute: 240, uploadPerMinute: 64 * MiB, downloadPerMinute: 256 * MiB });

class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function endpoint(value) {
  const url = new URL(value);
  if (url.origin !== value || (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback.has(url.hostname)))) {
    throw new Error('Server endpoints must be exact HTTPS origins or loopback HTTP origins');
  }
  return value;
}

function tokenMatches(header, secret) {
  if (typeof header !== 'string' || !header.startsWith('Bearer ') || typeof secret !== 'string') return false;
  const presented = Buffer.from(header.slice(7));
  const expected = Buffer.from(secret);
  return presented.length === expected.length && timingSafeEqual(presented, expected);
}

function requireToken(header, secret) {
  if (!tokenMatches(header, secret)) throw new HttpError(401, 'UNAUTHORIZED', 'A valid access token is required');
}

async function parseJSON(input, maximum = 2 * MiB) {
  let total = 0;
  const chunks = [];
  for await (const chunk of input) {
    total += chunk.byteLength;
    if (total > maximum) throw new HttpError(413, 'BODY_LIMIT', 'JSON exceeds its size limit');
    chunks.push(chunk);
  }
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))); }
  catch { throw new HttpError(400, 'INVALID_JSON', 'Expected UTF-8 JSON'); }
}

function responseJSON(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

async function remoteJSON(origin, path, body, maximum) {
  const response = await fetch(`${origin}${path}`, {
    method: body === undefined ? 'GET' : 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    if (response.status === 409 && response.body) {
      let details;
      try { details = await parseJSON(response.body, 32_768); } catch { /* Use the HTTP status. */ }
      if (details?.error?.code === 'stale_manifest') {
        throw new HttpError(409, 'STALE_MANIFEST', 'Registry rejected an expired publication timestamp');
      }
    } else {
      await response.body?.cancel();
    }
    throw new HttpError(response.status >= 500 ? 503 : response.status, 'UPSTREAM_REJECTED', 'Registry or peer rejected the request');
  }
  return parseJSON(response.body, maximum);
}

async function loadIdentity(config) {
  const identity = config.identity ?? JSON.parse(await readFile(config.serverKeyFile, 'utf8'));
  const challenge = { purpose: 'pexte-local-key-check' };
  if (!(await verify(identity.publicKey, challenge, await sign(identity.privateKey, challenge)))) {
    throw new Error('Server key file contains a mismatched key pair');
  }
  return { ...identity, id: await publicKeyId(identity.publicKey) };
}

function boundedInteger(value, name, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new Error(`Invalid ${name}`);
  return value;
}

export async function createPexteServer(config) {
  const root = endpoint(config.rootOrigin);
  const peers = [...new Set((config.peers ?? []).map(endpoint))];
  if (peers.length > 32) throw new Error('Configure at most 32 replication peers');
  const origins = new Set((config.corsOrigins ?? []).map((origin) => {
    const parsed = new URL(origin);
    if (parsed.origin !== origin || !['http:', 'https:'].includes(parsed.protocol)) throw new Error('CORS requires exact HTTP origins');
    return origin;
  }));
  const publicOrigin = config.publicOrigin === undefined ? null : endpoint(config.publicOrigin);
  const { networkId, rootPublicKey } = config;
  if (typeof networkId !== 'string' || networkId.length === 0) throw new Error('Network ID is required');
  await publicKeyId(rootPublicKey);
  const { storage, blob, concurrent, requestsPerMinute, uploadPerMinute, downloadPerMinute } = {
    ...defaultLimits, ...config.limits,
  };
  boundedInteger(storage, 'storage quota');
  boundedInteger(blob, 'blob quota', 16 * MiB);
  boundedInteger(concurrent, 'concurrency quota', 128);
  boundedInteger(requestsPerMinute, 'request quota');
  boundedInteger(uploadPerMinute, 'upload quota');
  boundedInteger(downloadPerMinute, 'download quota');
  for (const name of ['publisherToken', 'operatorToken']) {
    const secret = config[name];
    if (secret !== undefined && (typeof secret !== 'string' || secret.length < 24 || secret.length > 512)) {
      throw new Error(`${name} must contain 24 to 512 characters when configured`);
    }
  }
  if (config.publisherToken && config.publisherToken === config.operatorToken) throw new Error('Publisher and operator tokens must differ');
  const identity = await loadIdentity(config);
  const tlsCredentials = config.tls && {
    key: await readFile(config.tls.keyFile), cert: await readFile(config.tls.certFile), minVersion: 'TLSv1.2',
  };
  if (tlsCredentials) createSecureContext(tlsCredentials);
  await mkdir(config.storageDir, { recursive: true, mode: 0o700 });
  const lockPath = join(config.storageDir, 'server.lock');
  const lock = openSync(lockPath, 'wx', 0o600);
  let state;
  let store;
  function closeState() {
    try { state?.close(); }
    finally {
      closeSync(lock);
      unlinkSync(lockPath);
    }
  }
  try {
    writeFileSync(lock, `${process.pid}\n`);
    store = await new FileContentStore(join(config.storageDir, 'blobs'), { maxStorageBytes: storage, maxBlobBytes: blob }).initialize();
    state = openState(join(config.storageDir, 'inventory.sqlite'));
    if (state.getMeta('peer-trust')) throw new Error('PexteServer requires a separate directory from content peers');
    const existing = state.getMeta('network');
    if (existing && (existing.networkId !== networkId || existing.rootPublicKey !== rootPublicKey)) {
      throw new Error('Storage belongs to another trust configuration');
    }
    state.setMeta('network', { networkId, rootPublicKey });
  } catch (error) {
    closeState();
    throw error;
  }

  const started = Date.now();
  let rootStatus = { state: 'unknown', checkedAt: null };
  let lastSync = null;
  let syncOperation;
  let trustOperation;
  let inFlight = 0;
  let requestCount = 0;
  let bytesUploaded = 0;
  let bytesDownloaded = 0;
  let minute = -1;
  let minuteUploads = 0;
  let minuteDownloads = 0;
  const requestRates = new Map();

  async function leaseOrNull(raw, requiredOrigin = null) {
    if (!raw) return null;
    try {
      const lease = await verifyNodeLease(raw, rootPublicKey, networkId);
      if (lease.tier === 2 && lease.status === 'active' && (!requiredOrigin || lease.endpoint === requiredOrigin)) return lease;
    } catch { /* A stale or invalid lease supplies no authority. */ }
    return null;
  }

  async function trustOwn() {
    const leases = state.getMeta('leases') ?? [];
    const match = leases.find((lease) => lease.nodeId === identity.id);
    return leaseOrNull(match, publicOrigin);
  }

  async function loadTrust() {
    try {
      const leases = [];
      let after = '';
      for (let page = 0; page < 100; page += 1) {
        const params = new URLSearchParams({ limit: '100' });
        if (after) params.set('after', after);
        const result = await remoteJSON(root, `/v1/nodes/trusted?${params}`);
        if (!Array.isArray(result.nodes) || result.nodes.length > 100) throw new Error('Invalid trust inventory');
        for (const raw of result.nodes) {
          const lease = await leaseOrNull(raw);
          if (lease) leases.push(lease);
        }
        if (result.next === null) {
          state.setMeta('leases', leases);
          rootStatus = { state: 'online', checkedAt: isoNow() };
          return;
        }
        if (!digestPattern.test(result.next) || result.next <= after) throw new Error('Invalid trust cursor');
        after = result.next;
      }
      throw new Error('Trust inventory exceeds the scan limit');
    } catch {
      rootStatus = { state: 'unavailable', checkedAt: isoNow() };
    }
  }

  function refreshTrust() {
    trustOperation ??= loadTrust().finally(() => { trustOperation = undefined; });
    return trustOperation;
  }

  async function trustedPeers() {
    const leases = state.getMeta('leases') ?? [];
    const trusted = [];
    for (const peer of peers) {
      const match = leases.find((lease) => lease.endpoint === peer && lease.nodeId !== identity.id);
      if (await leaseOrNull(match, peer)) trusted.push({ origin: peer, lease: match });
    }
    return trusted;
  }

  async function readInventory(origin, receive) {
    let after = '';
    for (let page = 0; page < 1000; page += 1) {
      const params = new URLSearchParams({ limit: '10' });
      if (after) params.set('after', after);
      const { records, next } = await remoteJSON(origin, `/v1/sites?${params}`, undefined, 4 * MiB);
      if (!Array.isArray(records) || records.length > 10) throw new Error('Invalid site inventory');
      for (const record of records) await receive(record);
      if (next === null) return;
      if (!digestPattern.test(next) || next <= after) throw new Error('Invalid inventory cursor');
      after = next;
    }
    throw new Error('Inventory exceeds the scan limit');
  }

  async function retrieveBlob(file, sources) {
    if (await store.has(file.hash, file.size)) return true;
    for (const { origin, lease } of sources) {
      if (!(await leaseOrNull(lease, origin))) continue;
      let response;
      try {
        response = await fetch(`${origin}/v1/blobs/${file.hash}`, { redirect: 'error', signal: AbortSignal.timeout(15_000) });
        if (!response.ok || !response.body || Number(response.headers.get('content-length')) !== file.size) {
          await response.body?.cancel();
          continue;
        }
        await store.put(file.hash, response.body, file.size);
        return true;
      } catch (error) {
        await response?.body?.cancel().catch(() => {});
        if (error.code === 'BLOB_BUSY' && await store.has(file.hash, file.size)) return true;
      }
    }
    return false;
  }

  function sync() {
    syncOperation ??= (async () => {
      await refreshTrust();
      const sources = await trustedPeers();
      const records = new Map();
      let failed = 0;
      let replicated = 0;
      async function receive(raw) {
        try {
          const record = await verifySiteRecord(raw, rootPublicKey, networkId);
          if (state.accept(record)) {
            const current = state.getSite(record.manifest.siteId).record;
            records.set(record.manifest.siteId, current);
          } else if (state.getSite(record.manifest.siteId)?.record.unpublished) {
            records.delete(record.manifest.siteId);
          }
        } catch { failed += 1; }
      }
      for (const origin of [root, ...sources.map((source) => source.origin)]) {
        try { await readInventory(origin, receive); } catch { failed += 1; }
      }
      for (const record of records.values()) {
        let ready = true;
        for (const file of record.manifest.files) {
          if (!(await retrieveBlob(file, sources))) { ready = false; break; }
        }
        if (ready) {
          const before = state.getSite(record.manifest.siteId)?.available;
          if (state.accept(record, true) && !before) replicated += 1;
        } else {
          failed += 1;
        }
      }
      lastSync = { at: isoNow(), replicated, failed, peers: sources.length };
      return lastSync;
    })().finally(() => { syncOperation = undefined; });
    return syncOperation;
  }

  async function publish(payload) {
    await refreshTrust();
    if (rootStatus.state !== 'online' || !(await trustOwn())) throw new HttpError(503, 'NO_AUTHORITY', 'An active registry approval is required');
    const { manifest, ownerSignature } = payload ?? {};
    let hash;
    try { hash = await verifyManifest(manifest, ownerSignature, networkId); }
    catch { throw new HttpError(422, 'INVALID_MANIFEST', 'Manifest or owner signature is invalid'); }
    for (const file of manifest.files) {
      if (!(await store.has(file.hash, file.size))) throw new HttpError(409, 'MISSING_BLOB', 'Every listed blob must be staged and verified');
    }
    const pending = { manifest, ownerSignature, serverId: identity.id };
    const serverSignature = await sign(identity.privateKey, { purpose: 'site-submission', ...pending });
    const action = manifest.version === 1 ? 'register' : 'update';
    const raw = await remoteJSON(root, `/v1/sites/${action}`, { ...pending, serverSignature });
    const record = await verifySiteRecord(raw, rootPublicKey, networkId);
    if (record.rootHash !== hash || record.unpublished) throw new HttpError(409, 'REGISTRY_CONFLICT', 'Registry did not confirm this publication');
    if (!state.accept(record, true)) throw new HttpError(409, 'REGISTRY_CONFLICT', 'A later registry state is already known');
    return record;
  }

  async function unpublish(payload) {
    await refreshTrust();
    if (rootStatus.state !== 'online' || !(await trustOwn())) throw new HttpError(503, 'NO_AUTHORITY', 'An active registry approval is required');
    const { request, ownerSignature } = payload ?? {};
    if (!request || typeof ownerSignature !== 'string') throw new HttpError(422, 'INVALID_REQUEST', 'A signed unpublish request is required');
    const pending = { request, ownerSignature, serverId: identity.id };
    const serverSignature = await sign(identity.privateKey, { purpose: 'site-unpublish-submission', ...pending });
    const raw = await remoteJSON(root, '/v1/sites/unpublish', { ...pending, serverSignature });
    const record = await verifySiteRecord(raw, rootPublicKey, networkId);
    if (!record.unpublished || record.manifest.siteId !== request.siteId) throw new HttpError(409, 'REGISTRY_CONFLICT', 'Registry did not confirm removal');
    state.accept(record);
    return record;
  }

  async function status() {
    return { networkId, nodeId: identity.id, uptimeSeconds: Math.floor((Date.now() - started) / 1000),
      siteCount: state.siteCount(), blobCount: store.count, storageBytes: store.bytesUsed, maxStorageBytes: storage,
      activeRequests: inFlight, totalRequests: requestCount, bytesUploaded, bytesDownloaded,
      trust: await trustOwn(), root: rootStatus, lastSync };
  }

  function applyRateWindow(address) {
    const window = Math.floor(Date.now() / 60_000);
    if (minute !== window) {
      minute = window;
      minuteUploads = 0;
      minuteDownloads = 0;
      requestRates.clear();
    }
    const used = requestRates.get(address) ?? 0;
    if (used >= requestsPerMinute || (used === 0 && requestRates.size >= 4096)) {
      throw new HttpError(429, 'REQUEST_LIMIT', 'Request quota reached');
    }
    requestRates.set(address, used + 1);
  }

  async function route(req, res) {
    const { pathname, searchParams } = new URL(req.url, 'http://pexte.invalid');
    const read = req.method === 'GET' || req.method === 'HEAD';
    const origin = req.headers.origin;
    if (origins.has(origin) && !pathname.startsWith('/v1/operator/') && (read || req.method === 'OPTIONS')) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      if (req.method === 'OPTIONS') {
        res.writeHead(204, { 'Access-Control-Allow-Methods': 'GET, HEAD' });
        return res.end();
      }
    }
    if (req.method === 'GET' && pathname === '/v1/health') return responseJSON(res, 200, { status: 'ok', networkId });
    if (pathname === '/v1/operator/status' && req.method === 'GET') {
      requireToken(req.headers.authorization, config.operatorToken);
      return responseJSON(res, 200, await status());
    }
    if (pathname === '/v1/operator/sync' && req.method === 'POST') {
      requireToken(req.headers.authorization, config.operatorToken);
      return responseJSON(res, 200, await sync());
    }
    if (pathname === '/v1/server/lease' && req.method === 'GET') {
      const lease = await trustOwn();
      if (!lease) throw new HttpError(404, 'NO_LEASE', 'No valid tier-2 approval is cached');
      return responseJSON(res, 200, lease);
    }
    if (pathname === '/v1/sites' && req.method === 'GET') {
      const after = searchParams.get('after') ?? '';
      const limit = Number(searchParams.get('limit') ?? '10');
      if ((after && !digestPattern.test(after)) || !Number.isInteger(limit) || limit < 1 || limit > 100) {
        throw new HttpError(400, 'INVALID_CURSOR', 'Inventory query is invalid');
      }
      return responseJSON(res, 200, state.list(after, Math.min(limit, 20)));
    }
    if (pathname === '/v1/sites/publish' && req.method === 'POST') {
      requireToken(req.headers.authorization, config.publisherToken);
      return responseJSON(res, 200, await publish(await parseJSON(req.iterator({ destroyOnReturn: false }))));
    }
    if (pathname === '/v1/sites/unpublish' && req.method === 'POST') {
      requireToken(req.headers.authorization, config.publisherToken);
      return responseJSON(res, 200, await unpublish(await parseJSON(req.iterator({ destroyOnReturn: false }))));
    }
    const site = /^\/v1\/sites\/([a-f0-9]{64})$/u.exec(pathname);
    if (site && req.method === 'GET') {
      const candidate = state.getSite(site[1]);
      if (!candidate || (!candidate.available && !candidate.record.unpublished) || candidate.record.expiresAt <= isoNow()) {
        throw new HttpError(404, 'SITE_NOT_FOUND', 'No verified publication is available');
      }
      return responseJSON(res, 200, candidate.record);
    }
    const byAddress = /^\/v1\/resolve\/([a-z0-9.-]+)$/u.exec(pathname);
    if (byAddress && req.method === 'GET') {
      const record = state.resolve(byAddress[1]);
      if (!record) throw new HttpError(404, 'SITE_NOT_FOUND', 'No verified publication is available');
      return responseJSON(res, 200, record);
    }
    const byHash = /^\/v1\/blobs\/([a-f0-9]{64})$/u.exec(pathname);
    if (byHash && req.method === 'PUT') {
      requireToken(req.headers.authorization, config.publisherToken);
      const length = Number(req.headers['content-length']);
      if (!Number.isSafeInteger(length) || length < 0 || length > blob || req.headers['content-encoding']) {
        throw new HttpError(413, 'INVALID_LENGTH', 'An unencoded Content-Length within the blob quota is required');
      }
      if (minuteUploads + length > uploadPerMinute) throw new HttpError(429, 'UPLOAD_LIMIT', 'Upload quota reached');
      minuteUploads += length;
      if (!(await store.has(byHash[1], length))) {
        await store.put(byHash[1], req.iterator({ destroyOnReturn: false }), length);
        bytesUploaded += length;
      } else {
        req.resume();
      }
      res.writeHead(204);
      return res.end();
    }
    if (byHash && read) {
      const size = state.blobSize(byHash[1]);
      if (size === undefined) throw new HttpError(404, 'BLOB_NOT_FOUND', 'No verified publication references this blob');
      if (req.method !== 'HEAD') {
        if (minuteDownloads + size > downloadPerMinute) throw new HttpError(429, 'DOWNLOAD_LIMIT', 'Download quota reached');
        minuteDownloads += size;
      }
      const bytes = await store.read(byHash[1], size);
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': size,
        'Content-Disposition': 'attachment', 'Content-Security-Policy': "default-src 'none'; sandbox" });
      if (req.method === 'HEAD') return res.end();
      bytesDownloaded += size;
      return res.end(bytes);
    }
    throw new HttpError(404, 'NOT_FOUND', 'Route does not exist');
  }

  const handle = async (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    requestCount += 1;
    inFlight += 1;
    try {
      if (inFlight > concurrent) throw new HttpError(503, 'CONCURRENCY_LIMIT', 'Server concurrency quota reached');
      applyRateWindow(req.socket.remoteAddress ?? 'unknown');
      await route(req, res);
    } catch (error) {
      if (!req.complete && !req.destroyed && !res.headersSent) {
        res.shouldKeepAlive = false;
        res.setHeader('Connection', 'close');
      }
      if (!res.headersSent && !res.destroyed) {
        const status = error.status ?? ({ INVALID_HASH: 400, INVALID_BLOB: 422, STORAGE_LIMIT: 507,
          BLOB_BUSY: 409, CORRUPT_BLOB: 503, MISSING_BLOB: 503 })[error.code] ?? 500;
        responseJSON(res, status, { error: { code: status === 500 ? 'INTERNAL_ERROR' : error.code,
          message: status === 500 ? 'The request could not be completed' : error.message } });
      }
    } finally { inFlight -= 1; }
  };

  const options = { headersTimeout: 10_000, requestTimeout: 20_000, keepAliveTimeout: 3_000, maxHeaderSize: 16_384 };
  const active = new Set();
  function dispatch(req, res) {
    const request = handle(req, res).catch(() => res.destroy());
    active.add(request);
    void request.finally(() => active.delete(request));
  }
  let closed;
  const server = tlsCredentials ? createHttpsServer({ ...options, ...tlsCredentials }, dispatch) : createHttpServer(options, dispatch);
  server.maxConnections = concurrent * 3;
  server.setTimeout(30_000);
  server.sync = sync;
  server.status = status;
  server.closed = new Promise((resolve) => { closed = resolve; });
  let timer;
  server.on('listening', () => {
    if (config.syncIntervalMs !== 0) {
      const interval = config.syncIntervalMs ?? 60_000;
      timer = setInterval(() => sync().catch(() => {}), Math.max(1000, interval));
      timer.unref();
      void sync().catch(() => {});
    }
  });
  server.once('close', () => {
    clearInterval(timer);
    const operations = [...active, syncOperation].filter(Boolean);
    const finish = () => {
      try { closeState(); }
      catch (error) { process.stderr.write(`PexteServer storage shutdown failed (${error.code ?? 'UNKNOWN'})\n`); }
      finally { closed(); }
    };
    if (operations.length > 0) void Promise.allSettled(operations).then(finish);
    else finish();
  });
  return server;
}

async function run(args) {
  const [command, file] = args;
  if (command === 'keygen' && file) {
    const identity = await generateIdentity();
    await writeFile(file, `${JSON.stringify(identity, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    process.stdout.write(`${identity.id}\n`);
    return;
  }
  if (!command) throw new Error('Usage: server.mjs <config.json> | keygen <keyfile> | enroll <config.json>');
  const config = JSON.parse(await readFile(command === 'enroll' ? file : command, 'utf8'));
  if (command === 'enroll') {
    const identity = await loadIdentity(config);
    const registration = { protocolVersion: 1, networkId: config.networkId, nodeId: identity.id,
      publicKey: identity.publicKey, wireguardPublicKey: null, vpnEndpoint: null, endpoint: endpoint(config.publicOrigin), createdAt: isoNow() };
    const signature = await sign(identity.privateKey, { purpose: 'node-registration', registration });
    const lease = await remoteJSON(endpoint(config.rootOrigin), '/v1/nodes/register', { registration, signature });
    process.stdout.write(`${JSON.stringify(await verifyNodeLease(lease, config.rootPublicKey, config.networkId))}\n`);
    return;
  }
  const host = config.host ?? '127.0.0.1';
  if (!loopback.has(host) && !config.tls && config.behindTlsProxy !== true) {
    throw new Error('A public listener requires TLS or behindTlsProxy with a private proxy link');
  }
  const server = await createPexteServer(config);
  server.on('error', (error) => {
    process.stderr.write(`PexteServer listener failed (${error.code ?? 'UNKNOWN'})\n`);
    server.close();
    process.exitCode = 1;
  });
  server.listen(config.port ?? 8788, host, () => {
    process.stdout.write(`PexteServer listening on ${server.address().address}:${server.address().port}\n`);
  });
  process.once('SIGINT', () => server.close());
  process.once('SIGTERM', () => server.close());
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  run(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  });
}
