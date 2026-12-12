import {
  manifestHash, publicKeyId, sha256Hex, sign, siteIdFor, validateManifest, verifyNodeLease, verifySiteRecord,
} from '../mineral-protocol/index.mjs';

const maxJSON = 5 * 1024 * 1024;
const maxBlob = 16 * 1024 * 1024;

export class MineralApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function originOf(value) {
  const url = new URL(value);
  if (value !== url.origin || (url.protocol !== 'https:' && !(url.protocol === 'http:' &&
      ['127.0.0.1', '[::1]'].includes(url.hostname)))) {
    throw new TypeError('Supply an HTTPS origin or a loopback HTTP origin');
  }
  return value;
}

async function boundedBody(response, limit) {
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) throw new Error('Response exceeds its size limit');
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally { reader.releaseLock(); }
  const result = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

export async function createManifest({ networkId, address, ownerPublicKey, version = 1,
  previousRootHash = null, entryPoint = 'index.html', files, redistribution = false,
  license = 'UNLICENSED', createdAt = new Date().toISOString() }) {
  if (!Array.isArray(files) || files.length < 1 || files.length > 512) throw new Error('Select between 1 and 512 site files');
  const descriptors = [];
  let total = 0;
  for (const file of files) {
    if (!(file.bytes instanceof Uint8Array) || file.bytes.byteLength > maxBlob) throw new Error(`Invalid file bytes: ${file.path}`);
    total += file.bytes.byteLength;
    if (total > 64 * 1024 * 1024) throw new Error('Site exceeds its size limit');
    descriptors.push({ path: file.path, mimeType: file.mimeType, size: file.bytes.byteLength, hash: await sha256Hex(file.bytes) });
  }
  descriptors.sort((left, right) => left.path < right.path ? -1 : Number(left.path > right.path));
  const manifest = { protocolVersion: 1, networkId, siteId: await siteIdFor(networkId, address), address,
    ownerId: await publicKeyId(ownerPublicKey), ownerPublicKey, version, previousRootHash, entryPoint,
    files: descriptors, redistribution, license, createdAt };
  await validateManifest(manifest, networkId);
  return manifest;
}

export async function signManifest(manifest, privateKey) {
  await validateManifest(manifest);
  return { manifest, ownerSignature: await sign(privateKey, { purpose: 'site-manifest', manifest }) };
}

export class MineralClient {
  #origin;
  #networkId;
  #rootPublicKey;
  #authorization;
  #seen = new Map();

  constructor({ origin, networkId, rootPublicKey, token }) {
    this.#origin = originOf(origin);
    this.#networkId = networkId;
    this.#rootPublicKey = rootPublicKey;
    this.#authorization = token === undefined ? {} : { Authorization: `Bearer ${token}` };
  }

  async #request(path, method = 'GET', input, authorized = false) {
    const headers = authorized ? { ...this.#authorization } : {};
    let body = input;
    if (input !== undefined && !(input instanceof Uint8Array)) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(input);
    }
    const response = await fetch(`${this.#origin}${path}`, { method, headers, body, credentials: 'omit',
      redirect: 'error', signal: AbortSignal.timeout(30_000) });
    if (!response.ok) {
      let details;
      try { details = JSON.parse(new TextDecoder().decode(await boundedBody(response, 32_768))); } catch { /* Use the HTTP status. */ }
      throw new MineralApiError(response.status, details?.error?.code ?? 'HTTP_ERROR', details?.error?.message ?? 'Request failed');
    }
    return response;
  }

  async #getJSON(path, method, input, authorized) {
    const response = await this.#request(path, method, input, authorized);
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await boundedBody(response, maxJSON)));
  }

  async #accept(raw) {
    const record = await verifySiteRecord(raw, this.#rootPublicKey, this.#networkId);
    const { siteId, version } = record.manifest;
    const known = this.#seen.get(siteId);
    if (known && (version < known.manifest.version || (version === known.manifest.version &&
        (record.rootHash !== known.rootHash || (known.unpublished && !record.unpublished))))) {
      throw new Error('Signed site record would roll back known state');
    }
    if (this.#seen.size >= 4096 && !known) throw new Error('Site verification cache limit reached');
    this.#seen.set(siteId, structuredClone(record));
    return record;
  }

  async getServerLease() {
    const lease = await verifyNodeLease(await this.#getJSON('/v1/server/lease'), this.#rootPublicKey, this.#networkId);
    if (lease.tier !== 2 || lease.status !== 'active' || lease.endpoint !== this.#origin) {
      throw new Error('Server origin lacks active tier-2 approval');
    }
    return lease;
  }

  async getNode(nodeId) {
    const lease = await verifyNodeLease(await this.#getJSON(`/v1/nodes/${encodeURIComponent(nodeId)}`), this.#rootPublicKey, this.#networkId);
    if (lease.nodeId !== nodeId) throw new Error('Node record belongs to another identity');
    return lease;
  }

  async registerNode(registration, privateKey) {
    const signature = await sign(privateKey, { purpose: 'node-registration', registration });
    const raw = await this.#getJSON('/v1/nodes/register', 'POST', { registration, signature });
    const lease = await verifyNodeLease(raw, this.#rootPublicKey, this.#networkId);
    if (lease.nodeId !== registration.nodeId) throw new Error('Node enrollment reply belongs to another identity');
    return lease;
  }

  health() { return this.#getJSON('/v1/health'); }

  async resolve(address) {
    const record = await this.#accept(await this.#getJSON(`/v1/resolve/${encodeURIComponent(address)}`));
    if (record.unpublished || record.manifest.address !== address) throw new Error('Record does not identify an active address');
    return record;
  }

  async site(siteId) {
    const record = await this.#accept(await this.#getJSON(`/v1/sites/${encodeURIComponent(siteId)}`));
    if (record.manifest.siteId !== siteId) throw new Error('Record belongs to another site');
    return record;
  }

  async inventory(after = '') {
    const params = new URLSearchParams({ limit: '10' });
    if (after) params.set('after', after);
    const page = await this.#getJSON(`/v1/sites?${params}`);
    if (!Array.isArray(page.records) || page.records.length > 10) throw new Error('Invalid inventory page');
    return { records: await Promise.all(page.records.map((record) => this.#accept(record))), next: page.next };
  }

  async blob(hash, size) {
    if (!/^[a-f0-9]{64}$/u.test(hash) || !Number.isInteger(size) || size < 0 || size > maxBlob) throw new Error('Invalid blob descriptor');
    const response = await this.#request(`/v1/blobs/${hash}`);
    const bytes = await boundedBody(response, size);
    if (size !== bytes.byteLength || hash !== await sha256Hex(bytes)) throw new Error('Blob bytes do not match the manifest');
    return bytes;
  }

  async stage(hash, bytes) {
    if (!/^[a-f0-9]{64}$/u.test(hash) || !(bytes instanceof Uint8Array) || bytes.byteLength > maxBlob || hash !== await sha256Hex(bytes)) {
      throw new Error('Staged bytes do not match their digest or size limit');
    }
    await this.#request(`/v1/blobs/${hash}`, 'PUT', bytes, true);
  }

  async publish(submission) {
    const record = await this.#accept(await this.#getJSON('/v1/sites/publish', 'POST', submission, true));
    if (record.unpublished || record.rootHash !== await manifestHash(submission.manifest)) throw new Error('Publication was not confirmed');
    return record;
  }

  async unpublish(current, privateKey) {
    const verified = await this.#accept(current);
    const request = { protocolVersion: 1, networkId: this.#networkId, siteId: verified.manifest.siteId,
      version: verified.manifest.version, previousRootHash: verified.rootHash, createdAt: new Date().toISOString() };
    const ownerSignature = await sign(privateKey, { purpose: 'site-unpublish', request });
    const record = await this.#accept(await this.#getJSON('/v1/sites/unpublish', 'POST', { request, ownerSignature }, true));
    if (!record.unpublished || record.rootHash !== current.rootHash) throw new Error('Removal was not confirmed');
    return record;
  }

  sync() { return this.#getJSON('/v1/operator/sync', 'POST', undefined, true); }
}
