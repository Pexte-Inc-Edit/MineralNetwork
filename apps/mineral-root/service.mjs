import {
  MAX_CLOCK_SKEW_MS, MAX_SITE_RECORD_AGE_MS, PROTOCOL_VERSION, ProtocolError, canonicalize, importSigningKey, isAddress, isHash,
  isNetworkId, parseProtocolJson, publicKeyId, requireFields, requireFreshTimestamp, requireProtocol, sign, validateNodeRegistration,
  verify, verifyManifest,
} from '../../packages/mineral-protocol/index.mjs';
import { definePools } from './pools.mjs';

const siteRefreshMs = 60 * 60 * 1000;
const nodeRefreshMs = 5 * 60 * 1000;
const nodeLeaseMs = 60 * 60 * 1000;
const smallJsonLimit = 4096;
const manifestJsonLimit = 768 * 1024;
const sitePageLimit = 12;

class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function requireApi(condition, status, code, message) {
  if (!condition) throw new ApiError(status, code, message);
}

async function readJson(request, limit) {
  requireApi(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() === 'application/json',
    415, 'json_required', 'Expected application/json');
  requireApi(Number(request.headers.get('content-length')) <= limit, 413, 'body_limit', 'Request body too large');
  requireApi(request.body, 400, 'missing_body', 'Request body is required');
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      throw new ApiError(413, 'body_limit', 'Request body too large');
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return parseProtocolJson(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch (error) {
    if (error instanceof ProtocolError) throw error;
    throw new ApiError(400, 'invalid_json', 'Invalid UTF-8 JSON body');
  }
}

function pagination(url) {
  const after = url.searchParams.get('after') ?? '';
  const limitText = url.searchParams.get('limit') ?? '50';
  const limit = Number(limitText);
  requireProtocol((after === '' || isHash(after)) && /^[1-9]\d{0,2}$/.test(limitText) && limit <= 100,
    'Invalid pagination cursor or limit');
  return { after, limit };
}

function windowFrom(changeAt, refreshMs, ageMs, now) {
  const issued = Math.max(changeAt, Math.floor(now / refreshMs) * refreshMs);
  return { issuedAt: new Date(issued).toISOString(), expiresAt: new Date(issued + ageMs).toISOString() };
}

export async function createRootService({
  networkId, identity, repository, authorizeAdmin = () => false, ipv4Cidr, ipv6Cidr, allowLocalHttp = false,
  corsOrigin = '', maxNodes = 1024, now = Date.now, logError = () => {},
}) {
  requireProtocol(isNetworkId(networkId), 'Invalid configured Network ID');
  requireProtocol(Number.isSafeInteger(maxNodes) && maxNodes > 0, 'Invalid registered node limit');
  const pools = definePools(ipv4Cidr, ipv6Cidr);
  const signingKey = await importSigningKey(identity.privateKey);
  const publicKey = identity.publicKey;
  const keyId = await publicKeyId(publicKey);
  const check = { purpose: 'root-key-check', networkId };
  requireProtocol(await verify(publicKey, check, await sign(signingKey, check)), 'Root identity key pair mismatch');
  await repository.initialize(canonicalize({
    networkId, publicKey, ipv4Cidr: pools.ipv4Cidr, ipv6Cidr: pools.ipv6Cidr,
  }));

  async function siteRecord(row) {
    const record = {
      manifest: JSON.parse(row.manifest),
      ownerSignature: row.owner_signature,
      rootHash: row.root_hash,
      ...windowFrom(row.updated_at, siteRefreshMs, MAX_SITE_RECORD_AGE_MS, now()),
    };
    if (row.unpublished) record.unpublished = true;
    return { ...record, signature: await sign(signingKey, { purpose: 'site-record', record }) };
  }

  async function nodeLease(row) {
    const registration = JSON.parse(row.registration);
    const lease = {
      protocolVersion: PROTOCOL_VERSION,
      networkId,
      nodeId: row.node_id,
      publicKey: registration.publicKey,
      wireguardPublicKey: registration.wireguardPublicKey,
      endpoint: registration.endpoint,
      vpnEndpoint: registration.vpnEndpoint ?? null,
      ...pools.addresses(registration.wireguardPublicKey === null ? null : row.slot),
      tier: row.tier,
      status: row.status,
      ...windowFrom(row.updated_at, nodeRefreshMs, nodeLeaseMs, now()),
    };
    return { ...lease, signature: await sign(signingKey, { purpose: 'node-lease', lease }) };
  }

  async function addNode(request) {
    const body = await readJson(request, smallJsonLimit);
    requireFields(body, ['registration', 'signature']);
    const { registration, signature } = body;
    validateNodeRegistration(registration, networkId, allowLocalHttp);
    requireProtocol(await publicKeyId(registration.publicKey) === registration.nodeId, 'Node ID does not match public key');
    requireProtocol(await verify(registration.publicKey, { purpose: 'node-registration', registration }, signature),
      'Invalid node registration signature');
    const encoded = canonicalize(registration);
    const current = await repository.node(registration.nodeId);
    requireApi(current?.status !== 'revoked', 403, 'node_revoked', 'Node key has been revoked');
    if (current?.registration === encoded) return nodeLease(current);
    requireFreshTimestamp(registration.createdAt, now());
    requireApi(!current || registration.createdAt > current.created_at, 409, 'node_version_conflict', 'Older node registration');
    requireApi(current?.tier !== 2 || JSON.parse(current.registration).endpoint === registration.endpoint,
      409, 'origin_conflict', 'An approved server cannot change its API origin');
    if (current) {
      await repository.updateNode(registration, encoded, Math.max(now(), current.updated_at + 1), pools.lastSlot,
        current.registration);
    } else {
      await repository.registerNode(registration, encoded, now(), pools.lastSlot, maxNodes);
    }
    const result = await repository.node(registration.nodeId);
    requireApi(result?.registration === encoded && result.status === 'active',
      409, 'node_conflict', 'Concurrent registration, allocated key or node capacity reached');
    return nodeLease(result);
  }

  async function changeTrust(request, action) {
    const body = await readJson(request, smallJsonLimit);
    requireFields(body, ['nodeId']);
    requireProtocol(isHash(body.nodeId), 'Invalid node ID');
    const current = await repository.node(body.nodeId);
    requireApi(current, 404, 'node_not_found', 'Unknown node');
    if (current.status === 'revoked' && action === 'revoke') return nodeLease(current);
    requireApi(current.status !== 'revoked', 409, 'node_revoked', 'Node key has been revoked');
    const tier = action === 'approve' ? 2 : current.tier;
    const status = action === 'approve' ? 'active' : 'revoked';
    if (tier === current.tier && status === current.status) return nodeLease(current);
    if (action === 'approve') {
      requireApi(JSON.parse(current.registration).endpoint, 400, 'endpoint_required', 'PexteServer must register an API origin');
    }
    const changed = await repository.setTrust(body.nodeId, tier, status, Math.max(now(), current.updated_at + 1),
      current.registration);
    requireApi(changed, 409, 'node_conflict', 'Node registration changed concurrently');
    return nodeLease(await repository.node(body.nodeId));
  }

  async function checkServer(serverId, signedPayload, serverSignature) {
    requireProtocol(isHash(serverId), 'Invalid PexteServer ID');
    const server = await repository.node(serverId);
    requireApi(server?.tier === 2 && server.status === 'active', 403, 'untrusted_server', 'PexteServer trust required');
    const registration = JSON.parse(server.registration);
    requireApi(registration.endpoint && await verify(registration.publicKey, signedPayload, serverSignature),
      403, 'invalid_server_signature', 'PexteServer signature required');
    return server;
  }

  async function submitSite(request, action) {
    const body = await readJson(request, manifestJsonLimit);
    requireFields(body, ['manifest', 'ownerSignature', 'serverId', 'serverSignature']);
    const { manifest, ownerSignature, serverId, serverSignature } = body;
    const server = await checkServer(serverId, { purpose: 'site-submission', manifest, ownerSignature, serverId }, serverSignature);
    const rootHash = await verifyManifest(manifest, ownerSignature, networkId);
    requireProtocol(action === 'register' ? manifest.version === 1 : manifest.version > 1,
      'Site version does not match operation');
    const current = await repository.site(manifest.siteId);
    if (current?.root_hash === rootHash && !current.unpublished) return siteRecord(current);
    requireApi(Math.abs(now() - Date.parse(manifest.createdAt)) <= MAX_CLOCK_SKEW_MS,
      409, 'stale_manifest', 'Manifest timestamp outside allowed clock skew');
    if (action === 'register') {
      requireApi(!current, 409, 'site_registered', 'Site address already registered');
    } else {
      requireApi(current, 404, 'site_not_found', 'Unknown site');
      requireApi(current.owner_id === manifest.ownerId, 403, 'owner_mismatch', 'Only the registered owner can update');
      requireApi(current.version + 1 === manifest.version && current.root_hash === manifest.previousRootHash,
        409, 'site_version_conflict', 'Version or previous root hash mismatch');
    }
    const encoded = canonicalize(manifest);
    const publishedAt = Math.max(now(), (current?.updated_at ?? 0) + 1);
    const method = action === 'register' ? repository.registerSite : repository.updateSite;
    await method.call(repository, manifest, encoded, ownerSignature, rootHash, publishedAt, serverId,
      server.updated_at);
    const result = await repository.site(manifest.siteId);
    requireApi(result?.root_hash === rootHash && !result.unpublished,
      409, 'site_version_conflict', 'Publication or server trust changed concurrently');
    return siteRecord(result);
  }

  async function unpublishSite(request) {
    const body = await readJson(request, smallJsonLimit);
    requireFields(body, ['request', 'ownerSignature', 'serverId', 'serverSignature']);
    const { request: deletion, ownerSignature, serverId, serverSignature } = body;
    requireFields(deletion, ['protocolVersion', 'networkId', 'siteId', 'version', 'previousRootHash', 'createdAt']);
    requireProtocol(deletion.protocolVersion === PROTOCOL_VERSION && deletion.networkId === networkId
      && isHash(deletion.siteId) && isHash(deletion.previousRootHash) && Number.isSafeInteger(deletion.version)
      && deletion.version > 0, 'Invalid unpublish request');
    const server = await checkServer(serverId, {
      purpose: 'site-unpublish-submission', request: deletion, ownerSignature, serverId,
    }, serverSignature);
    const current = await repository.site(deletion.siteId);
    requireApi(current, 404, 'site_not_found', 'Unknown site');
    const manifest = JSON.parse(current.manifest);
    requireApi(await verify(manifest.ownerPublicKey, { purpose: 'site-unpublish', request: deletion }, ownerSignature),
      403, 'owner_mismatch', 'Owner signature required to unpublish');
    requireApi(current.version === deletion.version && current.root_hash === deletion.previousRootHash,
      409, 'site_version_conflict', 'Version or previous root hash mismatch');
    if (current.unpublished) return siteRecord(current);
    requireFreshTimestamp(deletion.createdAt, now());
    await repository.unpublishSite(deletion.siteId, deletion.version, deletion.previousRootHash,
      Math.max(now(), current.updated_at + 1), serverId, server.updated_at);
    const result = await repository.site(deletion.siteId);
    requireApi(result?.root_hash === deletion.previousRootHash && result.unpublished,
      409, 'site_version_conflict', 'Site or server trust changed concurrently');
    return siteRecord(result);
  }

  async function getPublic(url) {
    const path = url.pathname;
    switch (path) {
      case '/v1/health':
        return { status: 'ok', protocolVersion: PROTOCOL_VERSION };
      case '/v1/network/keys':
        return { protocolVersion: PROTOCOL_VERSION, networkId, publicKey, keyId };
      case '/v1/network/metadata': {
        const metadata = {
          protocolVersion: PROTOCOL_VERSION, networkId, ipv4Cidr: pools.ipv4Cidr, ipv6Cidr: pools.ipv6Cidr,
          ...windowFrom(0, nodeRefreshMs, nodeLeaseMs, now()),
        };
        return { ...metadata, signature: await sign(signingKey, { purpose: 'network-metadata', metadata }) };
      }
      case '/v1/nodes':
      case '/v1/nodes/trusted': {
        const { after, limit } = pagination(url);
        const rows = await repository.nodes(after, limit + 1, path === '/v1/nodes/trusted');
        const nodes = await Promise.all(rows.slice(0, limit).map(nodeLease));
        return { nodes, next: rows.length > limit ? nodes.at(-1).nodeId : null };
      }
      case '/v1/sites': {
        const { after, limit } = pagination(url);
        const pageSize = Math.min(limit, sitePageLimit);
        const rows = await repository.sites(after, pageSize + 1);
        const records = await Promise.all(rows.slice(0, pageSize).map(siteRecord));
        return { records, next: rows.length > pageSize ? records.at(-1).manifest.siteId : null };
      }
      default:
        break;
    }
    if (path.startsWith('/v1/resolve/')) {
      const address = path.slice('/v1/resolve/'.length);
      requireProtocol(isAddress(address), 'Invalid site address');
      const row = await repository.resolve(address);
      requireApi(row, 404, 'site_not_found', 'Unknown site');
      return siteRecord(row);
    }
    const [, version, kind, id, ...rest] = path.split('/');
    if (version === 'v1' && ['nodes', 'sites'].includes(kind) && id && !rest.length) {
      requireProtocol(isHash(id), 'Invalid node or site ID');
      if (kind === 'nodes') {
        const row = await repository.node(id);
        requireApi(row, 404, 'node_not_found', 'Unknown node');
        return nodeLease(row);
      }
      const row = await repository.site(id);
      requireApi(row, 404, 'site_not_found', 'Unknown site');
      return siteRecord(row);
    }
    throw new ApiError(404, 'not_found', 'Route not found');
  }

  async function route(request, admin) {
    const url = new URL(request.url);
    if (admin) {
      if (request.method === 'POST' && [
        '/v1/admin/nodes/approve', '/v1/admin/nodes/revoke',
      ].includes(url.pathname)) {
        requireApi(await authorizeAdmin(request), 401, 'admin_required', 'Administrator authentication required');
        return changeTrust(request, url.pathname.split('/').at(-1));
      }
    } else if (request.method === 'GET') {
      return getPublic(url);
    } else if (request.method === 'POST') {
      switch (url.pathname) {
        case '/v1/nodes/register': return addNode(request);
        case '/v1/sites/register': return submitSite(request, 'register');
        case '/v1/sites/update': return submitSite(request, 'update');
        case '/v1/sites/unpublish': return unpublishSite(request);
        default: break;
      }
    }
    throw new ApiError(404, 'not_found', 'Route not found');
  }

  return async function handle(request, admin = false) {
    const headers = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
    if (!admin && corsOrigin) {
      headers.vary = 'Origin';
      const origin = request.headers.get('origin');
      if (origin && (origin === corsOrigin || corsOrigin === '*')) headers['access-control-allow-origin'] = corsOrigin;
      if (request.method === 'OPTIONS' && headers['access-control-allow-origin']) {
        return new Response(null, { status: 204, headers: { ...headers, 'access-control-allow-methods': 'GET, OPTIONS' } });
      }
    }
    try {
      return Response.json(await route(request, admin), { headers });
    } catch (error) {
      const status = error instanceof ApiError ? error.status : error instanceof ProtocolError ? 400 : 500;
      const code = error instanceof ApiError ? error.code : status === 400 ? 'invalid_protocol' : 'internal_error';
      if (status === 500) logError(error);
      const message = status === 500 ? 'Unexpected MineralRoot error' : error.message;
      return Response.json({ error: { code, message } }, { status, headers });
    }
  };
}
