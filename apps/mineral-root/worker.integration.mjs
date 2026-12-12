import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  generateIdentity, sha256Hex, sign, siteIdFor, verifyNetworkMetadata, verifyNodeLease, verifySiteRecord,
} from '../../packages/mineral-protocol/index.mjs';

const moduleDirectory = process.env.MINERAL_MINIFLARE_DIRECTORY;
if (!moduleDirectory) throw new Error('Set MINERAL_MINIFLARE_DIRECTORY to the local Wrangler or Miniflare npm project');
const { Miniflare, convertV4MiniflareOptions } = createRequire(resolve(moduleDirectory, 'package.json'))('miniflare');

test('Workers bind to one local D1 database and enforce role isolation', { timeout: 50_000 }, async t => {
  const [rootIdentity, server, owner] = await Promise.all(Array.from({ length: 3 }, () => generateIdentity()));
  const rootPublicKey = rootIdentity.publicKey;
  const networkId = 'worker-testnet';
  const token = randomBytes(32).toString('base64url');
  const databaseId = randomUUID();
  const origin = mode => `http://mineral-root-${mode}.example`;
  const modulesRoot = new URL('../../', import.meta.url);
  const modules = await Promise.all([
    'apps/mineral-root/worker.mjs', 'apps/mineral-root/repository.mjs', 'apps/mineral-root/service.mjs',
    'apps/mineral-root/pools.mjs', 'packages/mineral-protocol/index.mjs',
  ].map(async (name) => {
    const url = new URL(name, modulesRoot);
    return { type: 'ESModule', path: fileURLToPath(url), contents: await readFile(url, 'utf8') };
  }));
  const workerOptions = mode => ({
    name: `mineral-root-${mode}`,
    routes: [`mineral-root-${mode}.example/*`],
    modules,
    modulesRoot: fileURLToPath(modulesRoot),
    compatibilityDate: '2026-12-12',
    d1Databases: { ROOT_DB: databaseId },
    ratelimits: {
      ROOT_LIMITER: { namespace_id: mode === 'admin' ? '7601' : '7600', simple: { limit: 20, period: 60 } },
    },
    bindings: {
      MINERAL_NETWORK_ID: networkId,
      MINERAL_ROOT_IDENTITY: JSON.stringify(rootIdentity),
      MINERAL_ROOT_MODE: mode,
      ...(mode === 'admin' && { MINERAL_ADMIN_TOKEN: token }),
    },
  });
  const local = new Miniflare(convertV4MiniflareOptions({
    host: '127.0.0.1', port: 0, cf: false,
    workers: [workerOptions('public'), workerOptions('admin')],
  }));
  t.after(() => local.dispose());
  const database = await local.getD1Database('ROOT_DB', 'mineral-root-public');
  const schema = await readFile(new URL('./schema.sql', import.meta.url), 'utf8');
  await database.batch(schema.split(';').map(statement => statement.trim()).filter(Boolean)
    .map(statement => database.prepare(statement)));

  async function call(path, { mode = 'public', payload, authorized = false } = {}) {
    const response = await local.dispatchFetch(origin(mode) + path, {
      method: payload === undefined ? 'GET' : 'POST',
      headers: { 'content-type': 'application/json', ...(authorized && { authorization: `Bearer ${token}` }) },
      body: payload === undefined ? undefined : JSON.stringify(payload),
    });
    return { status: response.status, data: await response.json() };
  }

  const health = await call('/v1/health');
  assert.equal(health.status, 200, JSON.stringify(health.data));
  assert.equal((await call('/v1/health', { mode: 'admin' })).status, 404);
  const metadata = await call('/v1/network/metadata');
  assert.equal(metadata.status, 200);
  await verifyNetworkMetadata(metadata.data, rootPublicKey, networkId);

  const registration = {
    protocolVersion: 1, networkId, nodeId: server.id, publicKey: server.publicKey, endpoint: 'https://pexte.example',
    wireguardPublicKey: Buffer.alloc(32, 7).toString('base64'), vpnEndpoint: '[2001:db8::8]:51820',
    createdAt: new Date().toISOString(),
  };
  const node = await call('/v1/nodes/register', {
    payload: { registration, signature: await sign(server.privateKey, { purpose: 'node-registration', registration }) },
  });
  assert.equal(node.status, 200, JSON.stringify(node.data));
  const lease = await verifyNodeLease(node.data, rootPublicKey, networkId);
  assert.equal(lease.tier, 3);
  assert.equal(lease.ipv4, '100.109.0.2');
  assert.equal(lease.ipv6, 'fd42:f1bf:3c10:1::2');
  const approvalRoute = '/v1/admin/nodes/approve';
  const selector = { nodeId: server.id };
  assert.equal((await call(approvalRoute, { payload: selector, authorized: true })).status, 404);
  assert.equal((await call(approvalRoute, { mode: 'admin', payload: selector })).status, 401);
  const approval = await call(approvalRoute, { mode: 'admin', payload: selector, authorized: true });
  assert.equal(approval.status, 200, JSON.stringify(approval.data));
  assert.equal((await verifyNodeLease(approval.data, rootPublicKey, networkId)).tier, 2);
  assert.equal((await call('/v1/nodes/trusted')).data.nodes[0].nodeId, server.id);

  const address = 'worker-test.mineral';
  async function publish(version, previousRootHash) {
    const manifest = {
      protocolVersion: 1, networkId, address, siteId: await siteIdFor(networkId, address),
      ownerId: owner.id, ownerPublicKey: owner.publicKey, version, previousRootHash, entryPoint: 'index.html',
      files: [{ path: 'index.html', hash: await sha256Hex('abcde'), size: 5, mimeType: 'text/html' }],
      redistribution: false, license: 'UNLICENSED', createdAt: new Date().toISOString(),
    };
    const ownerSignature = await sign(owner.privateKey, { purpose: 'site-manifest', manifest });
    const envelope = { manifest, ownerSignature, serverId: server.id };
    const serverSignature = await sign(server.privateKey, { purpose: 'site-submission', ...envelope });
    return call(`/v1/sites/${version === 1 ? 'register' : 'update'}`, { payload: { ...envelope, serverSignature } });
  }
  const published = await publish(1, null);
  assert.equal(published.status, 200, JSON.stringify(published.data));
  const revised = await publish(2, published.data.rootHash);
  assert.equal(revised.status, 200, JSON.stringify(revised.data));
  const resolved = await call(`/v1/resolve/${address}`);
  assert.equal(resolved.status, 200);
  const record = await verifySiteRecord(resolved.data, rootPublicKey, networkId);
  assert.equal(record.manifest.version, 2);
  assert.equal(record.rootHash, revised.data.rootHash);

  const revoked = await call('/v1/admin/nodes/revoke', { mode: 'admin', payload: selector, authorized: true });
  assert.equal(revoked.status, 200);
  assert.equal((await verifyNodeLease(revoked.data, rootPublicKey, networkId)).status, 'revoked');
  assert.equal((await call('/v1/nodes/trusted')).data.nodes.length, 0);
  assert.equal((await publish(3, revised.data.rootHash)).status, 403);
  let limited;
  for (let attempt = 0; attempt <= 40; attempt += 1) {
    const health = await call('/v1/health');
    if (health.status === 429) {
      limited = health;
      break;
    }
    assert.equal(health.status, 200);
  }
  assert.equal(limited?.data.error.code, 'rate_limited');
});
