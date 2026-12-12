import { createPrivateKey, sign as signRaw } from 'node:crypto';
import { copyFile, mkdtemp, readdir, readFile, rmdir, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join as joinPath } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canonicalize, generateIdentity, manifestHash, parseProtocolJson, sha256Hex, sign, siteIdFor, verify,
  verifyNodeLease, verifySiteRecord,
} from '../../packages/mineral-protocol/index.mjs';
import { RootRepository } from './repository.mjs';
import { createRootService } from './service.mjs';

const networkId = 'test-network';
const rootOrigin = 'http://127.0.0.1';
const token = 'Bearer test-only-administrator-token-32';
const fixtureTime = Date.parse('2026-12-12T00:00:00.000Z');

async function fixture(t, { path = ':memory:', rootIdentity } = {}) {
  const database = new DatabaseSync(path);
  let closed = false;
  const close = () => {
    if (closed) return;
    database.close();
    closed = true;
  };
  t.after(close);
  database.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
  database.exec(await readFile(new URL('./schema.sql', import.meta.url), 'utf8'));
  const repository = new RootRepository({
    get: (sql, ...values) => database.prepare(sql).get(...values),
    all: (sql, ...values) => database.prepare(sql).all(...values),
    run: (sql, ...values) => database.prepare(sql).run(...values).changes,
  });
  const identity = rootIdentity ?? await generateIdentity();
  let currentTime = fixtureTime;
  const handle = await createRootService({
    networkId, identity, repository, allowLocalHttp: true,
    authorizeAdmin: request => request.headers.get('authorization') === token,
    now: () => currentTime,
    logError: error => assert.fail(error.message),
  });
  async function call(path, { body, admin = false, authorized = admin } = {}) {
    const response = await handle(new Request(rootOrigin + path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { 'content-type': 'application/json', authorization: authorized ? token : '' },
      body: body === undefined ? undefined : JSON.stringify(body),
    }), admin);
    return { status: response.status, body: await response.json() };
  }
  return {
    identity, call, repository, close,
    now: () => currentTime,
    step: (interval = 1000) => { currentTime += interval; },
  };
}

async function join(f, identity, fields = {}) {
  const registration = {
    protocolVersion: 1, networkId, nodeId: identity.id, publicKey: identity.publicKey,
    wireguardPublicKey: null, endpoint: null, vpnEndpoint: null, createdAt: new Date(f.now()).toISOString(), ...fields,
  };
  const signature = await sign(identity.privateKey, { purpose: 'node-registration', registration });
  return f.call('/v1/nodes/register', { body: { registration, signature } });
}

async function createManifest(f, owner, fields = {}) {
  const address = fields.address ?? 'hello.mineral';
  return {
    protocolVersion: 1, networkId, siteId: await siteIdFor(networkId, address), address,
    ownerId: owner.id, ownerPublicKey: owner.publicKey,
    version: 1, previousRootHash: null, entryPoint: 'index.html',
    files: [{ path: 'index.html', size: 5, mimeType: 'text/html; charset=utf-8', hash: await sha256Hex('hello') }],
    redistribution: false, license: 'All rights reserved', createdAt: new Date(f.now()).toISOString(), ...fields,
  };
}

async function submitSite(f, owner, server, manifest, invalidSignature = false) {
  const ownerSignature = await sign(owner.privateKey, { purpose: 'site-manifest', manifest });
  const serverId = server.id;
  const serverSignature = await sign(invalidSignature ? owner.privateKey : server.privateKey,
    { purpose: 'site-submission', manifest, ownerSignature, serverId });
  const operation = manifest.version === 1 ? 'register' : 'update';
  return f.call(`/v1/sites/${operation}`, {
    body: { manifest, ownerSignature, serverId, serverSignature },
  });
}

test('canonical JSON matches RFC 8785 sorting and interoperates with native Ed25519', async () => {
  const payload = { z: 1e-7, '😀': [0, 1e30, 4.5, '\n'], '€': true, a: 333333333.33333329 };
  const wire = '{"a":333333333.3333333,"z":1e-7,"€":true,"😀":[0,1e+30,4.5,"\\n"]}';
  assert.equal(canonicalize(payload), wire);
  assert.throws(() => canonicalize({ a: '\ud800' }), /well-formed Unicode/);
  assert.throws(() => canonicalize({ a: Infinity }), /finite/);
  assert.throws(() => parseProtocolJson('{"a":1,"\\u0061":2}'), /Duplicate/);
  assert.deepEqual(parseProtocolJson('{"a": [{"a": 1}, "field: }"]}'), { a: [{ a: 1 }, 'field: }'] });
  assert.equal(await sha256Hex('hello'), '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
  const identity = await generateIdentity();
  const key = createPrivateKey({ key: Buffer.from(identity.privateKey, 'base64url'), type: 'pkcs8', format: 'der' });
  const signature = signRaw(null, Buffer.from(wire), key).toString('base64url');
  assert.equal(await sign(identity.privateKey, payload), signature);
  assert.equal(await verify(identity.publicKey, payload, signature), true);
  assert.equal(await verify(identity.publicKey, { ...payload, z: 2 }, signature), false);
});

test('signed dual-stack assignment, trust isolation, endpoint replay rejection and revocation', async t => {
  const f = await fixture(t);
  const node = await generateIdentity();
  const other = await generateIdentity();
  const wireguardPublicKey = Buffer.alloc(32, 2).toString('base64');
  const { status, body: lease } = await join(f, node, { wireguardPublicKey, endpoint: 'http://127.0.0.1:9000' });
  assert.equal(status, 200);
  assert.equal(lease.tier, 3);
  assert.equal(lease.ipv4, '100.109.0.2');
  assert.equal(lease.ipv6, 'fd42:f1bf:3c10:1::2');
  await verifyNodeLease(lease, f.identity.publicKey, networkId, f.now());
  await assert.rejects(verifyNodeLease({ ...lease, ipv4: '100.109.0.100' }, f.identity.publicKey, networkId, f.now()),
    /signature/);
  assert.equal((await join(f, other, { wireguardPublicKey })).status, 409);
  const approval = '/v1/admin/nodes/approve';
  assert.equal((await f.call(approval, { body: { nodeId: node.id }, authorized: true })).status, 404);
  assert.equal((await f.call(approval, { body: { nodeId: node.id }, admin: true, authorized: false })).status, 401);
  assert.equal((await f.call(approval, { body: { nodeId: node.id }, admin: true })).body.tier, 2);
  assert.equal((await f.call('/v1/nodes/trusted')).body.nodes[0].nodeId, node.id);
  f.step();
  assert.equal((await join(f, node, { wireguardPublicKey, endpoint: 'http://127.0.0.1:9010' })).status, 409);
  assert.equal((await join(f, node, { wireguardPublicKey, endpoint: lease.endpoint, vpnEndpoint: '198.51.100.1:9001' })).status, 200);
  assert.equal((await join(f, node, {
    wireguardPublicKey, endpoint: lease.endpoint, createdAt: new Date(fixtureTime).toISOString(),
  })).status, 409);
  const revoked = await f.call('/v1/admin/nodes/revoke', { body: { nodeId: node.id }, admin: true });
  assert.equal(revoked.body.status, 'revoked');
  assert.equal((await f.call('/v1/nodes/trusted')).body.nodes.length, 0);
  assert.equal((await join(f, node)).status, 403);
  f.step(2 * 60 * 60 * 1000);
  await assert.rejects(verifyNodeLease(lease, f.identity.publicKey, networkId, f.now()), /validity window/);
  await verifyNodeLease((await f.call(`/v1/nodes/${node.id}`)).body, f.identity.publicKey, networkId, f.now());
});

test('verified publication, atomic version enforcement, rollback checks and signed tombstone', async t => {
  const f = await fixture(t);
  const [owner, server] = await Promise.all([generateIdentity(), generateIdentity()]);
  const manifest = await createManifest(f, owner);
  assert.equal((await submitSite(f, owner, server, manifest)).status, 403);
  await join(f, server, { endpoint: 'http://127.0.0.1:9000' });
  await f.call('/v1/admin/nodes/approve', { body: { nodeId: server.id }, admin: true });
  assert.equal((await submitSite(f, owner, server, manifest, true)).status, 403);
  const published = await submitSite(f, owner, server, manifest);
  assert.equal(published.status, 200);
  assert.equal(published.body.rootHash, await manifestHash(manifest));
  await verifySiteRecord(published.body, f.identity.publicKey, networkId, f.now());
  await assert.rejects(verifySiteRecord({ ...published.body, rootHash: '0'.repeat(64) }, f.identity.publicKey, networkId, f.now()),
    /signature/);
  assert.equal((await f.call('/v1/resolve/hello.mineral')).body.rootHash, published.body.rootHash);
  assert.equal((await f.call('/v1/sites')).body.records.length, 1);
  f.step();
  const invalidUpdate = await createManifest(f, server, { version: 2, previousRootHash: published.body.rootHash });
  assert.equal((await submitSite(f, server, server, invalidUpdate)).status, 403);
  const updates = await Promise.all([false, true].map(redistribution => createManifest(f, owner, {
    version: 2, previousRootHash: published.body.rootHash, redistribution,
  })));
  const responses = await Promise.all(updates.map(update => submitSite(f, owner, server, update)));
  assert.deepEqual(responses.map(response => response.status).sort(), [200, 409]);
  const winner = responses.find(response => response.status === 200).body;
  f.step(6 * 60 * 1000);
  assert.equal((await submitSite(f, owner, server, winner.manifest)).status, 200);
  const stale = await submitSite(f, owner, server, manifest);
  assert.equal(stale.status, 409);
  assert.equal(stale.body.error.code, 'stale_manifest');
  const request = {
    protocolVersion: 1, networkId, siteId: manifest.siteId, version: 2, previousRootHash: winner.rootHash,
    createdAt: new Date(f.now()).toISOString(),
  };
  const ownerSignature = await sign(owner.privateKey, { purpose: 'site-unpublish', request });
  const body = { request, ownerSignature, serverId: server.id };
  body.serverSignature = await sign(server.privateKey, { purpose: 'site-unpublish-submission', ...body });
  const removed = await f.call('/v1/sites/unpublish', { body });
  assert.equal(removed.status, 200);
  assert.equal(removed.body.unpublished, true);
  assert.ok(removed.body.issuedAt > winner.issuedAt);
  await verifySiteRecord(removed.body, f.identity.publicKey, networkId, f.now());
  assert.equal((await f.call('/v1/sites')).body.records[0].unpublished, true);
  assert.equal((await submitSite(f, owner, server, winner.manifest)).status, 409);
});

test('persistent configuration refuses a different root identity or address pool', async t => {
  const f = await fixture(t);
  const newIdentity = await generateIdentity();
  await assert.rejects(createRootService({ networkId, identity: newIdentity, repository: f.repository }),
    /different MineralRoot configuration/);
  await assert.rejects(createRootService({
    networkId, identity: f.identity, repository: f.repository, ipv4Cidr: '10.90.20.0/24',
  }), /different MineralRoot configuration/);
});

test('restores a closed SQLite snapshot with the same authority and registry data', async t => {
  const directory = await mkdtemp(joinPath(tmpdir(), 'mineral-root-recovery-'));
  const handles = [];
  try {
    const source = joinPath(directory, 'source.sqlite');
    const backup = joinPath(directory, 'backup.sqlite');
    const f = await fixture(t, { path: source });
    handles.push(f);
    const [owner, server] = await Promise.all([generateIdentity(), generateIdentity()]);
    const joined = await join(f, server, { endpoint: 'http://127.0.0.1:9000' });
    assert.equal(joined.status, 200);
    const approval = await f.call('/v1/admin/nodes/approve', { body: { nodeId: server.id }, admin: true });
    assert.equal(approval.status, 200);
    const manifest = await createManifest(f, owner);
    const published = await submitSite(f, owner, server, manifest);
    assert.equal(published.status, 200);
    f.close();
    await copyFile(source, backup);
    const restored = await fixture(t, { path: backup, rootIdentity: f.identity });
    handles.push(restored);
    const resolved = await restored.call('/v1/resolve/hello.mineral');
    assert.equal(resolved.status, 200);
    const record = await verifySiteRecord(resolved.body, f.identity.publicKey, networkId, restored.now());
    assert.equal(record.rootHash, published.body.rootHash);
    assert.equal((await restored.call('/v1/nodes/trusted')).body.nodes[0].nodeId, server.id);
  } finally {
    for (const handle of handles) handle.close();
    for (const name of await readdir(directory)) await unlink(joinPath(directory, name));
    await rmdir(directory);
  }
});
