import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { FileContentStore } from '../../packages/mineral-storage/index.mjs';
import { generateIdentity, manifestHash, sha256Hex, sign, verifySiteRecord } from '../../packages/mineral-protocol/index.mjs';
import { createManifest, signManifest } from '../../packages/mineral-sdk-ts/index.mjs';
import { restorePexte, snapshotPexte } from './backup.mjs';
import { openState } from './state.mjs';

test('storage verifies staged bytes, deduplicates and repairs a damaged blob', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mineral-cas-'));
  try {
    const store = await new FileContentStore(directory, { maxStorageBytes: 32, maxBlobBytes: 16 }).initialize();
    const bytes = Buffer.from('hello');
    const hash = await sha256Hex(bytes);
    await assert.rejects(store.put(hash, [Buffer.from('other')], bytes.length), { code: 'INVALID_BLOB' });
    assert.equal(await store.has(hash, bytes.length), false);
    await store.put(hash, [bytes], bytes.length);
    await store.put(hash, [bytes], bytes.length);
    assert.equal(store.bytesUsed, bytes.length);
    assert.deepEqual(await store.read(hash), bytes);
    await writeFile(join(directory, hash), 'other');
    await assert.rejects(store.read(hash), { code: 'CORRUPT_BLOB' });
    await store.put(hash, [bytes], bytes.length);
    assert.deepEqual(await store.read(hash), bytes);
    await assert.rejects(store.put(hash, [bytes], 17), { code: 'BLOB_LIMIT' });
  } finally { await rm(directory, { force: true, recursive: true }); }
});

test('inventory exposes only available data and persists a monotonic tombstone', async () => {
  const owner = await generateIdentity();
  const root = await generateIdentity();
  const networkId = 'content-test';
  const bytes = Buffer.from('<h1>MineralNetwork</h1>');
  const manifest = await createManifest({ networkId, ownerPublicKey: owner.publicKey, address: 'local.mineral',
    files: [{ path: 'index.html', mimeType: 'text/html', bytes }] });
  const { ownerSignature } = await signManifest(manifest, owner.privateKey);
  const rootHash = await manifestHash(manifest);
  const unsigned = { manifest, rootHash, ownerSignature, issuedAt: new Date(Date.now() - 1000).toISOString(),
    expiresAt: new Date(Date.now() + 60_000).toISOString() };
  const published = { ...unsigned, signature: await sign(root.privateKey, { purpose: 'site-record', record: unsigned }) };
  const tombstone = { ...unsigned, issuedAt: new Date().toISOString(), unpublished: true };
  const removal = { ...tombstone, signature: await sign(root.privateKey, { purpose: 'site-record', record: tombstone }) };
  const file = manifest.files[0];
  const directory = await mkdtemp(join(tmpdir(), 'mineral-inventory-'));
  try {
    const path = join(directory, 'inventory.sqlite');
    const first = openState(path);
    try {
      first.accept(await verifySiteRecord(published, root.publicKey, networkId));
      assert.equal(first.blobSize(file.hash), undefined);
      first.accept(published, true);
      assert.equal(first.blobSize(file.hash), file.size);
      assert.equal(first.resolve(manifest.address).rootHash, rootHash);
      first.accept(await verifySiteRecord(removal, root.publicKey, networkId));
      assert.equal(first.blobSize(file.hash), undefined);
    } finally { first.close(); }
    const restarted = openState(path);
    try {
      assert.equal(restarted.accept(published, true), false);
      assert.equal(restarted.blobSize(file.hash), undefined);
      assert.equal(restarted.resolve(manifest.address), undefined);
      assert.equal(restarted.list('', 1).records[0].unpublished, true);
    } finally { restarted.close(); }
  } finally { await rm(directory, { force: true, recursive: true }); }
});

test('offline snapshot restores the inventory and blobs, and rejects damaged backups', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mineral-snapshot-'));
  try {
    const source = join(directory, 'source');
    const snapshot = join(directory, 'backup');
    const restored = join(directory, 'restored');
    const limits = { maxStorageBytes: 1024, maxBlobBytes: 256 };
    const store = await new FileContentStore(join(source, 'blobs'), limits).initialize();
    const inventory = openState(join(source, 'inventory.sqlite'));
    try { inventory.setMeta('test-marker', { confirmed: true }); }
    finally { inventory.close(); }
    const content = Buffer.from('backup content');
    const digest = await sha256Hex(content);
    await store.put(digest, [content], content.length);
    assert.equal((await snapshotPexte(source, snapshot)).files, 2);
    assert.equal((await restorePexte(snapshot, restored)).files, 2);
    const restoredInventory = openState(join(restored, 'inventory.sqlite'));
    try { assert.deepEqual(restoredInventory.getMeta('test-marker'), { confirmed: true }); }
    finally { restoredInventory.close(); }
    const restoredBlobs = await new FileContentStore(join(restored, 'blobs'), limits).initialize();
    assert.deepEqual(await restoredBlobs.read(digest), content);
    await writeFile(join(snapshot, 'blobs', digest), 'damaged');
    await assert.rejects(restorePexte(snapshot, join(directory, 'bad-restore')), /verification/);
  } finally { await rm(directory, { force: true, recursive: true }); }
});
