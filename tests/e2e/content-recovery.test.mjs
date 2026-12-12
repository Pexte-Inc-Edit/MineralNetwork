import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { MineralClient, createManifest, signManifest } from '../../packages/mineral-sdk-ts/index.mjs';
import { startLocalNetwork } from '../../scripts/local.mjs';

test('a Pexte replica repairs damage and observes owner withdrawal', { timeout: 45_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mineral-recovery-'));
  let network;
  try {
    network = await startLocalNetwork({ directory, portBase: 40000 + process.pid % 800 * 6 });
    const [writer, replica] = network.clients;
    const published = await writer.resolve('hello.mineral');
    const file = published.manifest.files.find(({ path }) => path === published.manifest.entryPoint);
    const original = await writer.blob(file.hash, file.size);
    await writeFile(join(directory, 'pexte-1', 'blobs', file.hash), Buffer.alloc(file.size, 42));
    await assert.rejects(replica.blob(file.hash, file.size), { code: 'CORRUPT_BLOB' });
    await network.pexte[1].sync();
    assert.deepEqual(await replica.blob(file.hash, file.size), original);

    const removed = await writer.unpublish(published, network.owner.privateKey);
    assert.equal(removed.unpublished, true);
    await network.pexte[1].sync();
    assert.equal((await replica.site(published.manifest.siteId)).unpublished, true);
    await assert.rejects(replica.resolve(published.manifest.address), { status: 404 });
    await assert.rejects(replica.blob(file.hash, file.size), { status: 404 });

    const files = [
      { path: 'empty.txt', mimeType: 'text/plain', bytes: new Uint8Array() },
      { path: 'index.html', mimeType: 'text/html', bytes: new TextEncoder().encode('<h1>Site renewed</h1>') },
    ];
    const manifest = await createManifest({ networkId: network.networkId, address: published.manifest.address,
      ownerPublicKey: network.owner.publicKey, files, version: 2, previousRootHash: removed.rootHash, license: 'CC0-1.0' });
    const anonymous = new MineralClient({ origin: network.servers[0], networkId: network.networkId, rootPublicKey: network.rootPublicKey });
    await assert.rejects(anonymous.stage(manifest.files[0].hash, files[0].bytes), { status: 401 });
    for (const file of manifest.files) await writer.stage(file.hash, files.find((item) => item.path === file.path).bytes);
    const stale = { ...manifest, createdAt: new Date(Date.now() - 20 * 60_000).toISOString() };
    await assert.rejects(writer.publish(await signManifest(stale, network.owner.privateKey)), { code: 'STALE_MANIFEST' });
    const renewed = await writer.publish(await signManifest(manifest, network.owner.privateKey));
    await network.pexte[1].sync();
    assert.equal((await replica.resolve(published.manifest.address)).rootHash, renewed.rootHash);
    assert.equal((await replica.blob(manifest.files[0].hash, 0)).byteLength, 0);
  } finally {
    await network?.close();
    await rm(directory, { force: true, recursive: true, maxRetries: 3, retryDelay: 200 });
  }
});
