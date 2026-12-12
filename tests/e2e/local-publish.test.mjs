import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startLocalNetwork } from '../../scripts/local.mjs';
import { createManifest, signManifest } from '../../packages/mineral-sdk-ts/index.mjs';
import { generateIdentity } from '../../packages/mineral-protocol/index.mjs';
import { loadReader, openVerifiedSite } from '../../apps/mineral-browser-web/reader.mjs';

test('publishes, updates, replicates and reads from a second server during outages', { timeout: 60_000 }, async (context) => {
  const directory = await mkdtemp(join(tmpdir(), 'mineral-e2e-'));
  const portBase = 26000 + process.pid % 2000 * 6;
  const network = await startLocalNetwork({ directory, portBase });
  context.after(async () => {
    await network.close();
    await rm(directory, { recursive: true, force: true, maxRetries: 3, retryDelay: 200 });
  });
  const [publisher, replica] = network.clients;
  const address = 'hello.mineral';
  const first = await publisher.resolve(address);
  assert.equal(first.manifest.version, 1);
  assert.equal((await replica.resolve(address)).rootHash, first.rootHash);

  const files = [{ path: 'index.html', mimeType: 'text/html', bytes: new TextEncoder().encode('<h1>MineralNetwork v2</h1>') }];
  const manifest = await createManifest({ networkId: network.networkId, address,
    ownerPublicKey: network.owner.publicKey, files, version: 2, previousRootHash: first.rootHash, license: 'CC0-1.0' });
  const hash = manifest.files[0].hash;
  await publisher.stage(hash, files[0].bytes);
  const staged = await fetch(`${network.servers[0]}/v1/blobs/${hash}`);
  assert.equal(staged.status, 404);
  await staged.body?.cancel();
  const outsider = await generateIdentity();
  await assert.rejects(publisher.publish(await signManifest(manifest, outsider.privateKey)));
  const second = await publisher.publish(await signManifest(manifest, network.owner.privateKey));
  await network.pexte[1].sync();
  assert.equal((await replica.resolve(address)).rootHash, second.rootHash);
  assert.deepEqual(await replica.blob(hash, files[0].bytes.length), files[0].bytes);

  const config = await loadReader(new URL('network.json', network.browserUrl));
  await assert.rejects(openVerifiedSite(config, address, null, 1, null), /有効な配信元証明/);
  const denied = await fetch(new URL('v1/operator/status', network.managerUrl));
  assert.equal(denied.status, 401);
  await denied.body?.cancel();
  await new Promise((resolve) => network.pexte[0].close(resolve));
  await network.root.close();
  const page = await openVerifiedSite(config, address, null, 5, { version: 2, rootHash: second.rootHash });
  assert.equal(page.endpoint, network.servers[1]);
  assert.match(page.html, /MineralNetwork v2/);
  await assert.rejects(openVerifiedSite(config, address, null, 5, { version: 3, rootHash: hash }), /既に検証/);
});
