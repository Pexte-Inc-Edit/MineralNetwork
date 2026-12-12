import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { cacheSites, createContentPeer } from '../../apps/mineral-content-peer/server.mjs';
import { openVerifiedSite } from '../../apps/mineral-browser-web/reader.mjs';
import { generateIdentity } from '../../packages/mineral-protocol/index.mjs';
import { createManifest, MineralClient, signManifest } from '../../packages/mineral-sdk-ts/index.mjs';
import { startLocalNetwork } from '../../scripts/local.mjs';

test('an opted-in tier-3 peer fetches permitted content and serves it independently', { timeout: 45_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mineral-content-peer-'));
  const portBase = 47000 + process.pid % 800 * 6;
  const port = portBase + 6;
  const origin = `http://127.0.0.1:${port}`;
  let network;
  let peer;
  try {
    network = await startLocalNetwork({ directory, portBase });
    const { networkId, rootPublicKey } = network;
    const source = network.clients[0];
    const identity = await generateIdentity();
    const rootClient = new MineralClient({ origin: network.root.url, networkId, rootPublicKey });
    const lease = await rootClient.registerNode({ protocolVersion: 1, networkId, nodeId: identity.id,
      publicKey: identity.publicKey, wireguardPublicKey: null, endpoint: origin, createdAt: new Date().toISOString() }, identity.privateKey);
    const share = 'share.mineral';
    const noShare = 'hello.mineral';
    const files = [{ path: 'index.html', mimeType: 'text/html', bytes: new TextEncoder().encode('<h1>Peer publication</h1>') }];
    const manifest = await createManifest({ networkId, address: share, ownerPublicKey: network.owner.publicKey,
      redistribution: true, license: 'CC0-1.0', files });
    const file = manifest.files[0];
    await source.stage(file.hash, files[0].bytes);
    const published = await source.publish(await signManifest(manifest, network.owner.privateKey));
    const config = { networkId, rootPublicKey, identity, lease, publicOrigin: origin, sourceOrigin: network.servers[0],
      siteAddresses: [share, noShare], storageDir: join(directory, 'opted-peer') };
    await assert.rejects(cacheSites(config), /explicit opt-in/);
    assert.deepEqual(await cacheSites({ ...config, redistribute: true }), { cached: [share], unavailable: [noShare] });
    peer = await createContentPeer({ ...config, redistribute: true });
    peer.listen(port, '127.0.0.1');
    await once(peer, 'listening');
    const noContent = await fetch(`${origin}/v1/resolve/${noShare}`);
    assert.equal(noContent.status, 404);
    await noContent.body?.cancel();
    const first = network.pexte[0];
    await new Promise((done) => first.close(done));
    await network.root.close();
    const configForBrowser = { networkId, rootPublicKey, sources: [lease] };
    const loaded = await openVerifiedSite(configForBrowser, share, null, 1, null);
    assert.equal(loaded.record.rootHash, published.rootHash);
    assert.match(loaded.html, /Peer publication/);
    await assert.rejects(openVerifiedSite(configForBrowser, share, null, 5, null), /有効な配信元証明/);
  } finally {
    if (peer) { peer.close(); await peer.closed; }
    await network?.close();
    await rm(directory, { force: true, recursive: true, maxRetries: 3, retryDelay: 200 });
  }
});
