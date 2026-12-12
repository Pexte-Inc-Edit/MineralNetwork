import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { startMineralRoot } from '../../apps/mineral-root/server.mjs';
import { generateIdentity } from '../../packages/mineral-protocol/index.mjs';

const command = promisify(execFile);
const client = fileURLToPath(new URL('../../apps/mineral-client/client.mjs', import.meta.url));

async function invoke(...args) {
  const { stdout } = await command(process.execPath, [client, ...args], { timeout: 10_000, windowsHide: true });
  return JSON.parse(stdout);
}

test('MineralClient enrolls at MineralRoot and verifies provisioned profiles while the root is offline', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mineral-profile-'));
  const networkId = 'mineral-client-test';
  const rootIdentity = await generateIdentity();
  let close;
  try {
    const root = await startMineralRoot({
      networkId, identity: rootIdentity, dbPath: join(directory, 'root.sqlite'),
      adminToken: 'test-only-local-admin-token-32-characters', port: 45172, adminPort: 45173, allowLocalHttp: true,
    });
    close = root.close;
    const identity = join(directory, 'client-key.json');
    const profile = join(directory, 'profile.json');
    const node = await invoke('keygen', identity);
    assert.match(node.nodeId, /^[a-f0-9]{64}$/);
    const lease = await invoke('enroll', identity, root.url, networkId, rootIdentity.publicKey, '-');
    assert.equal(lease.nodeId, node.nodeId);
    assert.equal(lease.tier, 3);
    await invoke('profile', profile, identity, root.url, networkId, rootIdentity.publicKey, '1', '51820');
    const config = JSON.parse(await readFile(profile, 'utf8'));
    assert.equal(config.localLease.wireguardPublicKey, node.wireguardPublicKey);
    if (process.platform === 'win32') {
      const diskIdentity = JSON.parse(await readFile(identity, 'utf8'));
      assert.equal(typeof diskIdentity.dpapi, 'string');
      assert.deepEqual(Object.keys(diskIdentity), ['dpapi']);
    }
    await close();
    close = undefined;
    const inspected = await invoke('inspect', profile, identity);
    assert.equal(inspected.level, 1);
    assert.equal(inspected.local.ipv4, lease.ipv4);
    assert.equal(inspected.local.ipv6, lease.ipv6);
  } finally {
    if (close) await close();
    await rm(directory, { recursive: true, force: true });
  }
});
