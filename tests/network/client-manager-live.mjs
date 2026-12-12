import assert from 'node:assert/strict';
import { once } from 'node:events';
import { setTimeout } from 'node:timers/promises';
import { runTunnel, currentStatus } from '../../apps/mineral-client/client.mjs';
import { createClientManager } from '../../apps/mineral-client/manager.mjs';

const [profile, identity] = process.argv.slice(2);
const managed = createClientManager((signal, report) => runTunnel(profile, identity, signal, report));
managed.server.listen(0, '127.0.0.1');
await once(managed.server, 'listening');
const base = `http://127.0.0.1:${managed.server.address().port}`;
const headers = { Authorization: `Bearer ${managed.token}`, Origin: base };
const api = (path, method = 'GET') => fetch(`${base}/${path}`, { method, headers, signal: AbortSignal.timeout(8000) });

async function expect(expected) {
  for (let attempt = 0; attempt < 20; attempt++) {
    const info = await (await api('status')).json();
    if (info.phase === 'failed') assert.fail(info.error);
    if (info.phase === expected) return info;
    await setTimeout(200);
  }
  assert.fail(`MineralClient manager did not reach ${expected}`);
}

try {
  assert.equal(currentStatus().active, false);
  assert.equal((await api('connect', 'POST')).status, 202);
  assert.equal((await expect('active')).transport.active, true);
  assert.equal((await api('disconnect', 'POST')).status, 202);
  await expect('stopped');
  assert.equal(currentStatus().active, false);
  console.log('MineralClient manager started and stopped a real WireGuard adapter over its authenticated local API.');
} finally { await managed.close(); }
