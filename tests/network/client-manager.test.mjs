import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { createClientManager } from '../../apps/mineral-client/manager.mjs';

test('MineralClient manager authorizes local start and stop, and reports connection state', async (context) => {
  let started = 0;
  let stopped = 0;
  const manager = createClientManager(async (signal, report) => {
    started += 1;
    report({ active: true, level: 3, ipv4: '100.109.0.2', ipv6: 'fd42:f1bf:3c10:1::2', peers: 1 });
    if (!signal.aborted) await new Promise((done) => signal.addEventListener('abort', done, { once: true }));
    stopped += 1;
  }, () => ({ active: true, transfer: 'test peer 1024 512' }));
  manager.server.listen(0, '127.0.0.1');
  await once(manager.server, 'listening');
  context.after(() => manager.close());
  const base = `http://127.0.0.1:${manager.server.address().port}`;
  const local = { Authorization: `Bearer ${manager.token}`, Origin: base };
  const action = (path, headers) => fetch(`${base}/${path}`, { method: 'POST', headers });
  assert.equal((await action('connect', { Origin: base })).status, 401);
  assert.equal((await action('connect', { ...local, Origin: 'https://example.invalid' })).status, 403);
  assert.equal(started, 0);
  assert.equal((await action('connect', local)).status, 202);
  assert.equal((await action('connect', local)).status, 409);
  const status = async () => (await fetch(`${base}/status`, { headers: local })).json();
  const online = await status();
  assert.equal(online.phase, 'active');
  assert.equal(online.detail.level, 3);
  assert.equal(online.transport.active, true);
  assert.equal((await action('disconnect', local)).status, 202);
  assert.equal((await status()).phase, 'stopped');
  assert.equal(stopped, 1);
});
