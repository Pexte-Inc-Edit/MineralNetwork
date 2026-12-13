import assert from 'node:assert/strict';
import test from 'node:test';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { startLocalNetwork } from '../../scripts/local.mjs';
import { devToolsJson, devToolsTimeout, launchChromium } from './chromium.mjs';

async function until(check, name) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const result = await check();
    if (result) return result;
    await delay(90);
  }
  throw new Error(`Timed out waiting for ${name}`);
}

async function chromium(context, executable, directory) {
  const { port, close } = await launchChromium(executable, join(directory, 'headless'));
  context.after(close);
  const targets = await devToolsJson(port, '/json/list');
  const ws = new WebSocket(targets.find(({ type }) => type === 'page').webSocketDebuggerUrl);
  context.after(() => ws.close());
  await once(ws, 'open', { signal: AbortSignal.timeout(devToolsTimeout) }).catch((cause) => {
    throw new Error('Could not connect to Chromium page DevTools WebSocket', { cause });
  });
  let next = 1;
  const promises = new Map();
  ws.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data);
    const callback = promises.get(message.id);
    if (callback) {
      promises.delete(message.id);
      clearTimeout(callback.timer);
      if (message.error) callback.reject(new Error(message.error.message));
      else callback.resolve(message.result);
    }
  });
  return (method, params = {}) => new Promise((resolve, reject) => {
    const id = next++;
    const timer = setTimeout(() => { promises.delete(id); reject(new Error(`Timeout in ${method}`)); }, devToolsTimeout);
    promises.set(id, { resolve, reject, timer });
    ws.send(JSON.stringify({ id, method, params }));
  });
}

test('MineralBrowser displays verified pages and removes the frame on a policy change', {
  skip: !process.env.MINERAL_CHROMIUM, timeout: 75_000,
}, async (context) => {
  const directory = await mkdtemp(join(tmpdir(), 'mineral-browser-test-'));
  const network = await startLocalNetwork({ directory, portBase: 39000 + process.pid % 1000 * 6 });
  context.after(() => network.close());
  let call;
  try { call = await chromium(context, process.env.MINERAL_CHROMIUM, directory); }
  finally { context.after(() => rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 })); }
  await call('Page.navigate', { url: network.browserUrl });
  const evaluate = async (expression) => {
    const result = await call('Runtime.evaluate', { expression, returnByValue: true });
    return result.result?.value;
  };
  await until(() => evaluate("document.querySelector('#verification')?.dataset.state === 'ready'"), 'verification badge');
  assert.equal(await evaluate("document.querySelector('#site-frame').getAttribute('sandbox')"), '');
  assert.match(await evaluate("document.querySelector('#site-frame').srcdoc"), /Hello Mineral/);
  await evaluate("document.querySelector('#links button').click()");
  await until(() => evaluate("document.querySelector('#view-address')?.textContent.endsWith('/about.html')"), 'site link');
  await evaluate("document.querySelector('#theme').click(); document.querySelector('#new-tab').click();");
  assert.equal(await evaluate('document.documentElement.dataset.theme'), 'dark');
  assert.equal(await evaluate("document.querySelectorAll('#tabs .tab').length"), 2);
  assert.equal(await evaluate("document.querySelector('#site-frame').hasAttribute('srcdoc')"), false);
  await evaluate("document.querySelector('#tabs .tab button').click()");
  await until(() => evaluate("document.querySelector('#view-address')?.textContent.endsWith('/about.html')"), 'tab restore');
  await evaluate("const select = document.querySelector('#level'); select.value = '1'; select.dispatchEvent(new Event('change'));");
  await until(() => evaluate("document.querySelector('#state-copy')?.textContent.includes('有効な配信元証明')"), 'level 1 origin rejection');
  assert.equal(await evaluate("document.querySelector('#site-frame').hasAttribute('srcdoc')"), false);
});
