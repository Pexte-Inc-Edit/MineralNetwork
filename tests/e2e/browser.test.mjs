import assert from 'node:assert/strict';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { startLocalNetwork } from '../../scripts/local.mjs';

async function until(check, name) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const result = await check();
    if (result) return result;
    await delay(90);
  }
  throw new Error(`Timed out waiting for ${name}`);
}

async function chromium(context, executable, directory) {
  const profile = join(directory, 'headless');
  const child = spawn(executable, ['--headless=new', '--remote-debugging-port=0', '--disable-background-networking',
    `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore', windowsHide: true });
  let launchError;
  child.once('error', (error) => { launchError = error; });
  context.after(async () => {
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
  });
  const port = await until(async () => {
    if (launchError) throw launchError;
    if (child.exitCode !== null) throw new Error(`Chromium exited with ${child.exitCode}`);
    try { return (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0]; }
    catch (error) { if (!['ENOENT', 'EBUSY'].includes(error.code)) throw error; return null; }
  }, 'Chromium');
  const response = await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(3000) });
  const targets = await response.json();
  const ws = new WebSocket(targets.find(({ type }) => type === 'page').webSocketDebuggerUrl);
  await once(ws, 'open');
  context.after(() => ws.close());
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
    const timer = setTimeout(() => { promises.delete(id); reject(new Error(`Timeout in ${method}`)); }, 5000);
    promises.set(id, { resolve, reject, timer });
    ws.send(JSON.stringify({ id, method, params }));
  });
}

test('MineralBrowser displays verified pages and removes the frame on a policy change', {
  skip: !process.env.MINERAL_CHROMIUM, timeout: 35_000,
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
