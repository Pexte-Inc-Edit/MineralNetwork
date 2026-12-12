import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createManifest, signManifest } from '../../packages/mineral-sdk-ts/index.mjs';
import { startLocalNetwork } from '../../scripts/local.mjs';

async function eventually(check, what) {
  for (let attempt = 0; attempt < 125; attempt += 1) {
    const value = await check();
    if (value) return value;
    await delay(100);
  }
  throw new Error(`Timeout while waiting for ${what}`);
}

async function startChrome(directory) {
  const profile = join(directory, 'chrome-profile');
  const child = spawn(process.env.MINERAL_CHROMIUM, ['--headless=new', '--remote-debugging-port=0', '--disable-background-networking',
    `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore', windowsHide: true });
  let ws;
  let error;
  child.once('error', (failure) => { error = failure; });
  const close = async () => {
    ws?.close();
    if (child.exitCode === null && child.signalCode === null && !error) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
  };
  try {
    const port = await eventually(async () => {
      if (error) throw error;
      if (child.exitCode !== null) throw new Error('Chromium exited before its debugger was available');
      try { return (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0]; }
      catch (failure) { if (!['ENOENT', 'EBUSY'].includes(failure.code)) throw failure; return null; }
    }, 'Chromium debugging port');
    const details = await (await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(3000) })).json();
    ws = new WebSocket(details.webSocketDebuggerUrl);
    await once(ws, 'open');
    let id = 0;
    const calls = new Map();
    ws.addEventListener('message', ({ data }) => {
      const payload = JSON.parse(data);
      const callback = calls.get(payload.id);
      if (!callback) return;
      calls.delete(payload.id);
      clearTimeout(callback.timer);
      if (payload.error) callback.reject(new Error(payload.error.message));
      else callback.resolve(payload.result);
    });
    function request(method, params = {}, sessionId) {
      return new Promise((resolve, reject) => {
        const sequence = ++id;
        const timer = setTimeout(() => { calls.delete(sequence); reject(new Error(`DevTools command timed out: ${method}`)); }, 5000);
        calls.set(sequence, { resolve, reject, timer });
        ws.send(JSON.stringify({ id: sequence, method, params, sessionId }));
      });
    }
    async function page(url, downloadPath) {
      const { browserContextId } = await request('Target.createBrowserContext');
      if (downloadPath) await request('Browser.setDownloadBehavior', { browserContextId, behavior: 'allow', downloadPath });
      const { targetId } = await request('Target.createTarget', { browserContextId, url: 'about:blank' });
      const { sessionId } = await request('Target.attachToTarget', { targetId, flatten: true });
      await request('Page.navigate', { url }, sessionId);
      return async (expression) => {
        const response = await request('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, sessionId);
        if (response.exceptionDetails) throw new Error(response.exceptionDetails.exception?.description ?? response.exceptionDetails.text);
        return response.result.value;
      };
    }
    return { page, close };
  } catch (failure) { await close(); throw failure; }
}

const valueOf = (selector) => `document.querySelector(${JSON.stringify(selector)})?.value`;
const status = "document.querySelector('#status')?.textContent";
const fill = (selector, value) => `document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)}`;
const level = (value) => `${fill('#level', value)}; document.querySelector('#level').dispatchEvent(new Event('change'))`;
const click = (selector) => `document.querySelector(${JSON.stringify(selector)}).click()`;

test('two Chromium contexts exchange an authenticated WebRTC offer and verify a chunked file', {
  skip: !process.env.MINERAL_CHROMIUM, timeout: 50_000,
}, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mineral-webrtc-'));
  let chrome;
  let network;
  try {
    network = await startLocalNetwork({ directory, portBase: 54000 + process.pid % 500 * 6 });
    const address = 'webrtc.mineral';
    const bytes = Buffer.alloc(400 * 1024);
    for (let index = 0; index < bytes.length; index += 1) bytes[index] = index % 251;
    const files = [{ path: 'index.html', mimeType: 'text/html', bytes: Buffer.from('<h1>File exchange</h1>') },
      { path: 'payload.bin', mimeType: 'application/octet-stream', bytes }];
    const manifest = await createManifest({ networkId: network.networkId, address, ownerPublicKey: network.owner.publicKey,
      files, redistribution: true, license: 'CC0-1.0' });
    const [publisher] = network.clients;
    for (const file of manifest.files) await publisher.stage(file.hash, files.find(({ path }) => path === file.path).bytes);
    await publisher.publish(await signManifest(manifest, network.owner.privateKey));
    await network.pexte[1].sync();

    chrome = await startChrome(directory);
    const downloads = join(directory, 'downloads');
    await mkdir(downloads);
    const url = new URL('p2p.html', network.browserUrl).href;
    const [sender, receiver] = await Promise.all([chrome.page(url), chrome.page(url, downloads)]);
    const [senderId, receiverId] = await Promise.all([
      eventually(() => sender(valueOf('#fingerprint')), 'sender fingerprint'),
      eventually(() => receiver(valueOf('#fingerprint')), 'receiver fingerprint'),
    ]);
    assert.notEqual(senderId, receiverId);
    assert.equal(await sender("document.querySelector('#offer').disabled"), true);
    await sender(`${level('2')}; ${fill('#peer', receiverId)}; ${fill('#address', address)}; ${fill('#path', 'payload.bin')}; ${click('#offer')}`);
    const offerText = await eventually(() => sender(valueOf('#output-code')), 'signed offer').catch(async (error) => {
      throw new Error(`${error.message}. Sender: ${await sender(status)}`);
    });
    const offer = JSON.parse(offerText);
    assert.equal(offer.message.asset.size, bytes.length);
    const forged = JSON.stringify({ ...offer, signature: 'A'.repeat(86) });
    await receiver(`${level('2')}; ${fill('#peer', senderId)}; ${fill('#input-code', forged)}; ${click('#answer')}`);
    await eventually(async () => (await receiver(status)).includes('署名が一致しません'), 'forged signal rejection');
    assert.equal(await receiver(valueOf('#output-code')), '');
    await receiver(`${fill('#input-code', offerText)}; ${click('#answer')}`);
    const answer = await eventually(() => receiver(valueOf('#output-code')), 'signed answer').catch(async (error) => {
      throw new Error(`${error.message}. Receiver: ${await receiver(status)}`);
    });
    await sender(`${fill('#input-code', answer)}; ${click('#connect')}`);
    await eventually(async () => (await receiver(status)).includes('受信と検証が完了'), 'verified file').catch(async (error) => {
      throw new Error(`${error.message}. Sender: ${await sender(status)}. Receiver: ${await receiver(status)}`);
    });
    await eventually(async () => (await sender(status)).includes('相手がファイルの受信と検証を完了'), 'receiver confirmation');
    await receiver(click('#download'));
    const downloaded = await eventually(async () => {
      try { return await readFile(join(downloads, 'payload.bin')); }
      catch (error) { if (error.code !== 'ENOENT') throw error; return null; }
    }, 'downloaded file');
    assert.deepEqual(downloaded, bytes);
    await receiver(level('5'));
    assert.equal(await receiver("document.querySelector('#download').hidden"), true);
  } finally {
    await chrome?.close();
    await network?.close();
    await rm(directory, { force: true, recursive: true, maxRetries: 5, retryDelay: 300 });
  }
});
