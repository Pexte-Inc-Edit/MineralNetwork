import { generateIdentity, isHash, sha256Hex, verifyNodeLease, verifySiteRecord } from '../../packages/mineral-protocol/index.mjs';
import { checkHighWater, orderSources } from '../../packages/mineral-shield/index.mjs';
import { acceptOffer, maxPeerFile, offerFile } from '../../packages/mineral-webrtc/index.mjs';
import { loadReader, normalizeAddress, readResponse } from './reader.mjs';

const get = (id) => document.getElementById(id);
const configUrl = new URL('./network.json', import.meta.url);
const decoder = new TextDecoder('utf-8', { fatal: true });
const marks = new Map();
let config;
let identity;
let active;
let sourceChoices = [];
let downloadUrl;

const level = () => Number(get('level').value);
const show = (message) => { get('status').textContent = message; };

function controls() {
  const allowed = Boolean(config && identity && level() < 5);
  get('offer').disabled = !allowed || Boolean(active) || !sourceChoices.length;
  get('answer').disabled = !allowed || Boolean(active);
  get('connect').disabled = !allowed || !active?.sender || active?.applying === true;
  get('stop').disabled = !active;
}

function chooseSources() {
  sourceChoices = orderSources(config?.sources ?? [], level());
  get('source').replaceChildren(...sourceChoices.map((source, index) => new Option(`第${source.tier}階層 ${source.endpoint}`, index)));
  controls();
}

function clearDownload() {
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = undefined;
  get('download').hidden = true;
  get('download').removeAttribute('href');
}

function clearSession() {
  const old = active;
  active = undefined;
  old?.request.abort();
  old?.sender?.close();
  old?.receiver?.close();
  get('output-code').value = '';
  controls();
}

function statusForLevel() {
  return level() === 5 ? 'Level 5 ではピア接続を開始しません。' : '指紋を交換して、オファーを作成または入力してください。';
}

function peerId() {
  const value = get('peer').value.trim().toLowerCase();
  if (!isHash(value) || value === identity.id) throw new Error('相手の64桁の指紋を入力してください。');
  return value;
}

function readCode() {
  const raw = get('input-code').value.trim();
  if (raw.length === 0 || raw.length > 32_000) throw new Error('相手から受け取った接続コードを入力してください。');
  try { return JSON.parse(raw); }
  catch { throw new Error('接続コードを最初から最後までコピーしてください。'); }
}

function start() {
  if (!config || !identity || level() === 5 || active) throw new Error('現在の設定では新しいピア接続を開始できません。');
  clearDownload();
  const context = { request: new AbortController() };
  active = context;
  controls();
  return context;
}

function stopOnError(context, error) {
  if (active !== context) return;
  clearSession();
  show(error.message);
}

function markKey(siteId) { return `mineral-version/${config.networkId}/${config.rootPublicKey}/${siteId}`; }

function getMark(siteId) {
  const key = markKey(siteId);
  try { return JSON.parse(localStorage.getItem(key)) ?? marks.get(key); }
  catch { return marks.get(key); }
}

async function remember(record, signal) {
  const id = record.manifest.siteId;
  const key = markKey(id);
  const save = () => {
    signal.throwIfAborted();
    checkHighWater(record, getMark(id));
    const mark = { version: record.manifest.version, rootHash: record.rootHash, unpublished: Boolean(record.unpublished) };
    marks.set(key, mark);
    try { localStorage.setItem(key, JSON.stringify(mark)); } catch { /* The session keeps an in-memory version. */ }
  };
  if (navigator.locks) await navigator.locks.request(key, { signal }, save);
  else save();
}

async function prepareSource(source, address, path, signal) {
  const lease = await verifyNodeLease(source, config.rootPublicKey, config.networkId);
  if (!orderSources([lease], level()).length || lease.status !== 'active') throw new Error('この接続レベルで利用できる取得元を選択してください。');
  const response = await readResponse(`${lease.endpoint}/v1/resolve/${address}`, 1024 * 1024, signal);
  const record = await verifySiteRecord(JSON.parse(decoder.decode(response)), config.rootPublicKey, config.networkId);
  if (record.manifest.address !== address || record.unpublished || !record.manifest.redistribution) {
    throw new Error('このサイトには公開者の再配信許可がありません。');
  }
  await remember(record, signal);
  const file = record.manifest.files.find((entry) => entry.path === (path || record.manifest.entryPoint));
  if (!file || file.size > maxPeerFile) throw new Error('4 MiB 以下のファイルを選択してください。');
  if (Date.parse(lease.expiresAt) <= Date.now()) throw new Error('取得元の証明の有効期限が切れました。');
  const bytes = await readResponse(`${lease.endpoint}/v1/blobs/${file.hash}`, file.size, signal);
  if (bytes.length !== file.size || await sha256Hex(bytes) !== file.hash) throw new Error('配信元のファイルを検証できませんでした。');
  return { record, path: file.path, bytes };
}

get('level').addEventListener('change', () => {
  clearSession();
  clearDownload();
  chooseSources();
  show(statusForLevel());
});
get('stop').addEventListener('click', () => { clearSession(); clearDownload(); show('ピア接続を切断しました。'); });

get('offer').addEventListener('click', async () => {
  let context;
  try {
    const recipientId = peerId();
    const address = normalizeAddress(get('address').value);
    const path = get('path').value.trim();
    const source = sourceChoices[Number(get('source').value)];
    if (!source) throw new Error('許可された取得元を選択してください。');
    context = start();
    const { signal } = context.request;
    show('公開記録とファイルを検証しています。');
    const content = await prepareSource(source, address, path, signal);
    signal.throwIfAborted();
    const sender = await offerFile({ config, identity, recipientId, level: level(), signal, ...content });
    if (signal.aborted) { sender.close(); return; }
    context.sender = sender;
    controls();
    get('output-code').value = JSON.stringify(sender.offer);
    show('オファーを相手へ渡し、返された応答コードを入力してください。');
    await sender.done;
    if (active === context) { clearSession(); show('相手がファイルの受信と検証を完了しました。'); }
  } catch (error) { if (context) stopOnError(context, error); else show(error.message); }
});

get('answer').addEventListener('click', async () => {
  let context;
  try {
    const expectedPeerId = peerId();
    const offer = readCode();
    context = start();
    const { signal } = context.request;
    show('オファーの署名を検証しています。');
    const receiver = await acceptOffer({ config, identity, expectedPeerId, level: level(), offer, signal,
      highWater: getMark, onRecord: (record) => remember(record, signal) });
    if (signal.aborted) { receiver.close(); return; }
    context.receiver = receiver;
    get('output-code').value = JSON.stringify(receiver.answer);
    show(`「${offer.message.asset.path}」の応答コードを送信者に渡してください。`);
    const { file, bytes } = await receiver.result;
    if (active !== context) return;
    downloadUrl = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const download = get('download');
    download.download = file.path.split('/').at(-1);
    download.href = downloadUrl;
    download.hidden = false;
    show(`受信と検証が完了しました。${file.path} · ${file.size} バイト`);
    await receiver.closed;
    if (active === context) {
      active = undefined;
      get('output-code').value = '';
      controls();
    }
  } catch (error) { if (context) stopOnError(context, error); else show(error.message); }
});

get('connect').addEventListener('click', async () => {
  const context = active;
  if (!context?.sender || context.applying || level() === 5) return;
  try {
    context.applying = true;
    controls();
    await context.sender.connect(readCode());
    if (active === context) show('ピアへ直接接続しています。');
  } catch (error) {
    if (active !== context) return;
    context.applying = false;
    controls();
    show(error.message);
  }
});

window.addEventListener('pagehide', () => { clearSession(); clearDownload(); });

try {
  if (!window.isSecureContext || !globalThis.RTCPeerConnection) throw new Error('HTTPS の WebRTC 対応ブラウザで開いてください。');
  [config, identity] = await Promise.all([loadReader(configUrl), generateIdentity()]);
  get('fingerprint').value = identity.id;
  if (config.defaultSite) get('address').value = config.defaultSite;
  chooseSources();
  show(statusForLevel());
} catch (error) { show(error.message); }
