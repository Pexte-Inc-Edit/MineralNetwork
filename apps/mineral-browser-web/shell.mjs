import { loadReader, normalizeAddress, openVerifiedSite } from './reader.mjs';
import { renderPage } from './preview.mjs';
import { checkHighWater } from '../../packages/mineral-shield/index.mjs';
import { siteIdFor } from '../../packages/mineral-protocol/index.mjs';

const byId = (id) => document.getElementById(id);
const form = byId('address-form');
const input = byId('address');
const frame = byId('site-frame');
const level = byId('level');
const configUrl = new URL('./network.json', import.meta.url);
const fields = ['owner', 'hash', 'version', 'source'];
const observed = new Map();
let config;
let pending;
const newTab = () => ({ page: null, history: [], position: -1 });
const tabs = [newTab()];
let active = tabs[0];

function stored(key, fallback) {
  try { return JSON.parse(localStorage.getItem(key)) ?? fallback; }
  catch { return fallback; }
}

function save(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); }
  catch { /* Ephemeral storage mode keeps this session usable. */ }
}

async function atHighWater(key, mark, record, signal) {
  const check = () => {
    signal.throwIfAborted();
    checkHighWater(record, observed.get(key));
    checkHighWater(record, stored(key, null));
    observed.set(key, mark);
    save(key, mark);
  };
  if (navigator.locks) await navigator.locks.request(key, { signal }, check);
  else check();
}

const bookmarkKey = 'mineralbookmarks.v1';
const savedBookmarks = stored(bookmarkKey, []);
const bookmarks = new Map(Array.isArray(savedBookmarks) ? savedBookmarks.filter((entry) => Array.isArray(entry)
  && typeof entry[0] === 'string' && typeof entry[1]?.address === 'string' && typeof entry[1]?.path === 'string') : []);

function renderBookmarks() {
  const area = byId('bookmarks');
  area.replaceChildren();
  for (const [key, page] of bookmarks) {
    const button = document.createElement('button');
    button.textContent = key;
    button.addEventListener('click', () => void navigate(page));
    area.append(button);
  }
}

function status(title, description, verification = '未検証', state = 'neutral') {
  frame.hidden = true;
  frame.removeAttribute('srcdoc');
  byId('empty-state').hidden = false;
  byId('view-address').textContent = '';
  byId('state-title').textContent = title;
  byId('state-copy').textContent = description;
  byId('verification').textContent = verification;
  byId('verification').dataset.state = state;
  for (const key of fields) byId(`detail-${key}`).textContent = '—';
  byId('page-links').hidden = true;
  byId('downloads').hidden = true;
  byId('download-files').replaceChildren();
  byId('download-status').textContent = '';
  byId('bookmark').disabled = true;
}

function navigationButtons() {
  byId('back').disabled = active.position <= 0;
  byId('forward').disabled = active.position >= active.history.length - 1;
  byId('reload').disabled = !active.page;
}

function renderTabs() {
  const bar = byId('tabs');
  bar.replaceChildren();
  for (const tab of tabs) {
    const group = document.createElement('span');
    group.className = 'tab';
    const label = tab.page?.address ?? '新しいタブ';
    const select = document.createElement('button');
    select.textContent = label;
    select.setAttribute('aria-pressed', String(tab === active));
    select.addEventListener('click', () => { if (active !== tab) activate(tab); });
    const close = document.createElement('button');
    close.textContent = '×';
    close.setAttribute('aria-label', `${label} を閉じる`);
    close.disabled = tabs.length === 1;
    close.addEventListener('click', () => {
      const index = tabs.indexOf(tab);
      tabs.splice(index, 1);
      if (active === tab) activate(tabs[Math.min(index, tabs.length - 1)]);
      else renderTabs();
    });
    group.append(select, close);
    bar.append(group);
  }
  byId('new-tab').disabled = tabs.length === 12;
}

function activate(tab) {
  pending?.abort();
  active = tab;
  renderTabs();
  navigationButtons();
  if (active.page) void navigate(active.page, false);
  else {
    input.value = '';
    input.focus();
    status('公開サイトを開く', 'アドレスバーに .mineral または .pexte アドレスを入力してください。');
  }
}

function renderDownloads(page, signal) {
  const entries = page.record.manifest.files.filter((file) => file.mimeType.split(';')[0] !== 'text/html');
  const container = byId('download-files');
  byId('downloads').hidden = entries.length === 0;
  for (const file of entries) {
    const button = document.createElement('button');
    button.textContent = file.path;
    button.addEventListener('click', async () => {
      button.disabled = true;
      try {
        const bytes = await page.readAsset(file, 16 * 1024 * 1024);
        signal.throwIfAborted();
        const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
        const download = document.createElement('a');
        download.href = url;
        download.download = file.path.split('/').at(-1);
        download.click();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
        byId('download-status').textContent = 'SHA-256 照合済み';
      } catch (error) {
        if (!signal.aborted) byId('download-status').textContent = error.message;
      } finally { button.disabled = false; }
    });
    container.append(button);
  }
}

async function navigate(target, track = true) {
  if (!config || !target) return;
  const { address, path } = target;
  pending?.abort();
  const request = new AbortController();
  pending = request;
  input.value = address;
  status('公開サイトを取得中', address, '検証中');
  try {
    const refreshed = await loadReader(configUrl, request.signal).catch(() => null);
    request.signal.throwIfAborted();
    if (refreshed?.networkId === config.networkId && refreshed.rootPublicKey === config.rootPublicKey) config = refreshed;
    const id = await siteIdFor(config.networkId, address);
    const markKey = `mineral-version/${config.networkId}/${config.rootPublicKey}/${id}`;
    const highWater = stored(markKey, null) ?? observed.get(markKey);
    const page = await openVerifiedSite(config, address, path, Number(level.value), highWater, request.signal,
      (mark, record) => atHighWater(markKey, mark, record, request.signal));
    const { record, file, endpoint } = page;
    request.signal.throwIfAborted();
    const rendered = await renderPage(page);
    request.signal.throwIfAborted();
    checkHighWater(record, stored(markKey, null));
    frame.srcdoc = rendered.document;
    frame.hidden = false;
    byId('empty-state').hidden = true;
    byId('view-address').textContent = `${address}/${file.path}`;
    byId('verification').textContent = '署名・ハッシュ確認済み';
    byId('verification').dataset.state = 'ready';
    byId('detail-owner').textContent = record.manifest.ownerId;
    byId('detail-hash').textContent = record.rootHash;
    byId('detail-version').textContent = String(record.manifest.version);
    byId('detail-source').textContent = endpoint;
    byId('links').replaceChildren();
    byId('page-links').hidden = rendered.links.size === 0;
    for (const [target, label] of rendered.links) {
      const link = document.createElement('button');
      link.textContent = label;
      link.addEventListener('click', () => void navigate({ address, path: target }));
      byId('links').append(link);
    }
    active.page = { address, path: file.path };
    if (track) {
      active.history = active.history.slice(0, active.position + 1).concat(active.page).slice(-100);
      active.position = active.history.length - 1;
    }
    renderTabs();
    renderDownloads(page, request.signal);
    const bookmark = byId('bookmark');
    bookmark.disabled = false;
    bookmark.textContent = bookmarks.has(`${address}/${file.path}`) ? 'ブックマークを削除' : 'このページを追加';
  } catch (error) {
    if (!request.signal.aborted) status('サイトを表示できませんでした', error.message, '検証できませんでした', 'error');
  } finally {
    navigationButtons();
  }
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  try { void navigate({ address: normalizeAddress(input.value) }); }
  catch (error) { status('アドレスを確認してください', error.message); }
});

byId('back').addEventListener('click', () => void navigate(active.history[--active.position], false));
byId('forward').addEventListener('click', () => void navigate(active.history[++active.position], false));
byId('reload').addEventListener('click', () => void navigate(active.page, false));
byId('home').addEventListener('click', () => void navigate({ address: config.defaultSite }));
byId('new-tab').addEventListener('click', () => {
  const tab = newTab();
  tabs.push(tab);
  activate(tab);
});
level.addEventListener('change', () => {
  pending?.abort();
  status('セキュリティレベルを変更しました', '許可された配信元だけに接続します。');
  if (active.page) void navigate(active.page, false);
});
byId('clear-history').addEventListener('click', () => {
  for (const tab of tabs) {
    tab.history = [];
    tab.position = -1;
  }
  navigationButtons();
});
byId('bookmark').addEventListener('click', () => {
  if (!active.page) return;
  const key = `${active.page.address}/${active.page.path}`;
  if (bookmarks.has(key)) bookmarks.delete(key);
  else bookmarks.set(key, active.page);
  save(bookmarkKey, [...bookmarks]);
  byId('bookmark').textContent = bookmarks.has(key) ? 'ブックマークを削除' : 'このページを追加';
  renderBookmarks();
});

function theme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  byId('theme').textContent = dark ? 'ライトテーマ' : 'ダークテーマ';
  save('mineral-theme.v1', dark);
}

byId('theme').addEventListener('click', () => theme(document.documentElement.dataset.theme !== 'dark'));
theme(stored('mineral-theme.v1', false) === true);
renderTabs();

renderBookmarks();
try {
  config = await loadReader(configUrl);
  byId('open').disabled = false;
  byId('home').disabled = !config.defaultSite;
  status('公開サイトを開く', 'アドレスバーに .mineral または .pexte アドレスを入力してください。');
  if (config.defaultSite) {
    input.value = config.defaultSite;
    form.requestSubmit();
  }
} catch (error) {
  status('接続設定が必要です', error.message, '未接続', 'error');
}
