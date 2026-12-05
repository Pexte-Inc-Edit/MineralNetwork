import { fetchSite, loadConfig, normalizeAddress } from './protocol.js';
import { siteDocument } from './sanitize.js';

const form = document.querySelector('#address-form');
const input = document.querySelector('#address');
const button = document.querySelector('#open');
const connection = document.querySelector('#connection');
const emptyState = document.querySelector('#empty-state');
const stateTitle = document.querySelector('#state-title');
const stateCopy = document.querySelector('#state-copy');
const frame = document.querySelector('#site-frame');
const viewAddress = document.querySelector('#view-address');
const verification = document.querySelector('#verification');
const details = {
  signature: document.querySelector('#detail-signature'),
  hash: document.querySelector('#detail-hash'),
  version: document.querySelector('#detail-version'),
  size: document.querySelector('#detail-size'),
};
const checkedSites = new Map();
let config;

function announce(title, description) {
  frame.hidden = true;
  frame.removeAttribute('srcdoc');
  viewAddress.hidden = true;
  emptyState.hidden = false;
  stateTitle.textContent = title;
  stateCopy.textContent = description;
}

function showVerification(state, message) {
  verification.dataset.state = state;
  verification.textContent = message;
}

function resetDetails() {
  for (const field of Object.values(details)) field.textContent = '—';
}

async function openSite(event) {
  event.preventDefault();
  if (!config || button.disabled) return;
  let address;
  try {
    address = normalizeAddress(input.value);
  } catch (error) {
    input.setCustomValidity(error.message);
    input.setAttribute('aria-invalid', 'true');
    input.reportValidity();
    return;
  }

  input.value = address;
  button.disabled = true;
  resetDetails();
  showVerification('neutral', '検証中');
  announce('公開サイトを取得中', address);
  try {
    const { record, html } = await fetchSite(config, address, checkedSites.get(address));
    frame.srcdoc = siteDocument(html);
    checkedSites.set(address, record);
    emptyState.hidden = true;
    frame.hidden = false;
    viewAddress.textContent = address;
    viewAddress.hidden = false;
    showVerification('ready', '署名・ハッシュ確認済み');
    details.signature.textContent = 'MineralRoot · Ed25519';
    details.hash.textContent = record.sha256;
    details.size.textContent = `${new Intl.NumberFormat('ja-JP').format(record.size)} B`;
    details.version.textContent = new Intl.NumberFormat('ja-JP').format(record.version);
  } catch (error) {
    announce('サイトを表示できませんでした', error.message);
    showVerification('error', '検証できませんでした');
  } finally {
    button.disabled = false;
  }
}

input.addEventListener('input', () => {
  input.setCustomValidity('');
  input.removeAttribute('aria-invalid');
});
form.addEventListener('submit', openSite);

try {
  config = await loadConfig(new URL('./config.json', import.meta.url));
  button.disabled = false;
  input.value = config.defaultSite;
  if (config.mode === 'demo') {
    connection.textContent = '同梱デモ';
    connection.dataset.state = 'demo';
    document.querySelector('#source-title').textContent = '取得元';
    document.querySelector('#server-url').textContent = 'GitHub Pages の同梱データ';
    document.querySelector('#connection-help').textContent =
      '同梱デモでは hello.mineral の署名とハッシュを検証します。端末の VPN 接続は MineralVPN から行います。';
    form.requestSubmit();
  } else {
    connection.textContent = '接続設定済み';
    connection.dataset.state = 'ready';
    document.querySelector('#server-url').textContent = config.server;
    announce('公開サイトを開く', 'アドレスバーに .mineral アドレスを入力してください。');
  }
} catch (error) {
  connection.textContent = '接続設定が必要';
  connection.dataset.state = 'error';
  announce('接続設定が必要です', error.message);
}
