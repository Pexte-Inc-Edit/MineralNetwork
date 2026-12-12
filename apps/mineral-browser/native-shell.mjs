import { siteDocument } from '/sanitize.js';

const form = document.querySelector('#service-form');
const services = document.querySelector('#service');
const button = form.querySelector('button');
const state = document.querySelector('#state');
const frame = document.querySelector('#output');
const token = location.hash.slice(1);
history.replaceState(null, '', location.pathname);

async function load(path) {
  const response = await fetch(path, { headers: { Authorization: `Bearer ${token}` },
    cache: 'no-store', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(12_000) });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  frame.hidden = true;
  frame.removeAttribute('srcdoc');
  button.disabled = true;
  state.textContent = 'MineralVPN 経由で取得しています。';
  try {
    const { html } = await load(`./view?name=${encodeURIComponent(services.value)}`);
    frame.srcdoc = siteDocument(html);
    frame.hidden = false;
    state.textContent = '第3階層 · 自由サービスの読み取り表示';
  } catch (error) { state.textContent = error.message; }
  finally { button.disabled = false; }
});

try {
  for (const name of await load('./list')) {
    const option = document.createElement('option');
    option.value = name;
    option.textContent = name;
    services.append(option);
  }
  state.textContent = '取得するサービスを選択してください。';
  button.disabled = false;
} catch (error) { state.textContent = error.message; }
