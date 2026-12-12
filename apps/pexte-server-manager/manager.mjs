const form = document.querySelector('#manage');
const token = document.querySelector('#token');
const status = document.querySelector('#status');
const details = document.querySelector('#details');
const sync = document.querySelector('#sync');
let authorization;

async function operator(path, method) {
  const response = await fetch(`/v1/operator/${path}`, { method, headers: { Authorization: authorization }, redirect: 'error' });
  if (!response.ok) throw new Error(`サーバーが HTTP ${response.status} を返しました。`);
  return response.json();
}

const size = (value) => Number.isFinite(value) ? `${new Intl.NumberFormat('ja-JP').format(value)} B` : null;

async function refresh() {
  const state = await operator('status', 'GET');
  const values = {
    'ネットワーク': state.networkId, 'Node ID': state.nodeId, '階層': state.trust?.tier,
    'リース有効期限': state.trust?.expiresAt, '公開オリジン': state.trust?.endpoint,
    '稼働時間（秒）': state.uptimeSeconds, '公開サイト数': state.siteCount, '保存ファイル数': state.blobCount,
    '保存容量': size(state.storageBytes), '容量上限': size(state.maxStorageBytes), '同時処理数': state.activeRequests,
    '受信量': size(state.bytesUploaded), '送信量': size(state.bytesDownloaded),
    'MineralRoot': state.root?.state, '最終同期': state.lastSync?.at,
    '直近の同期済み件数': state.lastSync?.replicated, '直近の同期失敗件数': state.lastSync?.failed,
  };
  details.replaceChildren();
  for (const [label, value] of Object.entries(values)) {
    const term = document.createElement('dt');
    term.textContent = label;
    const definition = document.createElement('dd');
    definition.textContent = value ?? '—';
    details.append(term, definition);
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  authorization = `Bearer ${token.value}`;
  token.value = '';
  sync.disabled = true;
  try {
    await refresh();
    status.textContent = '接続済み';
    sync.disabled = false;
  } catch (error) {
    status.textContent = error.message;
    details.replaceChildren();
  }
});

sync.addEventListener('click', async () => {
  sync.disabled = true;
  status.textContent = '同期中';
  try {
    await operator('sync', 'POST');
    await refresh();
    status.textContent = '同期結果を取得しました。';
  } catch (error) {
    status.textContent = error.message;
  } finally {
    sync.disabled = false;
  }
});
