const token = location.hash.slice(1);
history.replaceState(null, '', location.pathname);
const status = document.querySelector('#status');
const details = document.querySelector('#details');
const log = document.querySelector('#log');
const connect = document.querySelector('#connect');
const disconnect = document.querySelector('#disconnect');
const labels = { stopped: '未接続', starting: '接続中', active: '接続済み', stopping: '切断中', failed: 'サービスエラー' };

async function request(path, method = 'GET') {
  const response = await fetch(path, { method, headers: { Authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(8000), credentials: 'omit', cache: 'no-store', redirect: 'error' });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

function render(state) {
  status.textContent = state.error || (state.phase === 'active' && !state.transport?.active ? '仮想アダプターを確認できません。' : labels[state.phase]);
  connect.disabled = !['stopped', 'failed'].includes(state.phase);
  disconnect.disabled = !['starting', 'active'].includes(state.phase);
  details.replaceChildren();
  if (state.detail) {
    const { level, ipv4, ipv6, peers, expiresAt } = state.detail;
    for (const [label, value] of [['セキュリティレベル', level], ['IPv4', ipv4], ['IPv6', ipv6], ['許可済みピア', peers], ['有効期限', expiresAt]]) {
      const term = document.createElement('dt');
      const valueNode = document.createElement('dd');
      term.textContent = label;
      valueNode.textContent = value;
      details.append(term, valueNode);
    }
  }
  log.hidden = !state.transport?.active;
  log.querySelector('pre').textContent = log.hidden ? '' : [state.transport.transfer, state.transport.handshakes].filter(Boolean).join('\n');
}

async function poll() {
  try { render(await request('./status')); }
  catch (error) { status.textContent = error.message; connect.disabled = true; disconnect.disabled = true; }
}

for (const [button, action] of [[connect, 'connect'], [disconnect, 'disconnect']]) {
  button.addEventListener('click', async () => {
    connect.disabled = true;
    disconnect.disabled = true;
    try { await request(`./${action}`, 'POST'); await poll(); }
    catch (error) { status.textContent = error.message; }
  });
}

await poll();
if (token) setInterval(() => void poll(), 2500);
