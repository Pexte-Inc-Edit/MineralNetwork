const addressPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.mineral$/;
const hashPattern = /^[a-f0-9]{64}$/;
const demoAddress = 'hello.mineral';
const maxSiteBytes = 1024 * 1024;
const maxJsonBytes = 8192;
const timeoutMs = 15000;

export function normalizeAddress(input) {
  const address = typeof input === 'string' ? input.trim().toLowerCase() : '';
  if (!addressPattern.test(address)) {
    throw new Error('example.mineral の形式でアドレスを入力してください。');
  }
  return address;
}

function base64urlBytes(encoded, length) {
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]+$/.test(encoded)
      || encoded.length !== Math.ceil(length * 8 / 6)) {
    throw new Error('公開鍵または署名の形式が無効です。');
  }
  const base64 = encoded.replaceAll('-', '+').replaceAll('_', '/');
  const decoded = atob(base64);
  if (decoded.length !== length || btoa(decoded).replace(/=+$/, '') !== base64) {
    throw new Error('公開鍵または署名の形式が無効です。');
  }
  return Uint8Array.from(decoded, (character) => character.charCodeAt(0));
}

export function normalizeServerUrl(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new Error('config.json の PexteServer URL を確認してください。');
  }
  const loopback = ['127.0.0.1', 'localhost'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))
      || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('PexteServer には HTTPS のオリジンを指定してください。');
  }
  return url.origin;
}

async function request(url, accept, mode = 'cors') {
  try {
    return await fetch(url, {
      headers: { Accept: accept },
      mode,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    throw new Error('サーバーと通信できませんでした。接続先とネットワーク設定を確認してください。');
  }
}

async function readBounded(response, limit) {
  if (response.body === null) {
    throw new Error('サーバーの応答が空です。');
  }
  const reader = response.body.getReader();
  const bytes = new Uint8Array(limit);
  let size = 0;
  try {
    for (;;) {
      let result;
      try {
        result = await reader.read();
      } catch {
        throw new Error('サーバーの応答を最後まで取得できませんでした。');
      }
      if (result.done) return bytes.subarray(0, size);
      if (size + result.value.byteLength > limit) {
        void reader.cancel().catch(() => {});
        throw new Error('サーバーの応答が許容サイズを超えています。');
      }
      bytes.set(result.value, size);
      size += result.value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
}

async function readJson(response) {
  const bytes = await readBounded(response, maxJsonBytes);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new Error('サーバーの JSON 応答を読み込めませんでした。');
  }
}

export async function loadConfig(configUrl) {
  const response = await request(configUrl, 'application/json');
  if (!response.ok) throw new Error('config.json を取得できませんでした。');
  const config = await readJson(response);
  const mode = !config?.pexteServerUrl && config?.mode === 'demo' ? 'demo' : 'live';
  if (!config?.rootPublicKey || (mode === 'live' && !config.pexteServerUrl)) {
    throw new Error('config.json に PexteServer の URL と MineralRoot の公開鍵を設定してください。');
  }
  const server = mode === 'demo'
    ? new URL('./demo', configUrl).href
    : normalizeServerUrl(config.pexteServerUrl);
  const keyBytes = base64urlBytes(config.rootPublicKey, 32);
  let key;
  try {
    key = await globalThis.crypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify']);
  } catch {
    throw new Error('Ed25519 を利用できません。Web Crypto に対応するブラウザで HTTPS ページを開いてください。');
  }
  const configuredSite = config.defaultSite || '';
  const defaultSite = mode === 'demo' ? demoAddress : configuredSite && normalizeAddress(configuredSite);
  return { server, key, defaultSite, mode };
}

function validateRecord(record, address) {
  if (!record || record.address !== address || !addressPattern.test(record.address)
      || typeof record.sha256 !== 'string' || !hashPattern.test(record.sha256)
      || !Number.isSafeInteger(record.size) || record.size < 1 || record.size > maxSiteBytes
      || !Number.isSafeInteger(record.version) || record.version < 1
      || (record.version === 1 ? record.previousSha256 !== null
        : typeof record.previousSha256 !== 'string' || !hashPattern.test(record.previousSha256))) {
    throw new Error('公開記録の形式またはサイトアドレスが一致しません。');
  }
}

export async function verifyRecord(envelope, address, key, cachedRecord) {
  const record = envelope?.record;
  validateRecord(record, address);
  const signature = base64urlBytes(envelope.signature, 64);
  const canonical = JSON.stringify([
    record.address, record.sha256, record.size, record.version, record.previousSha256,
  ]);
  const authentic = await globalThis.crypto.subtle.verify(
    { name: 'Ed25519' }, key, signature, new TextEncoder().encode(canonical),
  );
  if (!authentic) throw new Error('MineralRoot の電子署名が一致しません。');
  if (cachedRecord && (record.version < cachedRecord.version
      || (record.version === cachedRecord.version && record.sha256 !== cachedRecord.sha256)
      || (record.version === cachedRecord.version + 1 && record.previousSha256 !== cachedRecord.sha256))) {
    throw new Error('このセッションで確認した公開バージョンと整合しません。');
  }
  return record;
}

export async function fetchSite(config, address, cachedRecord) {
  if (config.mode === 'demo' && address !== demoAddress) {
    throw new Error('同梱デモで開けるアドレスは hello.mineral です。');
  }
  const mode = config.mode === 'demo' ? 'same-origin' : 'cors';
  const metadata = await request(`${config.server}/v1/sites/${encodeURIComponent(address)}`, 'application/json', mode);
  if (metadata.status === 404) throw new Error('このアドレスの公開サイトが見つかりません。');
  if (!metadata.ok) throw new Error(`公開記録を取得できませんでした（HTTP ${metadata.status}）。`);
  const record = await verifyRecord(await readJson(metadata), address, config.key, cachedRecord);
  const content = await request(`${config.server}/v1/content/${record.sha256}`, 'application/octet-stream', mode);
  if (!content.ok) throw new Error(`サイトのファイルを取得できませんでした（HTTP ${content.status}）。`);

  const bytes = await readBounded(content, record.size);
  if (bytes.byteLength !== record.size) throw new Error('ファイルサイズが公開記録と一致しません。');
  const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  const hex = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
  if (hex !== record.sha256) throw new Error('ファイルの SHA-256 が公開記録と一致しません。');
  let html;
  try {
    html = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error('このファイルは UTF-8 の HTML として開けません。');
  }
  return { record, html };
}
