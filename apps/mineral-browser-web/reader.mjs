import { isAddress, sha256Hex, siteIdFor, verifyNodeLease, verifySiteRecord } from '../../packages/mineral-protocol/index.mjs';
import { checkHighWater, orderSources } from '../../packages/mineral-shield/index.mjs';

const decoder = new TextDecoder('utf-8', { fatal: true });
const latency = new Map();
const maxRecord = 1024 * 1024;

class ResponseError extends Error {
  constructor(status) {
    super(`HTTP ${status}`);
    this.status = status;
  }
}

export function normalizeAddress(value) {
  const address = value.trim().toLowerCase();
  if (!isAddress(address)) throw new Error('example.mineral または example.pexte の形式で入力してください。');
  return address;
}

export async function readResponse(url, limit, signal, fetcher = fetch) {
  const timeout = AbortSignal.timeout(10_000);
  const response = await fetcher(url, {
    credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  });
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new ResponseError(response.status);
  }
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        void reader.cancel().catch(() => {});
        throw new Error('応答がサイズ上限を超えています。');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

export async function loadReader(configUrl, signal) {
  const config = JSON.parse(decoder.decode(await readResponse(configUrl, 256 * 1024, signal)));
  if (!config?.networkId || !config.rootPublicKey || !Array.isArray(config.sources) || config.sources.length > 12) {
    throw new Error('公開用接続設定にネットワーク ID、ルート鍵、配信元証明が必要です。');
  }
  return config;
}

async function readFile(endpoint, file, maximum, signal) {
  if (file.size > maximum) throw new Error('閲覧するファイルがサイズ上限を超えています。');
  const bytes = await readResponse(`${endpoint}/v1/blobs/${file.hash}`, file.size, signal);
  if (bytes.length !== file.size || await sha256Hex(bytes) !== file.hash) {
    throw new Error('ファイルの SHA-256 またはサイズが正規記録と一致しません。');
  }
  return bytes;
}

export async function openVerifiedSite(config, address, path, level, highWater, signal, onRecord) {
  const siteId = await siteIdFor(config.networkId, address);
  const sources = [];
  for (const lease of config.sources) {
    try {
      await verifyNodeLease(lease, config.rootPublicKey, config.networkId);
      if (lease.status === 'active' && lease.endpoint) sources.push(lease);
    } catch {
      // Invalid or expired bootstrap entries cannot authorize a network request.
    }
  }
  const candidates = orderSources(sources, level, latency);
  if (!candidates.length) throw new Error('このレベルで有効な配信元証明がありません。');
  let requestError;
  let verificationError;
  for (const { endpoint, tier } of candidates) {
    signal?.throwIfAborted();
    let receivedRecord = false;
    try {
      const started = performance.now();
      let raw;
      try {
        raw = await readResponse(`${endpoint}/v1/resolve/${encodeURIComponent(address)}`, maxRecord, signal);
      } catch (error) {
        if (!(error instanceof ResponseError) || error.status !== 404) throw error;
        raw = await readResponse(`${endpoint}/v1/sites/${siteId}`, maxRecord, signal);
      }
      receivedRecord = true;
      const record = JSON.parse(decoder.decode(raw));
      await verifySiteRecord(record, config.rootPublicKey, config.networkId);
      if (record.manifest.address !== address) throw new Error('アドレスが正規記録と一致しません。');
      if (tier === 3 && !record.manifest.redistribution && !record.unpublished) {
        throw new Error('公開者がこのサイトの再配信を許可していません。');
      }
      checkHighWater(record, highWater);
      signal?.throwIfAborted();
      highWater = { version: record.manifest.version, rootHash: record.rootHash, unpublished: Boolean(record.unpublished) };
      await onRecord?.(highWater, record);
      if (record.unpublished) throw new Error('公開者がこのサイトの公開を停止しました。');
      const file = record.manifest.files.find((item) => item.path === (path ?? record.manifest.entryPoint));
      if (!file || file.mimeType.split(';')[0] !== 'text/html') throw new Error('HTML ページが見つかりません。');
      const html = decoder.decode(await readFile(endpoint, file, 1024 * 1024, signal));
      latency.set(endpoint, performance.now() - started);
      return { record, endpoint, html, file, readAsset: (asset, max) => readFile(endpoint, asset, max, signal) };
    } catch (error) {
      if (receivedRecord) verificationError ??= error;
      else requestError ??= error;
    }
  }
  throw verificationError ?? requestError;
}
