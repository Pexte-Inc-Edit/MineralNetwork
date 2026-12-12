import {
  base64UrlToBytes, bytesToBase64Url, isAddress, isAssetPath, isHash, isNetworkId, isTimestamp,
  publicKeyId, requireFields, sha256Hex, sign, verify, verifySiteRecord,
} from '../mineral-protocol/index.mjs';
import { checkHighWater } from '../mineral-shield/index.mjs';

export const maxPeerFile = 4 * 1024 * 1024;
const maxRecord = 32 * 1024;
const maxSDP = 24 * 1024;
const chunkBytes = 3 * 1024;
const maxMessage = 48 * 1024;
const maxSessionMs = 2 * 60 * 1000;
const channelLabel = 'mineral-content-v1';
const encoder = new TextEncoder();

function ensure(condition, message) {
  if (!condition) throw new Error(message);
}

function allowedLevel(level) {
  ensure(Number.isInteger(level) && level >= 1 && level <= 4, 'この接続レベルではピア配信を利用できません。');
}

function validateAsset(asset) {
  requireFields(asset, ['address', 'path', 'rootHash', 'hash', 'size']);
  ensure(isAddress(asset.address) && isAssetPath(asset.path) && isHash(asset.rootHash) && isHash(asset.hash)
    && Number.isInteger(asset.size) && asset.size >= 0 && asset.size <= maxPeerFile, '共有ファイルの指定が無効です。');
}

function validateSDP(description) {
  ensure(typeof description.sdp === 'string' && description.sdp.length > 0 && description.sdp.length <= maxSDP,
    '接続コードに有効な SDP がありません。');
  const lines = description.sdp.split(/\r?\n/u);
  const media = lines.filter((line) => line.startsWith('m='));
  const candidates = lines.filter((line) => line.startsWith('a=candidate:'));
  ensure(media.length === 1 && media[0].startsWith('m=application ') && candidates.length > 0 && candidates.length <= 24
    && candidates.every((line) => /^a=candidate:\S+ \d+ (?:udp|tcp) .+ typ host(?: |$)/iu.test(line)),
  'ホスト候補によるデータ接続だけを使えます。');
}

async function signedSignal(identity, fields) {
  const message = { protocolVersion: 1, publicKey: identity.publicKey, ...fields };
  return { message, signature: await sign(identity.privateKey, { purpose: 'webrtc-manual-signal', message }) };
}

async function verifySignal(input, type, networkId, expectedPeerId, recipientId) {
  requireFields(input, ['message', 'signature']);
  const { message, signature } = input;
  requireFields(message, ['protocolVersion', 'networkId', 'type', 'sessionId', 'publicKey', 'recipientId', 'asset', 'issuedAt', 'expiresAt', 'sdp']);
  ensure(isNetworkId(networkId) && message.networkId === networkId && message.type === type && message.protocolVersion === 1
    && isHash(message.sessionId) && isHash(expectedPeerId) && message.recipientId === recipientId
    && await publicKeyId(message.publicKey) === expectedPeerId, '接続コードが指定したネットワークや相手の ID と一致しません。');
  const now = Date.now();
  ensure(isTimestamp(message.issuedAt) && isTimestamp(message.expiresAt) && Date.parse(message.issuedAt) <= now + 5000
    && Date.parse(message.expiresAt) > now && Date.parse(message.expiresAt) > Date.parse(message.issuedAt)
    && Date.parse(message.expiresAt) - Date.parse(message.issuedAt) <= maxSessionMs, '接続コードの有効期限を確認してください。');
  validateAsset(message.asset);
  validateSDP(message);
  ensure(await verify(message.publicKey, { purpose: 'webrtc-manual-signal', message }, signature), '接続コードの署名が一致しません。');
  return message;
}

function lifetime(ms, externalSignal, sessionId) {
  externalSignal?.throwIfAborted();
  const peer = new RTCPeerConnection({ iceServers: [] });
  const controller = new AbortController();
  let channel;
  const timer = setTimeout(() => stop(new Error('ピア接続の有効期限が切れました。')), ms);
  const cancel = () => {
    if (!controller.signal.aborted && channel?.readyState === 'open') {
      try { packetSender(channel, sessionId)('CANCEL'); } catch { /* Closing the connection also cancels the transfer. */ }
    }
    stop(externalSignal?.reason);
  };
  externalSignal?.addEventListener('abort', cancel, { once: true });
  function stop(reason = new DOMException('ピア接続を解除しました。', 'AbortError')) {
    if (controller.signal.aborted) return;
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', cancel);
    controller.abort(reason);
    channel?.close();
    peer.close();
  }
  peer.addEventListener('connectionstatechange', () => {
    if (peer.connectionState === 'failed') stop(new Error('ピアへ直接接続できませんでした。'));
  });
  function bindChannel(value) {
    ensure(!channel && value.label === channelLabel && value.ordered, '予期しないデータチャネルです。');
    channel = value;
    value.bufferedAmountLowThreshold = 64 * 1024;
    value.addEventListener('error', () => stop(new Error('ピア転送でエラーが発生しました。')));
  }
  const closed = new Promise((resolve) => controller.signal.addEventListener('abort', resolve, { once: true }));
  return { peer, stop, cancel, bindChannel, signal: controller.signal, closed };
}

function untilEvent(target, event, predicate, signal) {
  if (signal.aborted) return Promise.reject(signal.reason);
  if (predicate()) return Promise.resolve();
  return new Promise((resolve, reject) => {
    function cleanup() {
      target.removeEventListener(event, ready);
      signal.removeEventListener('abort', abort);
    }
    function ready() { if (predicate()) { cleanup(); resolve(); } }
    function abort() { cleanup(); reject(signal.reason); }
    target.addEventListener(event, ready);
    signal.addEventListener('abort', abort, { once: true });
  });
}

async function localDescription(session, type) {
  const { peer, signal } = session;
  await peer.setLocalDescription(await (type === 'offer' ? peer.createOffer() : peer.createAnswer()));
  await untilEvent(peer, 'icegatheringstatechange', () => peer.iceGatheringState === 'complete', signal);
  const { sdp } = peer.localDescription;
  validateSDP({ sdp });
  return sdp;
}

function packetSender(channel, sessionId) {
  return (type, fields = {}) => channel.send(JSON.stringify({ type, sessionId, ...fields }));
}

function receivePackets(channel, sessionId, session, onMessage) {
  let busy = false;
  channel.addEventListener('message', async ({ data }) => {
    try {
      ensure(typeof data === 'string' && data.length <= maxMessage && !busy, 'ピアから受け取ったメッセージが無効です。');
      busy = true;
      const packet = JSON.parse(data);
      ensure(packet.sessionId === sessionId && typeof packet.type === 'string', 'ピアメッセージのセッション ID が一致しません。');
      if (packet.type === 'CANCEL' || packet.type === 'CONTENT_ERROR') throw new Error('相手が転送を終了しました。');
      const work = onMessage(packet);
      if (work) await work;
      busy = false;
    } catch (error) {
      busy = false;
      if (!session.signal.aborted && channel.readyState === 'open') {
        try { packetSender(channel, sessionId)('CONTENT_ERROR'); } catch { /* The channel is already closing. */ }
      }
      session.stop(error);
    }
  });
}

async function checkRecord(record, asset, config) {
  await verifySiteRecord(record, config.rootPublicKey, config.networkId);
  ensure(!record.unpublished && record.manifest.redistribution && record.rootHash === asset.rootHash
    && record.manifest.address === asset.address, '公開記録または再配信許可を確認できません。');
  const file = record.manifest.files.find(({ path }) => path === asset.path);
  ensure(file && file.hash === asset.hash && file.size === asset.size, 'ファイルが署名済みマニフェストと一致しません。');
  return file;
}

export async function offerFile({ config, identity, recipientId, level, record, path, bytes, signal }) {
  allowedLevel(level);
  ensure(isHash(recipientId) && recipientId !== await publicKeyId(identity.publicKey), '別のピアの指紋を指定してください。');
  ensure(encoder.encode(JSON.stringify(record)).length <= maxRecord, '共有できるマニフェストの上限を超えています。');
  const file = record.manifest.files.find((entry) => entry.path === path);
  ensure(file, '共有するファイルを選んでください。');
  const asset = { address: record.manifest.address, path, rootHash: record.rootHash, hash: file.hash, size: file.size };
  validateAsset(asset);
  await checkRecord(record, asset, config);
  ensure(bytes instanceof Uint8Array && bytes.length === asset.size && await sha256Hex(bytes) === asset.hash,
    '共有するデータがハッシュと一致しません。');
  const sessionId = await sha256Hex(crypto.getRandomValues(new Uint8Array(32)));
  const created = Date.now();
  const issuedAt = new Date(created).toISOString();
  const expiresAt = new Date(created + maxSessionMs).toISOString();
  const session = lifetime(maxSessionMs, signal, sessionId);
  try {
    const channel = session.peer.createDataChannel(channelLabel);
    session.bindChannel(channel);
    const send = packetSender(channel, sessionId);
    let phase = 'HELLO';
    let markDone;
    const done = new Promise((resolve, reject) => {
      markDone = resolve;
      session.signal.addEventListener('abort', () => reject(session.signal.reason), { once: true });
    });
    void done.catch(() => {});
    channel.addEventListener('close', () => session.stop(new Error('受信側が接続を閉じました。')));
    receivePackets(channel, sessionId, session, (packet) => {
      ensure(packet.type === phase, 'ピアメッセージの順序が無効です。');
      if (phase === 'HELLO') {
        phase = 'MANIFEST_REQUEST';
        send('CAPABILITIES', { asset });
      } else if (phase === 'MANIFEST_REQUEST') {
        phase = 'CONTENT_REQUEST';
        send('MANIFEST_RESPONSE', { record });
      } else if (phase === 'CONTENT_REQUEST') {
        ensure(packet.hash === asset.hash, '許可したファイルだけを転送できます。');
        ensure(Date.parse(record.expiresAt) > Date.now(), '公開記録の有効期限が切れています。');
        phase = 'CONTENT_COMPLETE';
        return (async () => {
          for (let offset = 0; offset < bytes.length; offset += chunkBytes) {
            session.signal.throwIfAborted();
            if (channel.bufferedAmount > 128 * 1024) {
              await untilEvent(channel, 'bufferedamountlow', () => channel.bufferedAmount <= channel.bufferedAmountLowThreshold, session.signal);
            }
            send('CONTENT_CHUNK', { offset, data: bytesToBase64Url(bytes.subarray(offset, offset + chunkBytes)) });
          }
          send('CONTENT_COMPLETE', { hash: asset.hash });
        })();
      } else {
        ensure(packet.hash === asset.hash, '受信側の完了確認が一致しません。');
        markDone();
        session.stop();
      }
    });
    const sdp = await localDescription(session, 'offer');
    const offer = await signedSignal(identity, { type: 'offer', networkId: config.networkId, sessionId, recipientId, asset, issuedAt, expiresAt, sdp });
    async function connect(answer) {
      const verified = await verifySignal(answer, 'answer', config.networkId, recipientId, await publicKeyId(identity.publicKey));
      ensure(verified.sessionId === sessionId && verified.expiresAt === expiresAt && equalAsset(verified.asset, asset),
        '応答コードが送信したオファーと一致しません。');
      session.signal.throwIfAborted();
      await session.peer.setRemoteDescription({ type: 'answer', sdp: verified.sdp });
    }
    return { offer, connect, done, close: session.cancel };
  } catch (error) { session.stop(error); throw error; }
}

function equalAsset(left, right) {
  return Object.keys(right).every((key) => left?.[key] === right[key]);
}

export async function acceptOffer({ config, identity, expectedPeerId, level, offer, highWater, onRecord, signal }) {
  allowedLevel(level);
  const incoming = await verifySignal(offer, 'offer', config.networkId, expectedPeerId, await publicKeyId(identity.publicKey));
  const { asset, expiresAt, sessionId } = incoming;
  const session = lifetime(Math.max(1, Date.parse(expiresAt) - Date.now()), signal, sessionId);
  try {
    const result = new Promise((resolve, reject) => {
      session.signal.addEventListener('abort', () => reject(session.signal.reason), { once: true });
      session.peer.addEventListener('datachannel', ({ channel }) => {
        try { session.bindChannel(channel); }
        catch (error) { session.stop(error); return; }
        const send = packetSender(channel, sessionId);
        const hello = () => { if (!session.signal.aborted) send('HELLO'); };
        if (channel.readyState === 'open') hello();
        else channel.addEventListener('open', hello, { once: true });
        channel.addEventListener('close', () => session.stop(new Error('送信側が接続を閉じました。')));
        const bytes = new Uint8Array(asset.size);
        let received = 0;
        let record;
        let file;
        let phase = 'CAPABILITIES';
        receivePackets(channel, sessionId, session, (packet) => {
          if (phase === 'CAPABILITIES') {
            ensure(packet.type === phase && equalAsset(packet.asset, asset), '送信側のファイル情報が一致しません。');
            phase = 'MANIFEST_RESPONSE';
            send('MANIFEST_REQUEST');
          } else if (phase === 'MANIFEST_RESPONSE') {
            ensure(packet.type === phase, '公開記録を受け取れませんでした。');
            return (async () => {
              record = packet.record;
              ensure(encoder.encode(JSON.stringify(record)).length <= maxRecord, '公開記録のサイズ上限を超えています。');
              file = await checkRecord(record, asset, config);
              checkHighWater(record, await highWater?.(record.manifest.siteId));
              await onRecord?.(record);
              session.signal.throwIfAborted();
              phase = 'CONTENT';
              send('CONTENT_REQUEST', { hash: asset.hash });
            })();
          } else if (packet.type === 'CONTENT_CHUNK') {
            const length = Math.min(chunkBytes, bytes.length - received);
            ensure(phase === 'CONTENT' && length > 0 && packet.offset === received && typeof packet.data === 'string',
              '受信データが範囲または順序を超えています。');
            const chunk = base64UrlToBytes(packet.data, length);
            bytes.set(chunk, received);
            received += length;
          } else {
            ensure(phase === 'CONTENT' && packet.type === 'CONTENT_COMPLETE' && received === bytes.length && packet.hash === asset.hash,
              '受信データが途中で終了しました。');
            return (async () => {
              ensure(await sha256Hex(bytes) === asset.hash && Date.parse(record.expiresAt) > Date.now(), '受信ファイルを検証できませんでした。');
              checkHighWater(record, await highWater?.(record.manifest.siteId));
              session.signal.throwIfAborted();
              send('CONTENT_COMPLETE', { hash: asset.hash });
              phase = 'DONE';
              resolve({ record, file, bytes });
            })();
          }
        });
      });
    });
    void result.catch(() => {});
    await session.peer.setRemoteDescription({ type: 'offer', sdp: incoming.sdp });
    const sdp = await localDescription(session, 'answer');
    const answer = await signedSignal(identity, { type: 'answer', networkId: config.networkId, sessionId, recipientId: expectedPeerId,
      asset, issuedAt: new Date().toISOString(), expiresAt, sdp });
    return { answer, result, closed: session.closed, close: session.cancel };
  } catch (error) { session.stop(error); throw error; }
}
