import { createPrivateKey, createPublicKey } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { manifestHash, sha256Hex, sign, siteIdFor } from '../mineral-protocol/index.mjs';

function testKey(seedByte) {
  const der = Buffer.from(`302e020100300506032b657004220420${seedByte.repeat(32)}`, 'hex');
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32);
  return { publicKey: publicKey.toString('base64url'), privateKey: der.toString('base64url') };
}

const networkId = 'golden-test';
const address = 'docs.hello.mineral';
const issuedAt = '2026-12-12T00:00:00.000Z';
const expiresAt = '2026-12-12T01:00:00.000Z';
const root = testKey('41');
const owner = testKey('42');
const publisherId = await sha256Hex(Buffer.from(owner.publicKey, 'base64url'));
const content = 'はじめまして\n';
const entryPoint = '資料/ページ.html';
const manifest = {
  protocolVersion: 1,
  networkId,
  siteId: await siteIdFor(networkId, address),
  address,
  ownerId: publisherId,
  ownerPublicKey: owner.publicKey,
  version: 1,
  previousRootHash: null,
  entryPoint,
  files: [{
    path: entryPoint, size: Buffer.byteLength(content), mimeType: 'text/html; charset=utf-8',
    hash: await sha256Hex(content),
  }],
  redistribution: false,
  license: '検証用 <>& \u2028 🌐',
  createdAt: issuedAt,
};
const record = {
  manifest,
  ownerSignature: await sign(owner.privateKey, { purpose: 'site-manifest', manifest }),
  rootHash: await manifestHash(manifest),
  issuedAt,
  expiresAt,
};
record.signature = await sign(root.privateKey, { purpose: 'site-record', record });
const nextManifest = { ...manifest, version: 2, previousRootHash: record.rootHash };
const next = {
  manifest: nextManifest,
  ownerSignature: await sign(owner.privateKey, { purpose: 'site-manifest', manifest: nextManifest }),
  rootHash: await manifestHash(nextManifest),
  issuedAt,
  expiresAt,
};
next.signature = await sign(root.privateKey, { purpose: 'site-record', record: next });
const lease = {
  protocolVersion: 1,
  networkId,
  nodeId: publisherId,
  publicKey: owner.publicKey,
  wireguardPublicKey: Buffer.alloc(32, 7).toString('base64'),
  endpoint: 'https://pexte.example',
  vpnEndpoint: '[2001:db8::8]:51820',
  ipv4: '100.109.0.2',
  ipv6: 'fd42:f1bf:3c10:1::2',
  tier: 2,
  status: 'active',
  issuedAt,
  expiresAt,
};
lease.signature = await sign(root.privateKey, { purpose: 'node-lease', lease });
const fixture = { rootPublicKey: root.publicKey, networkId, content, record, next, lease };
await writeFile(new URL('./testdata/node-vector.json', import.meta.url), `${JSON.stringify(fixture, null, 2)}\n`);
