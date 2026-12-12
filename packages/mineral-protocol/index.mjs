const hashPattern = /^[0-9a-f]{64}$/;
const identifierPattern = /^[a-z0-9][a-z0-9-]{0,62}$/;
const datePattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const encoder = new TextEncoder();
export const PROTOCOL_VERSION = 1;
export const MAX_SITE_FILES = 512;
export const MAX_FILE_SIZE = 16 * 1024 * 1024;
export const MAX_SITE_SIZE = 64 * 1024 * 1024;
export const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
export const MAX_SITE_RECORD_AGE_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_NODE_LEASE_AGE_MS = 24 * 60 * 60 * 1000;

export class ProtocolError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ProtocolError';
  }
}

export function requireProtocol(condition, message) {
  if (!condition) throw new ProtocolError(message);
}

function jsonString(value) {
  requireProtocol(value.isWellFormed(), 'JSON strings must contain well-formed Unicode');
  return JSON.stringify(value);
}

export function canonicalize(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') return jsonString(value);
  if (typeof value === 'number') {
    requireProtocol(Number.isFinite(value), 'JSON numbers must be finite');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${Array.from(value, canonicalize).join(',')}]`;
  requireProtocol(isObject(value), 'Expected an I-JSON value');
  return `{${Object.keys(value).sort().map(key => `${jsonString(key)}:${canonicalize(value[key])}`).join(',')}}`;
}

export function parseProtocolJson(json) {
  const value = JSON.parse(json);
  const containers = [];
  for (let index = 0; index < json.length; index += 1) {
    const character = json[index];
    if (character === '{' || character === '[') {
      containers.push(character === '{' ? new Set() : null);
      requireProtocol(containers.length < 64, 'JSON nesting exceeds the protocol limit');
    } else if (character === '}' || character === ']') {
      containers.pop();
    } else if (character === '"') {
      const first = index;
      index += 1;
      while (json[index] !== '"') {
        index += json[index] === '\\' ? 2 : 1;
      }
      let next = index + 1;
      while (/[ \r\n\t]/.test(json[next] ?? '')) next += 1;
      if (json[next] === ':') {
        const keys = containers.at(-1);
        const key = JSON.parse(json.slice(first, index + 1));
        requireProtocol(!keys.has(key), 'Duplicate JSON member name');
        keys.add(key);
      }
    }
  }
  return value;
}

export function bytesToBase64Url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export function base64UrlToBytes(encoded, length) {
  requireProtocol(typeof encoded === 'string' && /^[A-Za-z0-9_-]+$/.test(encoded) && encoded.length <= 4096,
    'Expected unpadded base64url');
  let bytes;
  try {
    bytes = Uint8Array.from(atob(encoded.replaceAll('-', '+').replaceAll('_', '/')), character => character.charCodeAt(0));
  } catch {
    throw new ProtocolError('Invalid base64url');
  }
  requireProtocol(bytesToBase64Url(bytes) === encoded && (length === undefined || bytes.length === length),
    'Unexpected or noncanonical base64url value');
  return bytes;
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? encoder.encode(input) : input;
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash), octet => octet.toString(16).padStart(2, '0')).join('');
}

export function publicKeyId(publicKey) {
  return sha256Hex(base64UrlToBytes(publicKey, 32));
}

export async function generateIdentity() {
  const keys = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const publicKey = bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey)));
  const privateKey = bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey('pkcs8', keys.privateKey)));
  return { publicKey, privateKey, id: await publicKeyId(publicKey) };
}

export async function importSigningKey(privateKey) {
  return crypto.subtle.importKey('pkcs8', base64UrlToBytes(privateKey), 'Ed25519', false, ['sign']);
}

export async function sign(privateKey, payload) {
  const key = typeof privateKey === 'string' ? await importSigningKey(privateKey) : privateKey;
  const bytes = await crypto.subtle.sign('Ed25519', key, encoder.encode(canonicalize(payload)));
  return bytesToBase64Url(new Uint8Array(bytes));
}

export async function verify(publicKey, payload, signature) {
  try {
    const key = await crypto.subtle.importKey('raw', base64UrlToBytes(publicKey, 32), 'Ed25519', false, ['verify']);
    return await crypto.subtle.verify('Ed25519', key, base64UrlToBytes(signature, 64), encoder.encode(canonicalize(payload)));
  } catch {
    return false;
  }
}

export function isObject(value) {
  if (value === null || typeof value !== 'object') return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function requireFields(value, required, optional = []) {
  requireProtocol(isObject(value), 'Expected a JSON object');
  requireProtocol(required.every(key => Object.hasOwn(value, key)), 'Required JSON field missing');
  requireProtocol(Object.keys(value).every(key => required.includes(key) || optional.includes(key)),
    'Unknown JSON field');
}

export function isHash(value) {
  return typeof value === 'string' && hashPattern.test(value);
}

export function isNetworkId(value) {
  return typeof value === 'string' && identifierPattern.test(value);
}

export function isTimestamp(value) {
  if (typeof value !== 'string' || !datePattern.test(value)) return false;
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && new Date(timestamp).toISOString() === value;
}

export function requireFreshTimestamp(value, now = Date.now()) {
  requireProtocol(isTimestamp(value) && Math.abs(now - Date.parse(value)) <= MAX_CLOCK_SKEW_MS,
    'Timestamp outside allowed clock skew');
}

export function requireValidityWindow(issuedAt, expiresAt, maxAge, now = Date.now()) {
  requireProtocol(isTimestamp(issuedAt) && isTimestamp(expiresAt), 'Invalid validity timestamps');
  const issued = Date.parse(issuedAt);
  const expires = Date.parse(expiresAt);
  requireProtocol(issued <= now + MAX_CLOCK_SKEW_MS && now < expires && issued < expires && expires - issued <= maxAge,
    'Object outside its validity window');
}

export function isAddress(value) {
  if (typeof value !== 'string' || value.length > 253) return false;
  const labels = value.split('.');
  return labels.length >= 2 && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    && ['mineral', 'pexte'].includes(labels.at(-1));
}

export function isAssetPath(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 1024
    && value.isWellFormed() && value.normalize('NFC') === value && !/[\\%?:#\x00-\x1f\x7f]/.test(value)
    && value.split('/').every(segment => segment && segment !== '.' && segment !== '..');
}

export function siteIdFor(networkId, address) {
  requireProtocol(isNetworkId(networkId) && isAddress(address), 'Invalid network or site address');
  return sha256Hex(canonicalize({ purpose: 'site-id', networkId, address }));
}

export function manifestHash(manifest) {
  return sha256Hex(canonicalize(manifest));
}

export function validateManifest(manifest, networkId) {
  requireFields(manifest, [
    'protocolVersion', 'networkId', 'siteId', 'address', 'ownerId', 'ownerPublicKey', 'version',
    'previousRootHash', 'entryPoint', 'files', 'redistribution', 'license', 'createdAt',
  ]);
  requireProtocol(manifest.protocolVersion === PROTOCOL_VERSION, 'Unsupported protocol version');
  requireProtocol(isNetworkId(manifest.networkId) && (networkId === undefined || networkId === manifest.networkId),
    'Manifest network mismatch');
  requireProtocol(isHash(manifest.siteId) && isHash(manifest.ownerId) && isAddress(manifest.address),
    'Invalid site or owner identity');
  base64UrlToBytes(manifest.ownerPublicKey, 32);
  requireProtocol(Number.isSafeInteger(manifest.version) && manifest.version >= 1, 'Invalid site version');
  requireProtocol(manifest.version === 1 ? manifest.previousRootHash === null : isHash(manifest.previousRootHash),
    'Invalid previous root hash');
  requireProtocol(isTimestamp(manifest.createdAt) && typeof manifest.redistribution === 'boolean'
    && typeof manifest.license === 'string' && manifest.license.length > 0 && manifest.license.length <= 512,
  'Invalid publication metadata');
  requireProtocol(Array.isArray(manifest.files) && manifest.files.length > 0 && manifest.files.length <= MAX_SITE_FILES,
    'Invalid file count');
  const paths = new Set();
  let totalBytes = 0;
  for (const file of manifest.files) {
    requireFields(file, ['path', 'size', 'mimeType', 'hash']);
    requireProtocol(isAssetPath(file.path) && !paths.has(file.path), 'Invalid or duplicate file path');
    paths.add(file.path);
    requireProtocol(Number.isSafeInteger(file.size) && file.size >= 0 && file.size <= MAX_FILE_SIZE,
      'Invalid file size');
    totalBytes += file.size;
    requireProtocol(typeof file.mimeType === 'string' && file.mimeType.length <= 127
      && /^[a-z0-9!#&^_.+-]+\/[a-z0-9!#&^_.+-]+(?:; charset=[a-z0-9_-]+)?$/i.test(file.mimeType) && isHash(file.hash),
    'Invalid file media type or hash');
  }
  requireProtocol(totalBytes <= MAX_SITE_SIZE, 'Site exceeds maximum size');
  requireProtocol(paths.has(manifest.entryPoint), 'Site entry point is missing');
  return manifest;
}

export async function verifyManifest(manifest, ownerSignature, networkId) {
  validateManifest(manifest, networkId);
  requireProtocol(await siteIdFor(manifest.networkId, manifest.address) === manifest.siteId
    && await publicKeyId(manifest.ownerPublicKey) === manifest.ownerId, 'Manifest identity does not match');
  requireProtocol(await verify(manifest.ownerPublicKey, { purpose: 'site-manifest', manifest }, ownerSignature),
    'Invalid site owner signature');
  return manifestHash(manifest);
}

export async function verifySiteRecord(record, rootPublicKey, networkId, now = Date.now()) {
  requireProtocol(isNetworkId(networkId), 'Expected the pinned network identity');
  requireFields(record, ['manifest', 'ownerSignature', 'rootHash', 'issuedAt', 'expiresAt', 'signature'], ['unpublished']);
  requireProtocol(!Object.hasOwn(record, 'unpublished') || record.unpublished === true, 'Invalid publication status');
  requireValidityWindow(record.issuedAt, record.expiresAt, MAX_SITE_RECORD_AGE_MS, now);
  const { signature, ...unsigned } = record;
  requireProtocol(await verify(rootPublicKey, { purpose: 'site-record', record: unsigned }, signature),
    'Invalid site record signature');
  requireProtocol(await verifyManifest(record.manifest, record.ownerSignature, networkId) === record.rootHash,
    'Site root hash does not match');
  return record;
}

export function isWireGuardKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) return false;
  try {
    const bytes = atob(value);
    return bytes.length === 32 && btoa(bytes) === value && /[^\0]/.test(bytes);
  } catch {
    return false;
  }
}

export function isIPv4(value) {
  return typeof value === 'string' && /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(value)
    && value.split('.').every(component => Number(component) <= 255);
}

export function isIPv6(value) {
  if (typeof value !== 'string' || !value.includes(':') || !/^[0-9a-f:.]+$/i.test(value)) return false;
  try {
    return new URL(`http://[${value}]/`).hostname.startsWith('[');
  } catch {
    return false;
  }
}

export function isVpnEndpoint(value) {
  if (typeof value !== 'string') return false;
  const match = /^(?:\[([0-9a-f:.]+)\]|([\d.]+)):([1-9]\d{0,4})$/i.exec(value);
  return Boolean(match && (match[1] ? isIPv6(match[1]) : isIPv4(match[2])) && Number(match[3]) <= 65535);
}

export function isApiEndpoint(value, allowLocalHttp = false) {
  if (typeof value !== 'string' || value.length > 255) return false;
  try {
    const url = new URL(value);
    return url.origin === value && (url.protocol === 'https:' || (allowLocalHttp && url.protocol === 'http:'
      && ['127.0.0.1', '[::1]'].includes(url.hostname)));
  } catch {
    return false;
  }
}

export function validateNodeRegistration(registration, networkId, allowLocalHttp = false) {
  requireFields(registration, [
    'protocolVersion', 'networkId', 'nodeId', 'publicKey', 'wireguardPublicKey', 'endpoint', 'createdAt',
  ], ['vpnEndpoint']);
  requireProtocol(registration.protocolVersion === PROTOCOL_VERSION && registration.networkId === networkId
    && isNetworkId(registration.networkId) && isHash(registration.nodeId), 'Invalid node network or identity');
  base64UrlToBytes(registration.publicKey, 32);
  requireProtocol(registration.endpoint === null || isApiEndpoint(registration.endpoint, allowLocalHttp),
    'Invalid API endpoint');
  requireProtocol(registration.wireguardPublicKey === null || isWireGuardKey(registration.wireguardPublicKey),
    'Invalid WireGuard public key');
  const vpnEndpoint = registration.vpnEndpoint ?? null;
  requireProtocol(vpnEndpoint === null || (registration.wireguardPublicKey !== null && isVpnEndpoint(vpnEndpoint)),
    'Invalid VPN endpoint');
}

export async function verifyNodeLease(lease, rootPublicKey, networkId, now = Date.now()) {
  requireFields(lease, [
    'protocolVersion', 'networkId', 'nodeId', 'publicKey', 'wireguardPublicKey', 'endpoint', 'vpnEndpoint',
    'ipv4', 'ipv6', 'tier', 'status', 'issuedAt', 'expiresAt', 'signature',
  ]);
  requireProtocol(lease.protocolVersion === PROTOCOL_VERSION && lease.networkId === networkId && isNetworkId(lease.networkId)
    && isHash(lease.nodeId) && [2, 3].includes(lease.tier) && ['active', 'revoked'].includes(lease.status),
  'Invalid node lease');
  requireProtocol(await publicKeyId(lease.publicKey) === lease.nodeId, 'Node ID does not match public key');
  requireProtocol(lease.endpoint === null || isApiEndpoint(lease.endpoint, true), 'Invalid API endpoint');
  if (lease.wireguardPublicKey === null) {
    requireProtocol(lease.ipv4 === null && lease.ipv6 === null && lease.vpnEndpoint === null,
      'Address assignment requires a WireGuard public key');
  } else {
    requireProtocol(isWireGuardKey(lease.wireguardPublicKey) && isIPv4(lease.ipv4) && isIPv6(lease.ipv6)
      && (lease.vpnEndpoint === null || isVpnEndpoint(lease.vpnEndpoint)), 'Invalid VPN address or key');
  }
  requireValidityWindow(lease.issuedAt, lease.expiresAt, MAX_NODE_LEASE_AGE_MS, now);
  const { signature, ...unsigned } = lease;
  requireProtocol(await verify(rootPublicKey, { purpose: 'node-lease', lease: unsigned }, signature),
    'Invalid node lease signature');
  return lease;
}

export async function verifyNetworkMetadata(data, rootPublicKey, networkId, now = Date.now()) {
  requireFields(data, ['protocolVersion', 'networkId', 'ipv4Cidr', 'ipv6Cidr', 'issuedAt', 'expiresAt', 'signature']);
  requireProtocol(data.protocolVersion === PROTOCOL_VERSION && data.networkId === networkId && isNetworkId(networkId),
    'Invalid network metadata');
  requireProtocol(typeof data.ipv4Cidr === 'string' && typeof data.ipv6Cidr === 'string', 'Expected the network pools');
  requireValidityWindow(data.issuedAt, data.expiresAt, MAX_NODE_LEASE_AGE_MS, now);
  const { signature, ...metadata } = data;
  requireProtocol(await verify(rootPublicKey, { purpose: 'network-metadata', metadata }, signature),
    'Invalid network metadata signature');
  return data;
}
