import { isIP } from 'node:net';

export function ipValue(address, family = isIP(address)) {
  if (typeof address !== 'string' || address.includes('%') || !family || isIP(address) !== family) {
    throw new Error('Invalid IP literal');
  }
  if (family === 4) {
    return address.split('.').reduce((result, byte) => (result << 8n) | BigInt(byte), 0n);
  }
  const expanded = address.replace(/\d+\.\d+\.\d+\.\d+$/, (fragment) => {
    const value = ipValue(fragment, 4);
    return (value >> 16n).toString(16) + ':' + (value & 65535n).toString(16);
  });
  const [head, tail] = expanded.split('::');
  const leading = head ? head.split(':') : [];
  const trailing = tail ? tail.split(':') : [];
  const groups = tail === undefined ? leading : [
    ...leading, ...Array(8 - leading.length - trailing.length).fill('0'), ...trailing,
  ];
  return groups.reduce((result, group) => (result << 16n) | BigInt('0x' + group), 0n);
}

export function ipBytes(address, family = isIP(address)) {
  let value = ipValue(address, family);
  const bytes = Buffer.alloc(family === 4 ? 4 : 16);
  for (let index = bytes.length - 1; index >= 0; index -= 1) {
    bytes[index] = Number(value & 255n);
    value >>= 8n;
  }
  return bytes;
}

export function parseCIDR(cidr, family) {
  const [address, prefixText, ...extra] = String(cidr).split('/');
  const bits = family === 4 ? 32 : 128;
  if (extra.length || (prefixText !== undefined && !/^\d{1,3}$/.test(prefixText))) {
    throw new Error('Invalid IP prefix');
  }
  const prefix = prefixText === undefined ? bits : Number(prefixText);
  if (prefix > bits) throw new Error('Invalid IP prefix');
  const value = ipValue(address, family);
  const suffixBits = BigInt(bits - prefix);
  const first = (value >> suffixBits) << suffixBits;
  return { first, last: first + (1n << suffixBits) - 1n, prefix };
}

export function contains(range, value) {
  return range.first <= value && value <= range.last;
}

export function parseEndpoint(endpoint, pools) {
  if (endpoint === null || endpoint === undefined) return null;
  if (typeof endpoint !== 'string') throw new Error('Invalid VPN endpoint');
  const match = endpoint.match(/^(?:\[([0-9A-Fa-f:.]+)\]|([0-9.]+)):(\d{1,5})$/);
  if (!match) throw new Error('VPN endpoint must be an IPv4 or bracketed IPv6 literal with a port');
  const [, ipv6, ipv4, textPort] = match;
  const port = Number(textPort);
  const value = ipv6 ? ipValue(ipv6, 6) : ipValue(ipv4, 4);
  const forbidden = ipv6
    ? value <= 1n || value >> 120n === 255n || value >> 118n === 1018n ||
      value >> 32n === 65535n || contains(pools.ipv6, value)
    : value >> 24n === 0n || value >> 24n === 127n || value >> 16n === 43518n ||
      value >> 28n >= 14n || contains(pools.ipv4, value);
  if (forbidden || port < 1 || port > 65535) throw new Error('Disallowed VPN endpoint');
  return endpoint;
}
