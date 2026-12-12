import { isIPv4 } from '../../packages/mineral-protocol/index.mjs';

export const DEFAULT_IPV4_CIDR = '100.109.0.0/24';
export const DEFAULT_IPV6_CIDR = 'fd42:f1bf:3c10:1::/64';

function numbersToIPv4(value) {
  return [24, 16, 8, 0].map(shift => (value >>> shift) & 0xff).join('.');
}

export function definePools(ipv4Cidr = DEFAULT_IPV4_CIDR, ipv6Cidr = DEFAULT_IPV6_CIDR) {
  const [ipv4, prefix, ...extra] = ipv4Cidr.split('/');
  if (!isIPv4(ipv4) || !/^[1-3][0-9]$/.test(prefix) || extra.length) throw new Error('Invalid IPv4 CIDR');
  const bits = Number(prefix);
  const [a, b] = ipv4.split('.').map(Number);
  const minimumPrefix = a === 10 ? 10 : a === 172 && b >= 16 && b <= 31 ? 12 : a === 192 && b === 168 ? 16
    : a === 100 && b >= 64 && b <= 127 ? 10 : Infinity;
  const base = ipv4.split('.').reduce((value, component) => value * 256 + Number(component), 0);
  const size = 2 ** (32 - bits);
  if (bits < minimumPrefix || bits > 30 || base % size !== 0) throw new Error('IPv4 pool must be an aligned private or CGNAT CIDR');
  if (!/^fd[0-9a-f]{2}(?::[0-9a-f]{1,4}){3}::\/64$/.test(ipv6Cidr)) {
    throw new Error('IPv6 pool must be an fd00::/8 ULA in four-group /64 form');
  }
  return {
    ipv4Cidr,
    ipv6Cidr,
    lastSlot: size - 2,
    addresses(slot) {
      if (slot === null) return { ipv4: null, ipv6: null };
      const prefix6 = ipv6Cidr.slice(0, -3);
      const high = Math.floor(slot / 65536);
      const low = (slot % 65536).toString(16);
      return { ipv4: numbersToIPv4(base + slot), ipv6: high ? `${prefix6}${high.toString(16)}:${low}` : `${prefix6}${low}` };
    },
  };
}
