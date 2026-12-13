import { lstatSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { wireGuardConfig, tunnelName } from './index.mjs';
import { assertNoRouteCollisions, command, runCleanups } from './os.mjs';

const tableName = 'mineralvpn';
const wireGuardDirectory = '/etc/wireguard';

function privateConfigDirectory(fallback) {
  // Ubuntu's wg AppArmor profile permits configuration under /etc/wireguard.
  const parent = lstatSync(wireGuardDirectory, { throwIfNoEntry: false });
  if (!parent?.isDirectory() || parent.uid !== 0 || (parent.mode & 0o022)) return fallback;
  try {
    return mkdtempSync(join(wireGuardDirectory, 'mineralvpn-'));
  } catch (error) {
    if (['EACCES', 'ENOENT', 'EROFS'].includes(error.code)) return fallback;
    throw error;
  }
}

export function linuxFirewall(policy, now = Date.now()) {
  const seconds = Math.floor((policy.expiresAt - now) / 1000);
  if (seconds < 1) throw new Error('VPN credentials expired during setup');
  const rules = [];
  const sets = [];
  const interfaceMatch = '"' + tunnelName + '"';
  const peersById = new Map(policy.peers.map((peer) => [peer.nodeId, peer]));
  const outputRules = [];
  for (const [family, selector] of [['ipv4', 'ip'], ['ipv6', 'ip6']]) {
    const setName = 'peers' + (family === 'ipv4' ? '4' : '6');
    const addresses = policy.peers.map((peer) => peer[family] + ' timeout ' + seconds + 's');
    const elements = addresses.length ? 'elements = { ' + addresses.join(', ') + ' };' : '';
    sets.push('set ' + setName + ' { type ' + family + '_addr; flags timeout; ' + elements + ' }');
    const input = 'iifname ' + interfaceMatch + ' ' + selector + ' saddr @' + setName +
      ' ' + selector + ' daddr ' + policy.local[family];
    rules.push(input + ' ct state established,related accept');
    for (const rule of policy.inbound) {
      const sources = rule.nodeIds.map((nodeId) => peersById.get(nodeId)[family]);
      if (sources.length) {
        rules.push(input + ' ' + selector + ' saddr { ' + sources.join(', ') + ' } ' +
          rule.protocol + ' dport ' + rule.port + ' ct state new accept');
      }
    }
    const icmpType = family === 'ipv4' ? 'icmp' : 'icmpv6';
    if (policy.allowPing) rules.push(input + ' ' + icmpType + ' type echo-request accept');
    outputRules.push(
      'oifname ' + interfaceMatch + ' ' + selector + ' saddr ' + policy.local[family] +
      ' ' + selector + ' daddr @' + setName + ' accept',
    );
  }
  return [
    'create table inet ' + tableName,
    'table inet ' + tableName + ' {',
    ...sets,
    'chain input { type filter hook input priority filter - 10; policy accept;',
    ...rules,
    'iifname ' + interfaceMatch + ' drop', '}',
    'chain output { type filter hook output priority filter - 10; policy accept;',
    ...outputRules,
    'oifname ' + interfaceMatch + ' drop', '}',
    'chain forward { type filter hook forward priority filter - 10; policy accept;',
    'iifname ' + interfaceMatch + ' drop',
    'oifname ' + interfaceMatch + ' drop', '}',
    '}',
    '',
  ].join('\n');
}

export async function startLinux(policy, startDNS) {
  if (process.getuid() !== 0) throw new Error('Linux tunnel startup requires root or a dedicated privileged runner');
  for (const family of [4, 6]) {
    const output = command('ip', ['-j', '-' + family, 'route', 'show', 'table', 'all']);
    assertNoRouteCollisions(policy, JSON.parse(output).map((route) => route.dst), family);
  }
  const temporary = mkdtempSync(join(tmpdir(), 'mineralvpn-'));
  const firewall = join(temporary, tunnelName + '.nft');
  const cleanup = [];
  let configDirectory = temporary;
  try {
    configDirectory = privateConfigDirectory(temporary);
    const conf = join(configDirectory, tunnelName + '.conf');
    writeFileSync(conf, wireGuardConfig(policy, 'linux'), { mode: 0o600, flag: 'wx' });
    command('ip', ['link', 'add', 'dev', tunnelName, 'type', 'wireguard']);
    cleanup.unshift(() => command('ip', ['link', 'del', 'dev', tunnelName]));
    command('wg', ['setconf', tunnelName, conf]);
    command('ip', ['address', 'add', policy.local.ipv4 + '/32', 'dev', tunnelName]);
    command('ip', ['-6', 'address', 'add', policy.local.ipv6 + '/128', 'dev', tunnelName, 'nodad']);
    command('ip', ['link', 'set', 'dev', tunnelName, 'mtu', '1280']);
    writeFileSync(firewall, linuxFirewall(policy), { mode: 0o600, flag: 'wx' });
    command('nft', ['-f', firewall]);
    cleanup.push(() => command('nft', ['delete', 'table', 'inet', tableName]));
    command('ip', ['link', 'set', 'dev', tunnelName, 'up']);
    for (const peer of policy.peers) {
      command('ip', ['route', 'add', peer.ipv4 + '/32', 'dev', tunnelName, 'src', policy.local.ipv4]);
      command('ip', ['-6', 'route', 'add', peer.ipv6 + '/128', 'dev', tunnelName, 'src', policy.local.ipv6]);
    }
    if (policy.dns?.system === true) {
      const close = await startDNS(policy.local.ipv4, 53);
      cleanup.unshift(close);
      cleanup.unshift(() => command('resolvectl', ['revert', tunnelName]));
      command('resolvectl', ['default-route', tunnelName, 'no']);
      command('resolvectl', ['dns', tunnelName, policy.local.ipv4]);
      command('resolvectl', ['domain', tunnelName, '~mineral', '~pexte']);
    }
    return () => runCleanups(cleanup);
  } catch (error) {
    try {
      await runCleanups(cleanup);
    } catch (cleanupError) {
      throw new AggregateError([error, cleanupError], 'Linux tunnel setup and cleanup failed');
    }
    throw error;
  } finally {
    try {
      if (configDirectory !== temporary) rmSync(configDirectory, { recursive: true, force: true });
    } finally {
      rmSync(temporary, { recursive: true, force: true });
    }
  }
}

export function linuxStatus() {
  const available = command('wg', ['show', 'interfaces']).trim().split(/\s+/);
  if (!available.includes(tunnelName)) return { active: false };
  const endpoints = command('wg', ['show', tunnelName, 'endpoints']).trim();
  const handshakes = command('wg', ['show', tunnelName, 'latest-handshakes']).trim();
  const transfer = command('wg', ['show', tunnelName, 'transfer']).trim();
  return { active: true, interface: tunnelName, endpoints, handshakes, transfer };
}
