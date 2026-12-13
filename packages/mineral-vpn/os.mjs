import { spawnSync } from 'node:child_process';
import { contains, ipValue, parseCIDR } from './ip.mjs';
import { tunnelName } from './index.mjs';

export function command(executable, args, input, timeout = 10_000) {
  const result = spawnSync(executable, args, {
    encoding: 'utf8', input, windowsHide: true, timeout, maxBuffer: 1024 * 1024,
  });
  if (result.error) throw new Error(executable + ' failed: ' + result.error.message);
  if (result.status !== 0) {
    const error = result.stderr.trim() || result.stdout.trim() || 'process exited with status ' + result.status;
    throw new Error(executable + ' failed: ' + error);
  }
  return result.stdout;
}

export function assertNoRouteCollisions(policy, routeStrings, family) {
  const key = family === 4 ? 'ipv4' : 'ipv6';
  const overlay = [policy.local, ...policy.peers].map((peer) => ipValue(peer[key], family));
  for (const cidr of routeStrings) {
    if (!cidr || cidr === 'default') continue;
    const route = parseCIDR(cidr, family);
    if (route.prefix && overlay.some((address) => contains(route, address))) {
      throw new Error('An existing network route overlaps an assigned overlay address: ' + cidr);
    }
  }
}

export async function runCleanups(cleanups) {
  const errors = [];
  for (const cleanup of cleanups) {
    try {
      await cleanup();
    } catch (error) {
      errors.push(error);
    }
  }
  if (errors.length) throw new AggregateError(errors, 'Failed to remove all MineralVPN system settings');
}

export function wireGuardControl(executable) {
  return {
    handshakes: () => {
      const output = command(executable, ['show', tunnelName, 'latest-handshakes']).trim();
      return new Map(output.split(/\r?\n/).filter(Boolean).map((line) => {
        const [key, seconds] = line.split(/\s+/);
        return [key, Number(seconds)];
      }));
    },
    setEndpoint: (key, endpoint, keepalive) => command(executable, [
      'set', tunnelName, 'peer', key, 'endpoint', endpoint, 'persistent-keepalive', String(keepalive),
    ]),
  };
}
