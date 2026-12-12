#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import {
  closeSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { setTimeout } from 'node:timers/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { generateIdentity, sign, verifyNodeLease } from '../../packages/mineral-protocol/index.mjs';
import { generateWireGuardKey, loadPolicy, preferredTiers } from '../../packages/mineral-vpn/index.mjs';
import { linuxStatus, startLinux } from '../../packages/mineral-vpn/linux.mjs';
import { protectUserSecret, startWindows, windowsStatus, windowsWireGuard } from '../../packages/mineral-vpn/windows.mjs';
import { readClientIdentity as readIdentity } from '../../packages/mineral-vpn/identity.mjs';
import { createZone, listenDNS, peerLabel } from '../../packages/mineral-dns/index.mjs';
import { runCleanups, wireGuardControl } from '../../packages/mineral-vpn/os.mjs';
import { startRelayLinks } from '../../packages/mineral-relay/client.mjs';
import { listenRelay } from '../../packages/mineral-relay/server.mjs';
import { createFallbackMonitor } from '../../packages/mineral-relay/fallback.mjs';

const help = `MineralClient
  keygen <identity.json>
  enroll <identity.json> <MineralRoot URL> <network ID> <pinned root key> <endpoint or -> [HTTPS API origin]
  profile <config.json> <identity.json> <MineralRoot URL> <network ID> <pinned root key> <level> <listen port> [peer IDs...]
  inspect <config.json> <identity.json>
  run <config.json> <identity.json>
  status
  dns <config.json> <identity.json> <loopback port>
  relay <relay-config.json> <identity.json> <TLS certificate PEM> <TLS key PEM>

Use Ctrl+C to disconnect a running tunnel.`;

function readBounded(path, limit) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.size > limit) throw new Error('Invalid or oversized file: ' + path);
  return readFileSync(path, 'utf8');
}

function persist(path, value, exclusive = false) {
  const destination = exclusive ? path : path + '.' + randomUUID() + '.tmp';
  const file = openSync(destination, 'wx', 0o600);
  try {
    try {
      writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
      fsyncSync(file);
    } finally {
      closeSync(file);
    }
    if (!exclusive) renameSync(destination, path);
  } catch (error) {
    rmSync(destination, { force: true });
    throw error;
  }
}

function validOrigin(origin) {
  const url = new URL(origin);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.username || url.password || url.pathname !== '/' || url.search || url.hash ||
      !(url.protocol === 'https:' || (local && url.protocol === 'http:'))) {
    throw new Error('Use an HTTPS MineralRoot origin or a loopback development origin');
  }
  return url.origin;
}

async function api(origin, path, body) {
  const response = await fetch(validOrigin(origin) + path, {
    redirect: 'error',
    signal: AbortSignal.timeout(8000),
    ...body && { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) },
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error('MineralRoot returned HTTP ' + response.status);
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 256_000) throw new Error('Oversized response from MineralRoot');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function show(value) {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

function readConfig(path) {
  return readBounded(path, 4 * 1024 * 1024);
}

export async function runTunnel(configFile, identityFile, signal, report = show) {
  const platform = process.platform;
  if (!['linux', 'win32'].includes(platform)) throw new Error('Supported tunnel implementations are Linux and Windows');
  const identity = readIdentity(identityFile);
  let active;
  let previous;
  let policy;
  let checkFallback;
  try {
    while (!signal.aborted) {
      const current = readConfig(configFile);
      if (previous !== current) {
        if (active) {
          const close = active;
          active = undefined;
          await close();
        }
        const config = JSON.parse(current);
        policy = await loadPolicy(config, identity);
        if (signal.aborted) break;
        const links = config.relay ? await startRelayLinks(policy, config.relay, identity, config) : null;
        if (links) policy = links.policy;
        try {
          const startedAt = Date.now();
          const starter = platform === 'win32' ? startWindows : startLinux;
          const tunnel = await starter(policy, async (host, port) => {
            const zone = await createZone(policy, config.rootPublicKey, config.networkId);
            return (await listenDNS(zone, host, port)).close;
          });
          active = () => runCleanups([tunnel, ...(links ? [links.close] : [])]);
          const wireGuard = platform === 'win32' ? windowsWireGuard() : wireGuardControl('wg');
          checkFallback = createFallbackMonitor(links, wireGuard, startedAt);
        } catch (error) {
          if (links) await links.close();
          throw error;
        }
        previous = current;
        report({
          active: true, level: policy.level, ipv4: policy.local.ipv4, ipv6: policy.local.ipv6,
          peers: policy.peers.length, expiresAt: new Date(policy.expiresAt).toISOString(),
        });
      }
      const remaining = policy.expiresAt - Date.now();
      if (remaining <= 0) throw new Error('VPN credentials expired; refresh the verified profile');
      checkFallback();
      await setTimeout(Math.min(500, remaining), undefined, { signal }).catch((error) => {
        if (error.name !== 'AbortError') throw error;
      });
    }
  } finally {
    if (active) await active();
  }
}

async function run(configFile, identityFile) {
  const stop = new AbortController();
  const disconnect = () => stop.abort();
  process.on('SIGINT', disconnect);
  process.on('SIGTERM', disconnect);
  try { await runTunnel(configFile, identityFile, stop.signal); }
  finally {
    process.off('SIGINT', disconnect);
    process.off('SIGTERM', disconnect);
  }
}

export function currentStatus() {
  if (process.platform === 'win32') return windowsStatus();
  if (process.platform === 'linux') return linuxStatus();
  throw new Error('Unsupported tunnel platform');
}

async function main([action, ...args]) {
  if (action === 'keygen' && args.length === 1) {
    const identity = { ...await generateIdentity() };
    identity.wireguard = generateWireGuardKey();
    persist(args[0], process.platform === 'win32' ? { dpapi: protectUserSecret(identity) } : identity, true);
    return show({ nodeId: identity.id, publicKey: identity.publicKey, wireguardPublicKey: identity.wireguard.publicKey });
  }
  if (action === 'enroll' && (args.length === 5 || args.length === 6)) {
    const [path, origin, networkId, rootPublicKey, endpoint, apiOrigin] = args;
    const identity = readIdentity(path);
    const registration = {
      protocolVersion: 1, networkId, nodeId: identity.id, publicKey: identity.publicKey,
      wireguardPublicKey: identity.wireguard.publicKey, endpoint: apiOrigin ? validOrigin(apiOrigin) : null,
      vpnEndpoint: endpoint === '-' ? null : endpoint,
      createdAt: new Date().toISOString(),
    };
    const signature = await sign(identity.privateKey, { purpose: 'node-registration', registration });
    return show(await verifyNodeLease(
      await api(origin, '/v1/nodes/register', { registration, signature }), rootPublicKey, networkId,
    ));
  }
  if (action === 'profile' && args.length >= 7 && args.length <= 263) {
    const [filename, path, origin, networkId, rootPublicKey, levelText, portText, ...ids] = args;
    const level = Number(levelText);
    const listenPort = Number(portText);
    preferredTiers(level);
    if (ids.some((id) => !/^[a-f0-9]{64}$/.test(id))) throw new Error('Invalid peer ID');
    const identity = readIdentity(path);
    const [metadata, localLease] = await Promise.all([
      api(origin, '/v1/network/metadata'), api(origin, '/v1/nodes/' + identity.id),
    ]);
    const peers = [];
    for (const nodeId of new Set(ids)) peers.push(await api(origin, '/v1/nodes/' + nodeId));
    let prior = {};
    try {
      prior = JSON.parse(readConfig(filename));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (prior.networkId && (prior.networkId !== networkId || prior.rootPublicKey !== rootPublicKey)) {
      throw new Error('Existing profile is pinned to a different network or MineralRoot');
    }
    const config = {
      ...prior, protocolVersion: 1, networkId, rootPublicKey, metadata, localLease, peers, level, listenPort,
    };
    await loadPolicy(config, identity, { platform: 'profile' });
    persist(filename, config);
    return show({ nodeId: identity.id, networkId, level, peers: peers.length });
  }
  if (action === 'run' && args.length === 2) return run(...args);
  if (action === 'inspect' && args.length === 2) {
    const config = JSON.parse(readConfig(args[0]));
    const policy = await loadPolicy(config, readIdentity(args[1]), { platform: 'inspect' });
    const describe = (peer) => ({
      nodeId: peer.nodeId, tier: peer.tier, ipv4: peer.ipv4, ipv6: peer.ipv6,
      hostname: peerLabel(peer.nodeId) + '.free.mineral',
    });
    return show({ level: policy.level, expiresAt: policy.expiresAt, local: describe(policy.local), peers: policy.peers.map(describe) });
  }
  if (action === 'status' && args.length === 0) return show(currentStatus());
  if (action === 'dns' && args.length === 3) {
    const port = Number(args[2]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid DNS port');
    const config = JSON.parse(readConfig(args[0]));
    const policy = await loadPolicy(config, readIdentity(args[1]), { platform: 'dns' });
    const zone = await createZone(policy, config.rootPublicKey, config.networkId);
    const server = await listenDNS(zone, '127.0.0.1', port);
    show({ host: '127.0.0.1', port });
    const close = () => {
      process.off('SIGINT', close);
      process.off('SIGTERM', close);
      void server.close();
    };
    process.on('SIGINT', close);
    process.on('SIGTERM', close);
    return;
  }
  if (action === 'relay' && args.length === 4) {
    const config = JSON.parse(readConfig(args[0]));
    const server = await listenRelay(config, readIdentity(args[1]), {
      cert: readBounded(args[2], 128_000),
      key: readBounded(args[3], 32_000),
    });
    show({ host: config.host ?? '127.0.0.1', port: server.port });
    const close = () => {
      process.off('SIGINT', close);
      process.off('SIGTERM', close);
      void server.close();
    };
    process.on('SIGINT', close);
    process.on('SIGTERM', close);
    return;
  }
  process.stdout.write(help + '\n');
  if (action && !['-h', '--help'].includes(action)) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    for (const issue of error instanceof AggregateError ? error.errors : [error]) {
      console.error('MineralClient: ' + issue.message);
    }
    process.exitCode = 1;
  }
}
