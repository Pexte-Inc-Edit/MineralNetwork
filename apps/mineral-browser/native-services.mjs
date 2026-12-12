import { randomBytes, timingSafeEqual } from 'node:crypto';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { request } from 'node:http';
import { promisify } from 'node:util';
import { isAddress, verifyNetworkMetadata, verifyNodeLease } from '../../packages/mineral-protocol/index.mjs';
import { contains, ipValue, parseCIDR } from '../../packages/mineral-vpn/ip.mjs';
import { tierAllowed, tunnelName } from '../../packages/mineral-vpn/index.mjs';

const exec = promisify(execFile);
const readerPath = '/native-services/';
const maximum = 1_048_576;
const pagePath = /^\/(?:[A-Za-z0-9_~.-]+\/)*[A-Za-z0-9_~.-]*$/;

export async function servicePlan(profile, service, trust, now = Date.now()) {
  const { networkId, rootPublicKey } = trust;
  if (profile?.protocolVersion !== 1 || profile.networkId !== networkId || profile.rootPublicKey !== rootPublicKey
    || !Number.isInteger(profile.level) || !tierAllowed(profile.level, 3) || !Array.isArray(profile.peers)
    || profile.peers.length > 256) throw new Error('現在の VPN 設定では第3階層を利用できません。');
  await verifyNetworkMetadata(profile.metadata, rootPublicKey, networkId, now);
  const peer = profile.peers.find(({ nodeId }) => nodeId === service.nodeId);
  if (!peer || peer.nodeId === profile.localLease?.nodeId || peer.tier !== 3 || peer.status !== 'active') {
    throw new Error('対象は許可された第3階層ノードではありません。');
  }
  await Promise.all([verifyNodeLease(profile.localLease, rootPublicKey, networkId, now),
    verifyNodeLease(peer, rootPublicKey, networkId, now)]);
  if (profile.localLease.status !== 'active') throw new Error('ローカルノードの証明が失効しました。');
  const field = service.family === 6 ? 'ipv6' : 'ipv4';
  const host = peer[field];
  const localAddress = profile.localLease[field];
  const pool = parseCIDR(profile.metadata[`${field}Cidr`], service.family);
  if (!contains(pool, ipValue(host, service.family)) || !contains(pool, ipValue(localAddress, service.family))
    || ipValue(host, service.family) === ipValue(localAddress, service.family)) throw new Error('仮想 IP の割り当てが一致しません。');
  return { host, localAddress, family: service.family, port: service.port, path: service.path, name: service.name };
}

async function assertOverlayRoute({ host, localAddress, family }) {
  let valid = false;
  if (process.platform === 'linux') {
    const { stdout } = await exec('ip', [`-${family}`, '-j', 'route', 'get', host, 'from', localAddress], { timeout: 2500 });
    const routes = JSON.parse(stdout);
    valid = routes.length === 1 && routes[0].dev === tunnelName && !routes[0].gateway;
  }
  if (process.platform === 'win32') {
    const PowerShell = 'powershell.exe';
    const command = `$ErrorActionPreference = 'Stop'; $items = @(Find-NetRoute -RemoteIPAddress '${host}' -LocalIPAddress '${localAddress}'); if ($items.Count -eq 2 -and @($items | Where-Object InterfaceAlias -ne '${tunnelName}').Count -eq 0) { Write-Output 1 }`;
    const { stdout } = await exec(PowerShell, ['-NoProfile', '-NonInteractive', '-Command', command], { timeout: 3500, windowsHide: true });
    valid = stdout.trim() === '1';
  }
  if (!valid) throw new Error('接続先への MineralVPN 経路を確認できません。');
}

export async function fetchDynamicPage(profile, service, trust) {
  const plan = await servicePlan(profile, service, trust);
  await assertOverlayRoute(plan);
  return new Promise((resolve, reject) => {
    const upstream = request({ host: plan.host, localAddress: plan.localAddress, family: plan.family,
      port: plan.port, path: plan.path, agent: false, signal: AbortSignal.timeout(6000),
      headers: { Host: plan.name, Accept: 'text/html' }, maxHeaderSize: 12_288 }, async (response) => {
      try {
        if (response.statusCode !== 200 || !/^text\/html(?:;|$)/i.test(response.headers['content-type'] ?? '')
          || response.headers['content-encoding']) throw new Error('サービスから HTML を取得できません。');
        const chunks = [];
        let size = 0;
        for await (const chunk of response) {
          size += chunk.length;
          if (size > maximum) throw new Error('サービス応答がサイズ上限を超えています。');
          chunks.push(chunk);
        }
        resolve(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
      } catch (error) {
        response.destroy();
        reject(error);
      }
    });
    upstream.once('error', reject);
    upstream.end();
  });
}

export function parseServices(config) {
  if (config?.enabled !== true || !Array.isArray(config.services) || !config.services.length || config.services.length > 32) {
    throw new Error('自由サービスを設定するには enabled: true とサービス一覧が必要です。');
  }
  const services = new Map();
  for (const service of config.services) {
    const { name, nodeId, port, family = 4, path = '/' } = service;
    if (!isAddress(name) || !name.endsWith('.free.mineral') || services.has(name) || !/^[a-f0-9]{64}$/.test(nodeId)
      || !Number.isInteger(port) || port < 1 || port > 65535 || ![4, 6].includes(family)
      || path.length > 256 || !pagePath.test(path) || path.split('/').some((part) => part === '.' || part === '..')) {
      throw new Error('自由サービスの名前、ノード、ポート、またはパスが無効です。');
    }
    services.set(name, { name, nodeId, port, family, path });
  }
  return services;
}

export function createNativeServices(readProfile, services, trust) {
  const token = randomBytes(32).toString('base64url');
  const authorization = Buffer.from(`Bearer ${token}`);
  let inFlight = 0;
  const send = (res, code, type, data) => {
    res.writeHead(code, { 'Content-Type': `${type}; charset=utf-8`, 'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' }).end(data);
  };
  const json = (res, code, data) => send(res, code, 'application/json', JSON.stringify(data));
  return {
    launchPath: `${readerPath}#${token}`,
    async handle(req, res, url) {
      if (!url.pathname.startsWith(readerPath)) return false;
      if (url.pathname === readerPath || url.pathname === `${readerPath}app.mjs`) {
        const file = url.pathname === readerPath ? 'native-services.html' : 'native-shell.mjs';
        send(res, 200, file.endsWith('.html') ? 'text/html' : 'text/javascript', await readFile(new URL(file, import.meta.url)));
        return true;
      }
      const provided = Buffer.from(req.headers.authorization ?? '');
      if (provided.length !== authorization.length || !timingSafeEqual(provided, authorization)) {
        json(res, 401, { error: 'このウィンドウの接続情報がありません。' });
        return true;
      }
      if (url.pathname === `${readerPath}list`) json(res, 200, [...services.keys()]);
      else if (url.pathname === `${readerPath}view`) {
        const service = services.get(url.searchParams.get('name'));
        if (!service) json(res, 404, { error: '設定済みの自由サービスが見つかりません。' });
        else if (inFlight >= 4) json(res, 429, { error: '同時接続数の上限に達しました。' });
        else {
          inFlight += 1;
          try { json(res, 200, { html: await fetchDynamicPage(await readProfile(), service, trust) }); }
          catch { json(res, 502, { error: '自由サービスの取得に失敗しました。VPN の接続、セキュリティレベル、サービスを確認してください。' }); }
          finally { inFlight -= 1; }
        }
      } else json(res, 404, { error: 'ページが見つかりません。' });
      return true;
    },
  };
}
