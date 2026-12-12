import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { startMineralRoot } from '../apps/mineral-root/server.mjs';
import { createPexteServer } from '../apps/pexte-server/server.mjs';
import { createManager } from '../apps/pexte-server-manager/server.mjs';
import { generateIdentity, sign } from '../packages/mineral-protocol/index.mjs';
import { createManifest, MineralClient, signManifest } from '../packages/mineral-sdk-ts/index.mjs';
import { publicConfig, startLocalViewer, viewerPath } from './web-files.mjs';

const host = '127.0.0.1';
const origin = (port) => `http://${host}:${port}`;
const token = () => randomBytes(32).toString('base64url');
const here = (path) => new URL(`../${path}`, import.meta.url);

async function localIdentity(file) {
  const fresh = await generateIdentity();
  try { await writeFile(file, `${JSON.stringify(fresh)}\n`, { mode: 0o600, flag: 'wx' }); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  return JSON.parse(await readFile(file, 'utf8'));
}

async function jsonRequest(url, options) {
  const response = await fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(15_000) });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`${new URL(url).pathname}: HTTP ${response.status}`);
  }
  return response.json();
}

function post(body, adminToken) {
  return { method: 'POST', headers: { 'Content-Type': 'application/json',
    ...(adminToken && { Authorization: `Bearer ${adminToken}` }) }, body: JSON.stringify(body) };
}

async function bind(server, port) {
  server.listen(port, host);
  await once(server, 'listening');
  return origin(server.address().port);
}

function stop(server) {
  return new Promise((done) => server.close(() => done()));
}

export async function startLocalNetwork({ directory = '.mineral/local', portBase = 7600, seed = true } = {}) {
  if (!Number.isSafeInteger(portBase) || portBase < 1024 || portBase > 65520) throw new Error('Invalid local port base');
  const networkId = 'mineral-local';
  const browserOrigin = origin(portBase + 4);
  const servers = [origin(portBase + 2), origin(portBase + 3)];
  const adminToken = token();
  const publisherToken = token();
  const operatorToken = token();
  const cleanups = [];
  const close = () => Promise.allSettled(cleanups.splice(0).reverse().map((cleanup) => cleanup()));
  await mkdir(directory, { recursive: true, mode: 0o700 });
  try {
    const [identity, serverA, serverB, owner] = await Promise.all(['root', 'a', 'b', 'publisher'].map((label) =>
      localIdentity(join(directory, `${label}.key`))));
    const rootPublicKey = identity.publicKey;
    const root = await startMineralRoot({ networkId, identity, dbPath: join(directory, 'root.sqlite'), adminToken,
      port: portBase, adminPort: portBase + 1, allowLocalHttp: true });
    cleanups.push(() => root.close());
    const pexte = [];
    for (const [index, nodeIdentity] of [serverA, serverB].entries()) {
      const publicOrigin = servers[index];
      const registration = { protocolVersion: 1, networkId, nodeId: nodeIdentity.id, publicKey: nodeIdentity.publicKey,
        endpoint: publicOrigin, wireguardPublicKey: null, vpnEndpoint: null, createdAt: new Date().toISOString() };
      const signature = await sign(nodeIdentity.privateKey, { purpose: 'node-registration', registration });
      await jsonRequest(`${root.url}/v1/nodes/register`, post({ registration, signature }));
      await jsonRequest(`${root.adminUrl}/v1/admin/nodes/approve`, post({ nodeId: nodeIdentity.id }, adminToken));
      const server = await createPexteServer({ networkId, rootOrigin: root.url, rootPublicKey, identity: nodeIdentity,
        storageDir: join(directory, `pexte-${index}`), publisherToken, operatorToken, publicOrigin,
        peers: [servers[1 - index]], corsOrigins: [browserOrigin] });
      cleanups.push(async () => { await stop(server); await server.closed; });
      await bind(server, portBase + 2 + index);
      pexte.push(server);
    }
    const createClient = (pexteOrigin) => new MineralClient({ origin: pexteOrigin, networkId, rootPublicKey, token: publisherToken });
    const clients = servers.map(createClient);
    const address = 'hello.mineral';
    if (seed) {
      const existing = await fetch(`${root.url}/v1/resolve/${address}`, { redirect: 'error', signal: AbortSignal.timeout(5000) });
      await existing.body?.cancel();
      if (existing.status === 404) {
        const files = await Promise.all([
          { path: 'index.html', mimeType: 'text/html' }, { path: 'about.html', mimeType: 'text/html' },
        ].map(async (file) => ({ ...file, bytes: await readFile(here(`examples/hello-mineral/${file.path}`)) })));
        const manifest = await createManifest({ networkId, address, ownerPublicKey: owner.publicKey, files, license: 'CC0-1.0' });
        for (const file of files) {
          const { hash } = manifest.files.find(({ path }) => path === file.path);
          await clients[0].stage(hash, file.bytes);
        }
        await clients[0].publish(await signManifest(manifest, owner.privateKey));
      } else if (!existing.ok) {
        throw new Error(`MineralRoot が名前解決に HTTP ${existing.status} を返しました`);
      }
    }
    await pexte[1].sync();
    let config;
    const refreshConfig = async () => {
      const { nodes } = await jsonRequest(`${root.url}/v1/nodes/trusted`);
      const sources = nodes.filter((node) => servers.includes(node.endpoint));
      config = await publicConfig({ networkId, rootPublicKey, sources, ...(seed && { defaultSite: address }) }, { local: true });
      return config;
    };
    await refreshConfig();
    const viewer = startLocalViewer(async () => {
      try { return await refreshConfig(); } catch { return config; }
    });
    cleanups.push(() => stop(viewer));
    await bind(viewer, portBase + 4);
    const manager = createManager(servers[0]);
    cleanups.push(() => stop(manager));
    const managerOrigin = await bind(manager, portBase + 5);
    await writeFile(join(directory, 'local-access.key'), `${JSON.stringify({ server: servers[0], publisherToken, operatorToken }, null, 2)}\n`, { mode: 0o600 });
    return { root, pexte, clients, servers, owner, networkId, rootPublicKey, config, close,
      browserUrl: `${browserOrigin}${viewerPath}`, managerUrl: `${managerOrigin}/` };
  } catch (error) {
    await close();
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const directory = process.env.MINERAL_LOCAL_DIRECTORY ?? '.mineral/local';
  const network = await startLocalNetwork({ directory, portBase: Number(process.env.MINERAL_LOCAL_PORT_BASE ?? 7600) });
  console.log(`MineralBrowser  ${network.browserUrl}\nPexteServer Manager  ${network.managerUrl}`);
  console.log(`MineralRoot と PexteServer 2台が起動しました。管理トークンは ${join(directory, 'local-access.key')} にあります。`);
  process.once('SIGINT', () => void network.close());
  process.once('SIGTERM', () => void network.close());
}
