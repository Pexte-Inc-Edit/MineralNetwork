import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { verifyNodeLease, isNetworkId, base64UrlToBytes, isAddress } from '../packages/mineral-protocol/index.mjs';

export const viewerPath = '/apps/mineral-browser-web/';
export const webFiles = [
  'apps/mineral-browser-web/index.html', 'apps/mineral-browser-web/shell.mjs',
  'apps/mineral-browser-web/reader.mjs', 'apps/mineral-browser-web/preview.mjs',
  'apps/mineral-browser-web/reader.css', 'apps/mineral-browser-web/p2p.html',
  'apps/mineral-browser-web/p2p.css', 'apps/mineral-browser-web/p2p.mjs',
  'packages/mineral-protocol/index.mjs', 'packages/mineral-webrtc/index.mjs',
  'packages/mineral-shield/index.mjs', 'sanitize.js', 'styles.css',
];

const types = { html: 'text/html', css: 'text/css', js: 'text/javascript', mjs: 'text/javascript', json: 'application/json' };

export async function publicConfig(config, { local = false } = {}) {
  const { networkId, rootPublicKey, sources, defaultSite } = config;
  if (!isNetworkId(networkId) || !Array.isArray(sources) || !sources.length || sources.length > 12
    || (defaultSite !== undefined && !isAddress(defaultSite))) throw new Error('Invalid browser network configuration');
  base64UrlToBytes(rootPublicKey, 32);
  for (const lease of sources) {
    await verifyNodeLease(lease, rootPublicKey, networkId);
    if (lease.status !== 'active' || !lease.endpoint || (!local && !lease.endpoint.startsWith('https://'))) {
      throw new Error('Browser source requires an active signed lease and HTTPS');
    }
  }
  return { networkId, rootPublicKey, sources, ...(defaultSite && { defaultSite }) };
}

export function startLocalViewer(readConfig, extension) {
  const allowed = new Set(webFiles);
  return createServer(async (req, res) => {
    try {
      const host = req.headers.host;
      if (host !== `127.0.0.1:${req.socket.localPort}` || req.method !== 'GET') {
        res.writeHead(400).end();
        return;
      }
      const url = new URL(req.url, 'http://127.0.0.1');
      if (extension && await extension.handle(req, res, url)) return;
      const path = url.pathname;
      const name = path === '/' || path === viewerPath ? `${viewerPath.slice(1)}index.html` : path.slice(1);
      if (path === '/') {
        res.writeHead(302, { Location: viewerPath }).end();
        return;
      }
      let body;
      if (name === `${viewerPath.slice(1)}network.json`) {
        body = JSON.stringify(await readConfig());
      } else if (allowed.has(name)) {
        body = await readFile(new URL(`../${name}`, import.meta.url));
      } else {
        res.writeHead(404).end();
        return;
      }
      res.writeHead(200, {
        'Content-Type': `${types[name.split('.').at(-1)]}; charset=utf-8`,
        'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
      }).end(body);
    } catch {
      res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' }).end('接続設定を読み込めませんでした。');
    }
  });
}
