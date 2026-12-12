import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { isApiEndpoint } from '../../packages/mineral-protocol/index.mjs';

const staticFiles = new Map([
  ['/', ['index.html', 'text/html']],
  ['/manager.mjs', ['manager.mjs', 'text/javascript']],
  ['/manager.css', ['manager.css', 'text/css']],
]);

export function createManager(serverOrigin) {
  if (!isApiEndpoint(serverOrigin, true)) throw new Error('Specify the exact PexteServer HTTPS or loopback origin');
  return createServer(async (req, res) => {
    const localHost = `127.0.0.1:${req.socket.localPort}`;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'");
    try {
      if (req.headers.host !== localHost || (req.headers.origin && req.headers.origin !== `http://${localHost}`)) {
        res.writeHead(403).end();
        return;
      }
      const path = req.url;
      if (req.method === 'GET' && staticFiles.has(path)) {
        const [file, mime] = staticFiles.get(path);
        const bytes = await readFile(new URL(file, import.meta.url));
        res.writeHead(200, { 'Content-Type': `${mime}; charset=utf-8` }).end(bytes);
        return;
      }
      if (!((req.method === 'GET' && path === '/v1/operator/status')
        || (req.method === 'POST' && path === '/v1/operator/sync' && req.headers.origin === `http://${localHost}`))) {
        res.writeHead(404).end();
        return;
      }
      if (!/^Bearer [!-~]{24,512}$/.test(req.headers.authorization ?? '')) {
        res.writeHead(401).end();
        return;
      }
      const response = await fetch(`${serverOrigin}${path}`, { method: req.method, redirect: 'error',
        headers: { Authorization: req.headers.authorization }, signal: AbortSignal.timeout(90_000) });
      if (!response.ok) {
        await response.body?.cancel();
        res.writeHead(response.status).end();
        return;
      }
      const chunks = [];
      let bytes = 0;
      for await (const chunk of response.body) {
        bytes += chunk.byteLength;
        if (bytes > 512 * 1024) throw new Error('Oversize operator response');
        chunks.push(chunk);
      }
      const data = JSON.parse(Buffer.concat(chunks));
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' }).end(JSON.stringify(data));
    } catch {
      res.writeHead(502).end();
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [origin, port = '7612'] = process.argv.slice(2);
  if (!origin) throw new Error('Usage: node apps/pexte-server-manager/server.mjs <pexte-origin> [port]');
  createManager(origin).listen(Number(port), '127.0.0.1', () => console.log(`http://127.0.0.1:${port}/`));
}
