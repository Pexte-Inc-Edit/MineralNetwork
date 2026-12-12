import { createServer } from 'node:http';
import { isIP } from 'node:net';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

export function createExampleService() {
  return createServer((req, res) => {
    if (req.method !== 'GET' || req.url !== '/') {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(`<!doctype html><html lang="ja"><meta charset="utf-8"><title>独自サービス</title><h1>MineralNetwork Dynamic Service</h1><p>サーバー時刻 <time>${new Date().toISOString()}</time></p></html>`);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [address, textPort = '30049'] = process.argv.slice(2);
  const port = Number(textPort);
  if (!isIP(address) || ['0.0.0.0', '::'].includes(address) || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Usage: node server.mjs <local virtual IP> [port]');
  }
  const server = createExampleService();
  server.listen(port, address);
  await once(server, 'listening');
  console.log(`Listening on ${address}, TCP ${port}`);
}
