import { randomBytes, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { currentStatus, runTunnel } from './client.mjs';

const files = new Map([['/', ['manager.html', 'text/html']],
  ['/interface.mjs', ['interface.mjs', 'text/javascript']], ['/manager.css', ['manager.css', 'text/css']]]);

export function createClientManager(run, inspect = currentStatus) {
  const token = randomBytes(32).toString('base64url');
  const bearer = Buffer.from(`Bearer ${token}`);
  let phase = 'stopped';
  let active;
  let operation;
  let detail;
  let error;

  function start() {
    if (operation) return false;
    error = null;
    detail = null;
    phase = 'starting';
    active = new AbortController();
    const { signal } = active;
    operation = Promise.resolve().then(() => run(signal, (update) => {
      if (signal.aborted) return;
      detail = update;
      phase = 'active';
    })).then(() => { phase = 'stopped'; }, (issue) => {
      phase = 'failed';
      error = issue.message;
    }).finally(() => { active = null; operation = null; detail = null; });
    return true;
  }

  function stop() {
    if (!active) return null;
    phase = 'stopping';
    active.abort();
    return operation;
  }

  const server = createServer({ maxHeaderSize: 8192, requestTimeout: 5000 }, async (req, res) => {
    const localHost = `127.0.0.1:${req.socket.localPort}`;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'");
    const json = (code, value) => res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }).end(JSON.stringify(value));
    if (req.headers.host !== localHost || (req.headers.origin && req.headers.origin !== `http://${localHost}`)) {
      return json(403, { error: '接続元が一致しません。' });
    }
    if (req.method === 'GET' && files.has(req.url)) {
      try {
        const [filename, mime] = files.get(req.url);
        const body = await readFile(new URL(filename, import.meta.url));
        return res.writeHead(200, { 'Content-Type': `${mime}; charset=utf-8` }).end(body);
      } catch { return json(500, { error: '管理画面を開けません。' }); }
    }
    const presented = Buffer.from(req.headers.authorization ?? '');
    if (presented.length !== bearer.length || !timingSafeEqual(presented, bearer)) return json(401, { error: '管理セッションが無効です。' });
    if (req.method === 'GET' && req.url === '/status') {
      let transport;
      if (phase === 'active') {
        try { transport = inspect(); }
        catch { transport = { active: false }; }
      }
      return json(200, { phase, detail, error, transport });
    }
    if (req.method === 'POST' && req.headers.origin === `http://${localHost}`) {
      if (req.url === '/connect') return start() ? json(202, { phase }) : json(409, { error: '既に管理中の VPN 接続があります。' });
      if (req.url === '/disconnect') return stop() ? json(202, { phase }) : json(409, { error: '管理中の VPN 接続がありません。' });
    }
    return json(404, { error: '操作が見つかりません。' });
  });
  server.maxConnections = 12;
  return { server, token, async close() {
    const connection = stop();
    await new Promise((done) => server.close(done));
    await connection;
  } };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [config, identity] = process.argv.slice(2);
  if (!config || !identity) throw new Error('Usage: node manager.mjs <vpn-profile.json> <identity.json>');
  const manager = createClientManager((signal, report) => runTunnel(config, identity, signal, report));
  manager.server.listen(0, '127.0.0.1');
  await once(manager.server, 'listening');
  console.log(`MineralClient  http://127.0.0.1:${manager.server.address().port}/#${manager.token}`);
  const quit = () => void manager.close();
  process.once('SIGINT', quit);
  process.once('SIGTERM', quit);
}
