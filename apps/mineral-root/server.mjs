import { createHash, timingSafeEqual } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { Readable } from 'node:stream';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { generateIdentity } from '../../packages/mineral-protocol/index.mjs';
import { RootRepository } from './repository.mjs';
import { createRootService } from './service.mjs';

function createListener(handle, { requestLimit, concurrency, connectionLimit }) {
  let ongoing = 0;
  let minute = -1;
  let requests = 0;
  const users = new Map();
  const server = createServer({
    requestTimeout: 15_000, headersTimeout: 8_000, connectionsCheckingInterval: 1000, maxHeaderSize: 8192,
  }, async (incoming, outgoing) => {
    const currentMinute = Math.floor(Date.now() / 60_000);
    if (currentMinute !== minute) {
      users.clear();
      requests = 0;
      minute = currentMinute;
    }
    const user = incoming.socket.remoteAddress;
    const count = (users.get(user) ?? 0) + 1;
    if (count > requestLimit || requests >= requestLimit * 8 || ongoing >= concurrency) {
      outgoing.writeHead(429, { 'content-type': 'application/json', connection: 'close', 'retry-after': '60' });
      outgoing.end('{"error":{"code":"rate_limited","message":"Too many requests"}}');
      return;
    }
    requests += 1;
    users.set(user, count);
    ongoing += 1;
    try {
      if (!incoming.url?.startsWith('/') || incoming.url.startsWith('//') || incoming.url.includes('\\')) {
        outgoing.writeHead(400, { connection: 'close' }).end();
        return;
      }
      const request = new Request(`http://127.0.0.1${incoming.url}`, {
        method: incoming.method,
        headers: Object.entries(incoming.headers).flatMap(([key, value]) =>
          Array.isArray(value) ? value.map(item => [key, item]) : [[key, value]]),
        body: incoming.method === 'POST' ? Readable.toWeb(incoming) : undefined,
        duplex: 'half',
      });
      const response = await handle(request);
      const headers = Object.fromEntries(response.headers);
      if (!incoming.complete) headers.connection = 'close';
      outgoing.writeHead(response.status, headers);
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      if (!outgoing.headersSent) outgoing.writeHead(400, { connection: 'close' });
      outgoing.end();
    } finally {
      ongoing -= 1;
    }
  });
  server.maxConnections = connectionLimit;
  server.maxRequestsPerSocket = requestLimit;
  return server;
}

async function listen(server, host, port) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address();
  const hostname = address.family === 'IPv6' ? `[${address.address}]` : address.address;
  return `http://${hostname}:${address.port}`;
}

async function stop(server) {
  if (!server?.listening) return;
  await new Promise((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
    server.closeAllConnections();
  });
}

export async function startMineralRoot({
  networkId, identity, dbPath = ':memory:', adminToken, host = '127.0.0.1', port = 0, adminPort = 0,
  allowLocalHttp = false, ipv4Cidr, ipv6Cidr, corsOrigin, maxNodes,
  logError = error => console.error('MineralRoot:', error.message),
}) {
  if (typeof adminToken !== 'string' || adminToken.length < 32 || /\s/.test(adminToken)) {
    throw new Error('A dedicated administrator token of at least 32 non-whitespace characters is required');
  }
  const tokenHash = value => createHash('sha256').update(value).digest();
  const expected = tokenHash(`Bearer ${adminToken}`);
  const database = new DatabaseSync(dbPath);
  let server;
  let adminServer;
  try {
    database.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 2500;');
    database.exec(await readFile(new URL('./schema.sql', import.meta.url), 'utf8'));
    const repository = new RootRepository({
      get: (sql, ...values) => database.prepare(sql).get(...values),
      all: (sql, ...values) => database.prepare(sql).all(...values),
      run: (sql, ...values) => database.prepare(sql).run(...values).changes,
    });
    const authorizeAdmin = request => timingSafeEqual(expected, tokenHash(request.headers.get('authorization') ?? ''));
    const handle = await createRootService({
      networkId, identity, repository, authorizeAdmin, ipv4Cidr, ipv6Cidr, allowLocalHttp, corsOrigin, maxNodes, logError,
    });
    server = createListener(handle, { requestLimit: 180, concurrency: 16, connectionLimit: 120 });
    adminServer = createListener(request => handle(request, true), { requestLimit: 30, concurrency: 4, connectionLimit: 12 });
    const url = await listen(server, host, port);
    const adminUrl = await listen(adminServer, '127.0.0.1', adminPort);
    let closing;
    return {
      url, adminUrl,
      close() {
        closing ??= Promise.all([stop(server), stop(adminServer)]).finally(() => database.close());
        return closing;
      },
    };
  } catch (error) {
    await Promise.all([stop(server), stop(adminServer)]);
    database.close();
    throw error;
  }
}

async function main() {
  if (process.argv[2] === 'keygen') {
    const path = process.argv[3];
    if (!path) throw new Error('Usage: node apps/mineral-root/server.mjs keygen <private-key-file>');
    const identity = await generateIdentity();
    await writeFile(path, `${JSON.stringify(identity)}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    console.log(JSON.stringify({ publicKey: identity.publicKey, keyId: identity.id }));
    return;
  }
  const env = process.env;
  if (!env.MINERAL_ROOT_KEY_FILE) throw new Error('MINERAL_ROOT_KEY_FILE is required');
  const root = await startMineralRoot({
    networkId: env.MINERAL_NETWORK_ID,
    dbPath: env.MINERAL_ROOT_DB ?? './mineral-root.sqlite',
    identity: JSON.parse(await readFile(env.MINERAL_ROOT_KEY_FILE, 'utf8')),
    adminToken: env.MINERAL_ADMIN_TOKEN,
    host: env.MINERAL_ROOT_HOST ?? '127.0.0.1',
    port: Number(env.MINERAL_ROOT_PORT ?? 7600),
    adminPort: Number(env.MINERAL_ADMIN_PORT ?? 7601),
    allowLocalHttp: env.MINERAL_ALLOW_LOCAL_HTTP === '1',
    corsOrigin: env.MINERAL_CORS_ORIGIN,
    ipv4Cidr: env.MINERAL_IPV4_CIDR,
    ipv6Cidr: env.MINERAL_IPV6_CIDR,
    maxNodes: env.MINERAL_MAX_NODES === undefined ? undefined : Number(env.MINERAL_MAX_NODES),
  });
  console.log(`MineralRoot ${root.url} / admin ${root.adminUrl}`);
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.once(signal, async () => {
      try {
        await root.close();
      } catch (error) {
        console.error(error.message);
        process.exitCode = 1;
      }
    });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
