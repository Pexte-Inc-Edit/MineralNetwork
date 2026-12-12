import { RootRepository } from './repository.mjs';
import { createRootService } from './service.mjs';

const encoder = new TextEncoder();
const verifiedConfigurations = new WeakMap();

function d1Repository(database) {
  const statement = (sql, values) => {
    const prepared = database.prepare(sql);
    return values.length > 0 ? prepared.bind(...values) : prepared;
  };
  const repository = new RootRepository({
    get: (sql, ...values) => statement(sql, values).first(),
    all: async (sql, ...values) => (await statement(sql, values).all()).results,
    run: async (sql, ...values) => (await statement(sql, values).run()).meta.changes,
  });
  const initialize = repository.initialize.bind(repository);
  repository.initialize = async configuration => {
    if (verifiedConfigurations.get(database) === configuration) return;
    await initialize(configuration);
    verifiedConfigurations.set(database, configuration);
  };
  return repository;
}

async function createAuthorizer(token) {
  if (typeof token !== 'string' || token.length < 32 || /\s/.test(token)) {
    throw new Error('A dedicated administrator token is required');
  }
  const hash = value => crypto.subtle.digest('SHA-256', encoder.encode(value));
  const expected = await hash(`Bearer ${token}`);
  return async request => crypto.subtle.timingSafeEqual(expected, await hash(request.headers.get('authorization') ?? ''));
}

function fail(status, code, message, extraHeaders = {}) {
  return Response.json({ error: { code, message } }, {
    status, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...extraHeaders },
  });
}

export default {
  async fetch(request, env) {
    try {
      const admin = env.MINERAL_ROOT_MODE === 'admin';
      if (env.MINERAL_ROOT_MODE !== 'public' && !admin) throw new Error('MineralRoot Worker mode is required');
      const url = new URL(request.url);
      if (url.pathname.startsWith('/v1/admin/') !== admin) {
        return fail(404, 'not_found', 'Route not found');
      }
      const limitKey = request.headers.get('cf-connecting-ip') || 'other';
      const { success } = await env.ROOT_LIMITER.limit({ key: limitKey });
      if (!success) return fail(429, 'rate_limited', 'Too many requests', { 'retry-after': '60' });
      const handle = await createRootService({
        repository: d1Repository(env.ROOT_DB),
        networkId: env.MINERAL_NETWORK_ID,
        identity: JSON.parse(env.MINERAL_ROOT_IDENTITY),
        authorizeAdmin: admin ? await createAuthorizer(env.MINERAL_ADMIN_TOKEN) : undefined,
        ipv4Cidr: env.MINERAL_IPV4_CIDR,
        ipv6Cidr: env.MINERAL_IPV6_CIDR,
        corsOrigin: env.MINERAL_CORS_ORIGIN,
        maxNodes: env.MINERAL_MAX_NODES === undefined ? undefined : Number(env.MINERAL_MAX_NODES),
        logError: error => console.error('MineralRoot:', error.name),
      });
      return handle(request, admin);
    } catch (error) {
      console.error('MineralRoot initialization:', error.name);
      return fail(503, 'root_unavailable', 'MineralRoot unavailable');
    }
  },
};
