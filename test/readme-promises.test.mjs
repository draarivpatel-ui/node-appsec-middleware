// What the README promises, checked with real servers. Fastify is a development dependency only:
// a hand written stand-in for it cannot show whether the hooks reach the routes of the app.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { signJwt } from '@aarivbuildz/jwtguard';
import {
  createJwtAuthMiddleware,
  createPathGuard,
  createSecurityMiddleware,
  createWebhookMiddleware,
  fastifyAppsecPlugin
} from '../src/index.mjs';
import { CSRF_SECRET, WEBHOOK_SECRET, close, firstCookie, githubSignature, listen } from './test-utils.mjs';

// Fastify 5 needs Node 20 or newer. This package supports Node 18, so only these tests are skipped there.
const oldNode = Number(process.versions.node.split('.')[0]) < 20;
const fastifyTest = { skip: oldNode && 'Fastify 5 needs Node 20' };

async function fastifyApp(options, routes) {
  const { default: Fastify } = await import('fastify');
  const app = Fastify();
  await app.register(fastifyAppsecPlugin, { logger: false, ...options });
  routes?.(app);
  await app.ready();
  return app;
}

async function send(handler, init = {}) {
  const { server, baseUrl } = await listen(http.createServer(handler));
  try {
    const response = await fetch(`${baseUrl}/`, init);
    return { status: response.status, text: await response.text() };
  } finally {
    await close(server);
  }
}

const post = (type, body) => ({ method: 'POST', headers: { 'content-type': type }, body });

test('fastify: the plugin protects routes added to the same app', fastifyTest, async () => {
  const app = await fastifyApp(
    { csrf: { secrets: [CSRF_SECRET] }, redirect: { fallback: '/' }, cors: { allowedOrigins: ['https://app.example'] } },
    (fastify) => {
      fastify.get('/', async () => ({ ok: true }));
      fastify.post('/echo', async (request) => ({ body: request.body }));
      fastify.get('/go', async (request, reply) => reply.safeRedirect(request.query.to));
    }
  );
  try {
    const home = await app.inject('/');
    assert.equal(home.headers['x-content-type-options'], 'nosniff');
    assert.match(home.headers['content-security-policy'], /default-src 'none'/);

    const payload = '{"a":1}';
    const json = { 'content-type': 'application/json' };
    const missing = await app.inject({ method: 'POST', url: '/echo', headers: json, payload });
    assert.equal(missing.statusCode, 403);

    const cookie = firstCookie(home.headers['set-cookie']);
    const token = cookie.slice(cookie.indexOf('=') + 1);
    const good = await app.inject({
      method: 'POST', url: '/echo', headers: { ...json, cookie, 'x-csrf-token': token }, payload
    });
    assert.equal(good.statusCode, 200);
    assert.deepEqual(good.json(), { body: { a: 1 } });

    const redirect = await app.inject('/go?to=https%3A%2F%2Fevil.example%2F');
    assert.equal(redirect.statusCode, 302);
    assert.equal(redirect.headers.location, '/');

    const preflight = await app.inject({
      method: 'OPTIONS', url: '/echo', headers: { origin: 'https://app.example', 'access-control-request-method': 'POST' }
    });
    assert.equal(preflight.statusCode, 204);
    assert.equal(preflight.headers['access-control-allow-origin'], 'https://app.example');
  } finally {
    await app.close();
  }
});

test('fastify: a rejected JSON body is a client error, not a server error', fastifyTest, async () => {
  const app = await fastifyApp({ json: { maxBytes: 64 } }, (fastify) => {
    fastify.post('/echo', async (request) => ({ body: request.body }));
  });
  try {
    for (const [payload, status] of [
      ['{"__proto__":{"a":1}}', 400], ['{"a":1,"a":2}', 400], ['{"a":', 400], [`{"a":"${'x'.repeat(100)}"}`, 413]
    ]) {
      const response = await app.inject({
        method: 'POST', url: '/echo', headers: { 'content-type': 'application/json' }, payload
      });
      assert.equal(response.statusCode, status, payload);
    }
  } finally {
    await app.close();
  }
});

test('fastify: route cookies do not remove the CSRF cookie or appear twice', fastifyTest, async () => {
  const app = await fastifyApp({ csrf: { secrets: [CSRF_SECRET] } }, (fastify) => {
    fastify.get('/', async (request, reply) => {
      reply.secureCookie('first', '1');
      reply.secureCookie('second', '2');
      reply.header('set-cookie', 'plain=3');
      return { ok: true };
    });
  });
  try {
    const response = await app.inject('/');
    const names = [].concat(response.headers['set-cookie']).map((cookie) => cookie.split('=')[0]);
    assert.deepEqual(names, ['__Host-csrf', 'first', 'second', 'plain']);
  } finally {
    await app.close();
  }
});

test('urlGuard: safeFetch works with dns set to true, as in the README', async () => {
  const lookups = [];
  const middleware = createSecurityMiddleware({
    logger: false,
    urlGuard: { dns: true, checkRebinding: false, fetch: async (url) => { lookups.push(url); return new Response('ok'); } }
  });
  // Without a network the lookup itself may fail, but it must not be refused as a bad setting.
  const result = await middleware.appsec.safeFetch('https://localhost.example.invalid/').then(
    () => 'fetched', (error) => error.message
  );
  assert.doesNotMatch(result, /must be a function/);
  assert.equal(lookups.length <= 1, true);
});

test('misspelled settings are refused by the feature that owns them', () => {
  const secrets = [CSRF_SECRET];
  for (const options of [
    { headers: { frameOption: 'DENY' } },
    { headers: { hsts: { maxage: 1 } } },
    { csrf: { secrets, cookiName: 'x' } },
    { csrf: { secrets, cookie: { samesite: 'Strict' } } },
    { urlGuard: { allowedScheme: ['https:'] } },
    { urlGuard: { hostPolicy: { denied: ['internal.example'] } } },
    { cors: { allowedOrigin: ['https://app.example'] } },
    { json: { maxByte: 5 } }
  ]) {
    assert.throws(() => createSecurityMiddleware({ logger: false, ...options }), /unknown/i, JSON.stringify(options));
  }
  assert.throws(() => createPathGuard('/tmp', { decodeChek: true }), /unknown/i);
  assert.throws(
    () => createWebhookMiddleware({ provider: 'github', secret: WEBHOOK_SECRET, maxBodyBytes: '100' }),
    /maxBodyBytes/
  );
});

test('bodies that are not JSON and were already read are left alone', async () => {
  const security = createSecurityMiddleware({ logger: false });
  for (const [type, body] of [['text/plain', 'hello'], ['image/png', Buffer.from([1, 2, 3])]]) {
    let seen;
    const result = await send((request, response) => {
      request.body = body;
      security(request, response, () => { seen = request.body; response.end('ok'); });
    }, post(type, 'x'));
    assert.equal(result.status, 200, type);
    assert.equal(seen, body, type);
  }
  const rejected = await send((request, response) => {
    request.body = '{"__proto__":{"a":1}}';
    security(request, response, () => response.end('ok'));
  }, post('application/json', 'x'));
  assert.equal(rejected.status, 400);
});

test('an error thrown by the app is a 500 and never runs the app twice', async () => {
  const signed = {
    method: 'POST', headers: { 'x-hub-signature-256': githubSignature('{}', WEBHOOK_SECRET) }, body: '{}'
  };
  const bearer = { headers: { authorization: `Bearer ${signJwt({ sub: 'a' }, CSRF_SECRET, { algorithm: 'HS256', expiresInSeconds: 60 })}` } };
  for (const [name, middleware, init] of [
    ['security', createSecurityMiddleware({ logger: false }), {}],
    ['security, passErrors', createSecurityMiddleware({ logger: false, passErrors: true }), {}],
    ['webhook', createWebhookMiddleware({ provider: 'github', secret: WEBHOOK_SECRET }), signed],
    ['jwt', createJwtAuthMiddleware({ secret: CSRF_SECRET, algorithms: ['HS256'] }), bearer]
  ]) {
    let calls = 0;
    const result = await send((request, response) => {
      middleware(request, response, () => { calls += 1; throw new TypeError('secret detail'); });
    }, init);
    assert.equal(result.status, 500, name);
    assert.equal(result.text.includes('secret detail'), false, name);
    assert.equal(calls, 1, name);
  }
});

test('webhook: a raw body kept as text or as a Uint8Array is verified', async () => {
  const body = '{"zen":"ok"}';
  const verify = createWebhookMiddleware({ provider: 'github', secret: WEBHOOK_SECRET });
  for (const kept of [body, new TextEncoder().encode(body)]) {
    for (const [signature, status] of [[githubSignature(body, WEBHOOK_SECRET), 200], [githubSignature('no', WEBHOOK_SECRET), 401]]) {
      const result = await send((request, response) => {
        request.rawBody = kept;
        verify(request, response, () => response.end(String(Buffer.isBuffer(request.rawBody))));
      }, { method: 'POST', headers: { 'x-hub-signature-256': signature }, body });
      assert.equal(result.status, status);
      if (status === 200) assert.equal(result.text, 'true');
    }
  }
});

test('a rejected async route sends a single 500 response', async () => {
  const security = createSecurityMiddleware({ logger: false });
  let calls = 0;
  const result = await send(async (request, response) => {
    const route = async () => {
      calls += 1;
      await Promise.resolve();
      throw new Error('private route detail');
    };
    await security(request, response, route);
    if (!response.writableEnded) response.end('returned before handling the error');
  });
  assert.equal(result.status, 500);
  assert.equal(result.text.includes('private route detail'), false);
  assert.equal(calls, 1);
});
