// Every cookie helper has to add its own Set-Cookie header and keep the ones that are already there.
// The native, Fastify and Koa helpers each write the header on another path.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  createKoaSecurityMiddleware,
  createSecurityMiddleware,
  fastifyAppsecPlugin
} from '../src/index.mjs';
import { COOKIE_SECRET, CSRF_SECRET, close, listen, serverForMiddleware } from './test-utils.mjs';

// Fastify 5 needs Node 20 or newer. This package supports Node 18, so the real app is skipped there.
const oldNode = Number(process.versions.node.split('.')[0]) < 20;
const OPTIONS = {
  logger: false,
  csrf: { secrets: [CSRF_SECRET] },
  cookies: { keyOrKeyring: COOKIE_SECRET }
};
const NAMES = ['__Host-csrf', 'first', 'second', 'signed', 'old'];

// Sets four cookies with every helper. In between, a value with a line break has to be refused.
function setCookies(target) {
  target.secureCookie('first', '1', { path: '/' });
  assert.throws(
    () => target.secureCookie('broken', 'x\r\nSet-Cookie: injected=1'),
    (error) => error.code === 'ERR_COOKIECAGE_CRLF'
  );
  target.secureCookie('second', '2', { path: '/', maxAge: 60 });
  target.signSecureCookie('signed', '3');
  target.clearSecureCookie('old');
}

function assertSeparateCookies(cookies) {
  assert.deepEqual(cookies.map((cookie) => cookie.split('=')[0]), NAMES);
  for (const cookie of cookies) {
    // Two cookies joined into one value would have the attributes twice.
    assert.equal(cookie.match(/HttpOnly/g).length, 1, cookie);
    assert.doesNotMatch(cookie, /injected/);
  }
  assert.match(cookies[1], /^first=1; Path=\/;/);
  assert.match(cookies[2], /^second=2; Path=\/; Max-Age=60;/);
}

// The raw header lines, because fetch and getHeader can join or split cookies.
function rawSetCookies(baseUrl) {
  return new Promise((resolve, reject) => {
    http.get(baseUrl, (response) => {
      response.resume();
      response.on('end', () => {
        const values = [];
        for (let i = 0; i < response.rawHeaders.length; i += 2) {
          if (response.rawHeaders[i].toLowerCase() === 'set-cookie') values.push(response.rawHeaders[i + 1]);
        }
        resolve(values);
      });
    }).on('error', reject);
  });
}

async function cookiesFrom(server) {
  const { baseUrl } = await listen(server);
  try {
    return await rawSetCookies(baseUrl);
  } finally {
    await close(server);
  }
}

test('native: every cookie helper adds its own Set-Cookie header', async () => {
  const cookies = await cookiesFrom(serverForMiddleware(createSecurityMiddleware(OPTIONS), (request, response) => {
    setCookies(response);
    response.end('ok');
  }));
  assertSeparateCookies(cookies);
});

test('fastify: every cookie helper adds its own Set-Cookie header', { skip: oldNode && 'Fastify 5 needs Node 20' }, async () => {
  const { default: Fastify } = await import('fastify');
  const app = Fastify();
  await app.register(fastifyAppsecPlugin, OPTIONS);
  app.get('/', async (request, reply) => {
    setCookies(reply);
    return 'ok';
  });
  try {
    assertSeparateCookies(await rawSetCookies(await app.listen({ port: 0, host: '127.0.0.1' })));
  } finally {
    await app.close();
  }
});

test('fastify: the helpers also keep cookies on a reply without header()', async () => {
  const hooks = [];
  const fastify = {
    addHook(name, hook) { hooks.push(hook); },
    addContentTypeParser() {},
    removeContentTypeParser() {}
  };
  await new Promise((resolve, reject) => {
    fastifyAppsecPlugin(fastify, OPTIONS, (error) => error ? reject(error) : resolve());
  });
  const cookies = await cookiesFrom(http.createServer((raw, response) => {
    const reply = { raw: response };
    hooks[0]({ raw }, reply, () => {
      setCookies(reply);
      response.end('ok');
    });
  }));
  assertSeparateCookies(cookies);
});

// ctx.append as Koa has it: it reads the header, adds the value and sets the header again.
function koaAppend(field, value) {
  const before = this.res.getHeader(field);
  this.res.setHeader(field, before === undefined ? value : [].concat(before, value));
}

for (const [name, append] of [['with ctx.append', koaAppend], ['without ctx.append', undefined]]) {
  test(`koa: every cookie helper adds its own Set-Cookie header ${name}`, async () => {
    const middleware = createKoaSecurityMiddleware(OPTIONS);
    const cookies = await cookiesFrom(http.createServer((req, res) => {
      const ctx = { req, res, request: {}, state: {}, append };
      middleware(ctx, async () => {
        setCookies(ctx);
        res.end('ok');
      }).catch((error) => res.destroy(error));
    }));
    assertSeparateCookies(cookies);
  });
}
