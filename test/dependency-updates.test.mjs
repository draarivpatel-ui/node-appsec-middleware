import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { createZipBuffer } from 'zipcage';
import {
  createEnvGuard,
  createJwtAuthMiddleware,
  createPathGuard,
  createSecurityMiddleware,
  createWebhookMiddleware,
  createZipUploadGuard,
  MemoryReplayStore
} from '../src/index.mjs';
import {
  WEBHOOK_SECRET,
  close,
  githubSignature,
  startMiddlewareServer
} from './test-utils.mjs';

const require = createRequire(import.meta.url);
const { t } = require('envcage');

async function requestThrough(middleware, init = {}) {
  const { server, baseUrl } = await startMiddlewareServer(middleware, (request, response) => {
    response.end('ok');
  });
  try {
    const response = await fetch(`${baseUrl}/`, init);
    const text = await response.text();
    let body = null;
    try {
      body = JSON.parse(text);
    } catch {}
    return { status: response.status, text, body };
  } finally {
    await close(server);
  }
}

function slackSignature(body, secret, timestamp) {
  const digest = crypto.createHmac('sha256', secret)
    .update(`v0:${timestamp}:`, 'utf8')
    .update(body)
    .digest('hex');
  return `v0=${digest}`;
}

function unsignedJwt(payload) {
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(payload)}`;
}

function hs256Jwt(keyMaterial, payload) {
  const unsigned = unsignedJwt(payload);
  const signature = crypto.createHmac('sha256', keyMaterial).update(unsigned).digest('base64url');
  return `${unsigned}.${signature}`;
}

test('urlguard: single-label hostnames require an explicit opt in', () => {
  const options = { allowedSchemes: ['http:'], dns: false };
  const strict = createSecurityMiddleware({ logger: false, urlGuard: options });
  const refused = strict.appsec.validateUrl('http://intranet/');
  assert.equal(refused.ok, false);
  assert.equal(refused.code, 'HOST_DENIED');

  const explicit = createSecurityMiddleware({
    logger: false,
    urlGuard: { ...options, allowSingleLabelHostnames: true }
  });
  assert.equal(explicit.appsec.validateUrl('http://intranet/').ok, true);

  const allowlisted = createSecurityMiddleware({
    logger: false,
    urlGuard: { ...options, hostPolicy: { allow: ['intranet'] } }
  });
  assert.equal(allowlisted.appsec.validateUrl('http://intranet/').ok, true);
});

test('urlguard: malformed CIDR options fail at middleware construction', () => {
  assert.throws(
    () => createSecurityMiddleware({ logger: false, urlGuard: { denyCidrs: ['172.16/12'] } }),
    (error) => error && error.code === 'INVALID_OPTIONS' && /CIDR/.test(error.message)
  );
  assert.doesNotThrow(() => createSecurityMiddleware({
    logger: false,
    urlGuard: { denyCidrs: ['172.16.0.0/12'] }
  }));
});

test('urlguard: safeFetch applies CIDR policy to DNS answers', async () => {
  let fetches = 0;
  const middleware = createSecurityMiddleware({
    logger: false,
    urlGuard: {
      allowedSchemes: ['https:'],
      checkRebinding: false,
      denyCidrs: '93.184.216.34',
      dns: async () => ['93.184.216.34'],
      fetch: async () => {
        fetches += 1;
        return new Response('ok');
      }
    }
  });
  await assert.rejects(
    () => middleware.appsec.safeFetch('https://example.com/'),
    (error) => error && error.code === 'HOST_DENIED'
  );
  assert.equal(fetches, 0);
});

test('urlguard: safeFetch keeps the Request method, headers and body', async () => {
  const seen = [];
  const middleware = createSecurityMiddleware({
    logger: false,
    urlGuard: {
      allowedSchemes: ['https:'],
      checkRebinding: false,
      dns: async () => ['93.184.216.34'],
      fetch: async (url, init) => {
        seen.push({
          url,
          method: init.method,
          authorization: new Headers(init.headers).get('authorization'),
          custom: new Headers(init.headers).get('x-app-check'),
          body: Buffer.from(init.body).toString('utf8')
        });
        return new Response('ok');
      }
    }
  });
  const request = new Request('https://example.com/submit', {
    method: 'POST',
    headers: { authorization: 'Bearer synthetic', 'x-app-check': 'kept' },
    body: 'payload'
  });
  const response = await middleware.appsec.safeFetch(request);
  assert.equal(response.status, 200);
  assert.deepEqual(seen, [{
    url: 'https://example.com/submit',
    method: 'POST',
    authorization: null,
    custom: 'kept',
    body: 'payload'
  }]);
});

test('hookverify: replay keys stay stable across secret rotation', async () => {
  const oldSecret = 'rotation-old-secret-with-at-least-32-bytes';
  const newSecret = 'rotation-new-secret-with-at-least-32-bytes';
  const body = '{"zen":"rotation"}';
  const store = new MemoryReplayStore();
  const beforeRotation = createWebhookMiddleware({
    provider: 'github', secrets: [oldSecret, newSecret], replayStore: store
  });
  const afterRotation = createWebhookMiddleware({
    provider: 'github', secrets: [newSecret], replayStore: store
  });
  const init = {
    method: 'POST',
    headers: { 'x-hub-signature-256': githubSignature(body, newSecret) },
    body
  };
  const first = await requestThrough(beforeRotation, init);
  const replay = await requestThrough(afterRotation, init);
  assert.equal(first.status, 200);
  assert.equal(replay.status, 401);
  assert.equal(replay.body.error.code, 'REPLAYED_DELIVERY');
});

test('hookverify: timestamped replay keys survive the plain store ttl', async () => {
  let nowMs = 1800000000000;
  const timestamp = Math.floor(nowMs / 1000);
  const body = 'payload=one';
  const middleware = createWebhookMiddleware({
    provider: 'slack',
    secret: WEBHOOK_SECRET,
    replayStore: new MemoryReplayStore({ ttlSeconds: 1 }),
    toleranceSeconds: 600,
    now: () => nowMs
  });
  const init = {
    method: 'POST',
    headers: {
      'x-slack-signature': slackSignature(body, WEBHOOK_SECRET, timestamp),
      'x-slack-request-timestamp': String(timestamp)
    },
    body
  };
  const first = await requestThrough(middleware, init);
  nowMs += 2000;
  const replay = await requestThrough(middleware, init);
  assert.equal(first.status, 200);
  assert.equal(replay.status, 401);
  assert.equal(replay.body.error.code, 'REPLAYED_DELIVERY');
});

test('hookverify: the middleware passes expiresAtMs to custom replay stores', async () => {
  const nowMs = 1800000000000;
  const timestamp = Math.floor(nowMs / 1000);
  const body = 'payload=two';
  const calls = [];
  const middleware = createWebhookMiddleware({
    provider: 'slack',
    secret: WEBHOOK_SECRET,
    replayStore: {
      checkAndRecord(key, receivedNowMs, expiresAtMs) {
        calls.push({ key, receivedNowMs, expiresAtMs });
        return true;
      }
    },
    toleranceSeconds: 600,
    now: () => nowMs
  });
  const result = await requestThrough(middleware, {
    method: 'POST',
    headers: {
      'x-slack-signature': slackSignature(body, WEBHOOK_SECRET, timestamp),
      'x-slack-request-timestamp': String(timestamp)
    },
    body
  });
  assert.equal(result.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].receivedNowMs, nowMs);
  assert.equal(calls[0].expiresAtMs, timestamp * 1000 + 600000);
});

test('jwtguard: asymmetric key material cannot be reused as an HMAC secret', async () => {
  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicDer = pair.publicKey.export({ format: 'der', type: 'spki' });
  const confusedKey = crypto.createSecretKey(publicDer);
  const token = hs256Jwt(publicDer, {
    sub: 'user',
    exp: Math.floor(Date.now() / 1000) + 300
  });
  const middleware = createJwtAuthMiddleware({ secret: confusedKey, algorithms: ['HS256'] });
  const result = await requestThrough(middleware, {
    headers: { authorization: `Bearer ${token}` }
  });
  assert.equal(result.status, 401);
  assert.equal(result.body.error.code, 'ERR_JWTGUARD_KEY_TYPE_MISMATCH');
});

test('headersafe: none cannot hide behind capitalization and another source', () => {
  assert.throws(
    () => createSecurityMiddleware({ logger: false, headers: { csp: "default-src 'NONE' 'self'" } }),
    (error) => error && error.code === 'ERR_HEADSAFE_CSP_SOURCE'
  );
});

test('corscage: numeric final-label origins fail closed at middleware construction', () => {
  assert.throws(
    () => createSecurityMiddleware({ logger: false, cors: { allowedOrigins: ['https://example.123'] } }),
    (error) => error && error.code === 'ERR_CORSCAGE_INVALID_OPTIONS'
  );
});

test('corscage: writeHead cannot replace the protected CORS decision', async () => {
  const middleware = createSecurityMiddleware({
    logger: false,
    cors: { allowedOrigins: ['https://app.example'], credentials: true }
  });
  const { server, baseUrl } = await startMiddlewareServer(middleware, (request, response) => {
    response.writeHead(200, { 'access-control-allow-origin': '*' });
    response.end('ok');
  });
  try {
    const response = await fetch(`${baseUrl}/`, { headers: { origin: 'https://app.example' } });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('access-control-allow-origin'), 'https://app.example');
    assert.equal(response.headers.get('access-control-allow-credentials'), 'true');
  } finally {
    await close(server);
  }
});

test('cookiecage: IPv4-like cookie domains are rejected', () => {
  const middleware = createSecurityMiddleware({ logger: false });
  assert.throws(
    () => middleware.appsec.cookies.serialize('session', 'value', { domain: 'example.123' }),
    (error) => error && error.code === 'ERR_COOKIECAGE_INVALID_DOMAIN'
  );
});

test('jsoncage: undefined per-call options cannot clear configured limits', () => {
  const middleware = createSecurityMiddleware({ logger: false, json: { maxBytes: 8 } });
  assert.throws(
    () => middleware.appsec.json.parse('{"aaa":1}', { maxBytes: undefined }),
    (error) => error && error.code === 'JSONCAGE_MAX_BYTES'
  );
});

test('envcage: placeholder secrets stay rejected through createEnvGuard', () => {
  assert.throws(
    () => createEnvGuard({ API_SECRET: t.secret() }, { source: { API_SECRET: 'yourSecretKeyHere' } }),
    (error) => error && error.code === 'ERR_ENVCAGE_VALIDATION'
      && error.issues.some((issue) => issue.code === 'ERR_ENVCAGE_SECRET')
  );
});

test('logcage: structured cookie text is redacted', () => {
  const middleware = createSecurityMiddleware({
    logger: { logRequests: false, writer: () => {} }
  });
  const redacted = middleware.appsec.log.redact('{"cookie":"session=abc123"}');
  assert.equal(redacted.includes('abc123'), false);
  assert.equal(redacted.includes('[REDACTED]'), true);
});

test('logcage: a secret behind terminal colour codes is redacted', () => {
  const middleware = createSecurityMiddleware({
    logger: { logRequests: false, writer: () => {} }
  });
  const redacted = middleware.appsec.log.redact('\u001b[32mpassword\u001b[0m=\u001b[33mhunter2\u001b[0m');
  assert.equal(redacted.includes('hunter2'), false);
});

test('pathcage: traversal still encoded after the decode cap is rejected', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'appsec-update-'));
  try {
    const guard = createPathGuard(root, { decodeCheck: true });
    let encoded = '%2e%2e%2foutside.txt';
    for (let index = 0; index < 8; index += 1) encoded = encoded.replaceAll('%', '%25');
    assert.throws(
      () => guard.resolve(encoded),
      (error) => error && error.code === 'ERR_PATHCAGE_ENCODED_TRAVERSAL'
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('redirectcage: encoded blockedPaths are canonicalized before matching', () => {
  const middleware = createSecurityMiddleware({
    logger: false,
    redirect: { blockedPaths: ['/%61dmin'], fallback: '/' }
  });
  assert.equal(middleware.appsec.redirect.sanitize('/admin'), '/');
});

test('zipcage: prototype-polluting names are rejected in any letter case', () => {
  const archive = createZipBuffer(
    [{ name: '__Proto__/evil.txt', data: 'bad' }],
    { validate: false }
  );
  const upload = createZipUploadGuard();
  const report = upload.inspect(archive);
  assert.equal(report.safe, false);
  assert.equal(report.findings.some((finding) => finding.code === 'ERR_ZIPCAGE_PROTOTYPE_POLLUTION'), true);
});
