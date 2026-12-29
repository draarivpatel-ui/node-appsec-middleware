import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import http2 from 'node:http2';
import { createSecurityMiddleware, createWebhookMiddleware, fastifyAppsecPlugin } from '../src/index.mjs';
import { WEBHOOK_SECRET, close, githubSignature, startMiddlewareServer } from './test-utils.mjs';

function sendRawRequest({ baseUrl, method = 'POST', path = '/', headers = {}, write }) {
  return new Promise((resolve, reject) => {
    const target = new URL(path, baseUrl);
    let settled = false;
    const req = http.request({
      hostname: target.hostname,
      port: target.port,
      path: `${target.pathname}${target.search}`,
      method,
      headers
    }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        if (settled) return;
        settled = true;
        clearTimeout(guard);
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({
          status: res.statusCode,
          headers: res.headers,
          text,
          json: JSON.parse(text)
        });
      });
    });

    const guard = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.destroy(new Error('test HTTP request timed out'));
      reject(new Error('test HTTP request timed out'));
    }, 5000);

    // Server closing the socket on 408 can race with client writes in stalling tests.
    req.on('error', (error) => {
      if (settled) return;
      if (!req.writableFinished) return;
      settled = true;
      clearTimeout(guard);
      reject(error);
    });

    req.flushHeaders();
    Promise.resolve(write(req)).catch((error) => {
      if (settled) return;
      settled = true;
      clearTimeout(guard);
      req.destroy();
      reject(error);
    });
  });
}

function assertSafeTimeoutResponse(result) {
  assert.equal(result.status, 408);
  assert.match(String(result.headers['content-type'] || ''), /^application\/json/i);
  assert.equal(String(result.headers.connection || '').toLowerCase(), 'close');
  assert.deepEqual(result.json, {
    error: {
      code: 'ERR_APPSEC_BODY_TIMEOUT',
      message: 'request body timeout'
    }
  });
  assert.equal(result.text.includes('127.0.0.1'), false);
  assert.equal(result.text.toLowerCase().includes('socket'), false);
  assert.equal(result.text.toLowerCase().includes('port'), false);
}

test('json: stalling request returns safe 408 JSON without running route', async () => {
  let routeCalled = 0;
  const middleware = createSecurityMiddleware({
    logger: false,
    json: { maxBytes: 1024, readTimeoutMs: 80 }
  });
  const { server, baseUrl } = await startMiddlewareServer(middleware, (request, response) => {
    routeCalled += 1;
    response.end(JSON.stringify({ ok: true, body: request.body }));
  });
  try {
    const result = await sendRawRequest({
      baseUrl,
      headers: {
        'content-type': 'application/json',
        'content-length': '12'
      },
      write: (req) => {
        req.write('{"a":');
      }
    });
    assertSafeTimeoutResponse(result);
    assert.equal(routeCalled, 0);
  } finally {
    server.closeAllConnections?.();
    await close(server);
  }
});

test('json: slow-drip request still hits bounded readTimeoutMs deadline', async () => {
  let routeCalled = 0;
  let dripTimer = null;
  const middleware = createSecurityMiddleware({
    logger: false,
    json: { maxBytes: 1024, readTimeoutMs: 80 }
  });
  const { server, baseUrl } = await startMiddlewareServer(middleware, (request, response) => {
    routeCalled += 1;
    response.end(JSON.stringify({ ok: true }));
  });
  try {
    const result = await sendRawRequest({
      baseUrl,
      headers: {
        'content-type': 'application/json',
        'content-length': '20'
      },
      write: (req) => {
        req.write('{');
        dripTimer = setInterval(() => {
          if (req.destroyed || req.writableEnded) {
            clearInterval(dripTimer);
            dripTimer = null;
            return;
          }
          try {
            req.write(' ');
          } catch (_) {
            clearInterval(dripTimer);
            dripTimer = null;
          }
        }, 25);
      }
    });
    assertSafeTimeoutResponse(result);
    assert.equal(routeCalled, 0);
  } finally {
    if (dripTimer !== null) clearInterval(dripTimer);
    server.closeAllConnections?.();
    await close(server);
  }
});

test('json: request completing before readTimeoutMs succeeds normally', async () => {
  const middleware = createSecurityMiddleware({
    logger: false,
    json: { maxBytes: 1024, readTimeoutMs: 1000 }
  });
  const { server, baseUrl } = await startMiddlewareServer(middleware, (request, response) => {
    response.end(JSON.stringify({ ok: true, body: request.body }));
  });
  try {
    const payload = '{"name":"Ada"}';
    const result = await sendRawRequest({
      baseUrl,
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(payload))
      },
      write: (req) => {
        req.end(payload);
      }
    });
    assert.equal(result.status, 200);
    assert.deepEqual(result.json, { ok: true, body: { name: 'Ada' } });
  } finally {
    server.closeAllConnections?.();
    await close(server);
  }
});

test('webhook: stalling request returns safe 408 JSON without running route', async () => {
  let routeCalled = 0;
  const middleware = createWebhookMiddleware({
    provider: 'github',
    secret: WEBHOOK_SECRET,
    readTimeoutMs: 80
  });
  const { server, baseUrl } = await startMiddlewareServer(middleware, (request, response) => {
    routeCalled += 1;
    response.end(JSON.stringify({ ok: true, provider: request.webhook.provider }));
  });
  try {
    const fullPayload = '{"zen":"stalled"}';
    const result = await sendRawRequest({
      baseUrl,
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(fullPayload)),
        'x-hub-signature-256': githubSignature(fullPayload, WEBHOOK_SECRET)
      },
      write: (req) => {
        req.write('{"zen":');
      }
    });
    assertSafeTimeoutResponse(result);
    assert.equal(routeCalled, 0);
  } finally {
    server.closeAllConnections?.();
    await close(server);
  }
});

test('webhook: signed request completing before readTimeoutMs succeeds normally', async () => {
  const middleware = createWebhookMiddleware({
    provider: 'github',
    secret: WEBHOOK_SECRET,
    readTimeoutMs: 1000
  });
  const { server, baseUrl } = await startMiddlewareServer(middleware, (request, response) => {
    response.end(JSON.stringify({
      ok: true,
      provider: request.webhook.provider,
      raw: request.rawBody.toString('utf8')
    }));
  });
  try {
    const payload = '{"zen":"ok"}';
    const result = await sendRawRequest({
      baseUrl,
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(payload)),
        'x-hub-signature-256': githubSignature(payload, WEBHOOK_SECRET)
      },
      write: (req) => {
        req.end(payload);
      }
    });
    assert.equal(result.status, 200);
    assert.deepEqual(result.json, { ok: true, provider: 'github', raw: payload });
  } finally {
    server.closeAllConnections?.();
    await close(server);
  }
});

test('default behavior without readTimeoutMs allows multi-chunk requests across a pause', async () => {
  const jsonMiddleware = createSecurityMiddleware({ logger: false });
  const webhookMiddleware = createWebhookMiddleware({ provider: 'github', secret: WEBHOOK_SECRET });
  const jsonServer = await startMiddlewareServer(jsonMiddleware, (request, response) => {
    response.end(JSON.stringify({ ok: true, body: request.body }));
  });
  const webhookServer = await startMiddlewareServer(webhookMiddleware, (request, response) => {
    response.end(JSON.stringify({ ok: true, raw: request.rawBody.toString('utf8') }));
  });
  try {
    const jsonPayload = '{"slow":"ok"}';
    const jsonResult = await sendRawRequest({
      baseUrl: jsonServer.baseUrl,
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(jsonPayload))
      },
      write: async (req) => {
        req.write(jsonPayload.slice(0, 8));
        await new Promise((resolve) => setTimeout(resolve, 120));
        req.end(jsonPayload.slice(8));
      }
    });
    assert.equal(jsonResult.status, 200);
    assert.deepEqual(jsonResult.json, { ok: true, body: { slow: 'ok' } });

    const webhookPayload = '{"zen":"slow-ok"}';
    const webhookResult = await sendRawRequest({
      baseUrl: webhookServer.baseUrl,
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(webhookPayload)),
        'x-hub-signature-256': githubSignature(webhookPayload, WEBHOOK_SECRET)
      },
      write: async (req) => {
        req.write(webhookPayload.slice(0, 7));
        await new Promise((resolve) => setTimeout(resolve, 120));
        req.end(webhookPayload.slice(7));
      }
    });
    assert.equal(webhookResult.status, 200);
    assert.deepEqual(webhookResult.json, { ok: true, raw: webhookPayload });
  } finally {
    jsonServer.server.closeAllConnections?.();
    webhookServer.server.closeAllConnections?.();
    await close(jsonServer.server);
    await close(webhookServer.server);
  }
});

test('passErrors forwards ERR_APPSEC_BODY_TIMEOUT with status 408 to next', async () => {
  let forwarded = null;
  const middleware = createSecurityMiddleware({
    logger: false,
    passErrors: true,
    json: { maxBytes: 1024, readTimeoutMs: 60 }
  });
  const server = http.createServer((request, response) => {
    middleware(request, response, (error) => {
      forwarded = error;
      response.statusCode = error?.status || 500;
      response.setHeader('Content-Type', 'application/json; charset=utf-8');
      response.setHeader('Connection', 'close');
      response.end(JSON.stringify({ forwarded: error?.code }));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    const result = await sendRawRequest({
      baseUrl,
      headers: {
        'content-type': 'application/json',
        'content-length': '12'
      },
      write: (req) => {
        req.write('{"a":');
      }
    });
    assert.equal(result.status, 408);
    assert.equal(forwarded?.code, 'ERR_APPSEC_BODY_TIMEOUT');
    assert.equal(forwarded?.status, 408);
    assert.deepEqual(result.json, { forwarded: 'ERR_APPSEC_BODY_TIMEOUT' });
  } finally {
    server.closeAllConnections?.();
    await close(server);
  }
});

test('an HTTP/2 client that leaves during the upload does not stop the server', async () => {
  const middleware = createSecurityMiddleware({ logger: false, csrf: false, json: { readTimeoutMs: 5000 } });
  let finished;
  const handled = new Promise((resolve) => {
    finished = resolve;
  });
  const server = http2.createServer((request, response) => {
    middleware(request, response, () => response.end('ok')).then(() => finished('answered'), finished);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const client = http2.connect(`http://127.0.0.1:${server.address().port}`);
  client.on('error', () => {});
  try {
    const upload = client.request({ ':method': 'POST', ':path': '/', 'content-type': 'application/json' });
    upload.on('error', () => {});
    upload.write('{"a":');
    setTimeout(() => client.destroy(), 100);
    assert.equal(await handled, 'answered');
  } finally {
    client.destroy();
    await close(server);
  }
});

test("an app's own 408 keeps its message and the connection", async () => {
  const middleware = createSecurityMiddleware({ logger: false, csrf: false });
  const { server, baseUrl } = await startMiddlewareServer(middleware, () => {
    throw Object.assign(new Error('app is slow'), { status: 408 });
  });
  try {
    const result = await sendRawRequest({
      baseUrl,
      headers: { 'content-type': 'application/json', connection: 'keep-alive' },
      write: (req) => req.end('{}')
    });
    assert.equal(result.status, 408);
    assert.equal(result.json.error.message, 'request rejected');
    assert.notEqual(result.headers.connection, 'close');
  } finally {
    server.closeAllConnections?.();
    await close(server);
  }
});

for (const [name, json, code] of [
  ['without readTimeoutMs a client that leaves is still reported as ECONNRESET', {}, 'ECONNRESET'],
  ['with readTimeoutMs a client that leaves is reported as an aborted body', { readTimeoutMs: 5000 }, 'ERR_APPSEC_BODY_ABORTED']
]) {
  test(name, async () => {
    const middleware = createSecurityMiddleware({ logger: false, csrf: false, passErrors: true, json });
    let report;
    const reported = new Promise((resolve) => {
      report = resolve;
    });
    const server = http.createServer((request, response) => {
      middleware(request, response, (error) => report(error));
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const upload = http.request({
      host: '127.0.0.1',
      port: server.address().port,
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': 100 }
    });
    upload.on('error', () => {});
    try {
      upload.write('{"a":');
      setTimeout(() => upload.destroy(), 100);
      assert.equal((await reported)?.code, code);
    } finally {
      upload.destroy();
      await close(server);
    }
  });
}

test('Fastify refuses json.readTimeoutMs', () => {
  const fastify = { addHook() {}, addContentTypeParser() {}, removeContentTypeParser() {} };
  let failure;
  fastifyAppsecPlugin(fastify, { logger: false, json: { readTimeoutMs: 1000 } }, (error) => {
    failure = error;
  });
  assert.equal(failure?.code, 'ERR_APPSEC_INVALID_OPTIONS');
});

test('readTimeoutMs option validation rejects invalid values and misspelled keys', () => {
  for (const invalid of [0, -1, 1.5, '100', null, Number.NaN, Number.POSITIVE_INFINITY, 2147483648]) {
    assert.throws(
      () => createSecurityMiddleware({ logger: false, json: { readTimeoutMs: invalid } }),
      { code: 'ERR_APPSEC_INVALID_OPTIONS', message: /readTimeoutMs must be a positive integer/ },
      `json should reject ${String(invalid)}`
    );
    assert.throws(
      () => createWebhookMiddleware({ provider: 'github', secret: WEBHOOK_SECRET, readTimeoutMs: invalid }),
      { code: 'ERR_APPSEC_INVALID_OPTIONS', message: /readTimeoutMs must be a positive integer/ },
      `webhook should reject ${String(invalid)}`
    );
  }
  assert.throws(
    () => createSecurityMiddleware({ logger: false, json: { readTimeout: 100 } }),
    /unknown/i
  );
});
