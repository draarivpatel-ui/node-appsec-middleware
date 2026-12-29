# node-appsec-middleware

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/node-appsec-middleware/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/node-appsec-middleware)

This is security middleware for Node.js, Express, Fastify and Koa. One call adds safe response headers and checks cookies, JSON bodies, redirects, CORS and CSRF tokens before your code runs.

It joins thirteen small security packages that have no dependencies of their own. It does not install Express, Fastify or Koa.

## Install

```sh
npm install --allow-git=root github:draarivpatel-ui/node-appsec-middleware
```

The package is not on npm yet, so `npm install node-appsec-middleware` does not work. npm 12 and newer need `--allow-git=root` to install a package from GitHub. Add the line `allow-git=root` to your project's `.npmrc` so later `npm install` and `npm ci` runs work too. Node.js 18 or newer is required. It works with `import`, `require` and TypeScript. TypeScript projects need `skipLibCheck: true`. TypeScript projects using `module: node16` can use either entry point.

## Quick start

Save this as `server.mjs` and run `node server.mjs`.

```js
import http from 'node:http';
import { createSecurityMiddleware } from 'node-appsec-middleware';

const security = createSecurityMiddleware({ logger: false });

http.createServer((req, res) => {
  security(req, res, () => {
    if (req.url.startsWith('/go')) {
      res.safeRedirect(new URL(req.url, 'http://localhost').searchParams.get('to'));
      return;
    }
    res.end(JSON.stringify({ body: req.body }));
  });
}).listen(3000);
```

Then, in another terminal:

```console
$ curl -s localhost:3000/ -H 'content-type: application/json' -d '{"name":"Ada"}'
{"body":{"name":"Ada"}}

$ curl -s localhost:3000/ -H 'content-type: application/json' -d '{"__proto__":{"admin":true}}'
{"error":{"code":"JSONCAGE_PROTOTYPE_KEY","message":"request rejected"}}

$ curl -s -i 'localhost:3000/go?to=https://evil.example/' | grep -iE "^HTTP|^location"
HTTP/1.1 302 Found
Location: /
```

## Limits

- CSRF checks are off until you give `csrf.secrets`. Once on, they cover every POST, PUT, PATCH and DELETE that passes through the middleware, webhooks and token APIs included. See [Webhook verification](#webhook-verification). The Origin header is compared only when you also set `csrf.origin`.
- `validateUrl` and `assertSafeUrl` look only at the address text. They do not look up the name, so a public name that points at a private address passes. Use `safeFetch` for requests, and keep a network rule for addresses that must never be reached. Single-label names such as `https://intranet/` are refused unless `urlGuard.allowSingleLabelHostnames` is true or the exact name is in `hostPolicy.allow`. In `safeFetch`, `denyCidrs` and `allowCidrs` apply both to literal addresses and DNS answers.
- Only JSON bodies are read. Form and file uploads need another parser, and with Fastify the CSRF token must be in the header.
- A JSON request with an empty body is refused with 400.
- Body read timeouts are off by default so existing slow-upload behavior is unchanged. Set `json.readTimeoutMs` or webhook `readTimeoutMs` (in milliseconds) to reject stalled body reads with a safe `408` JSON error (`ERR_APPSEC_BODY_TIMEOUT`). Fastify refuses `json.readTimeoutMs` because Fastify owns body streaming; configure Fastify or Node server timeouts instead.
- Every request is logged to stdout as one JSON line. Set `logger: false` to stop that, or pass `logger.writer`.
- Repeated webhook deliveries are refused only when you pass a `replayStore`. `MemoryReplayStore` keeps at most 10000 deliveries, in memory, in one process. It keeps each one for `ttlSeconds` (10 minutes by default), or longer for a timestamp-bearing provider when the signed acceptance window ends later. GitHub signs no time, so the same delivery sent after the ttl is accepted again. Set `ttlSeconds` and `maxEntries` for a longer window, or pass a shared store.

## Security controls

| Control | Powered by | What it blocks or reduces |
| --- | --- | --- |
| Response headers | `headersafe` | MIME confusion, clickjacking, unsafe referrer leakage, weak CSP defaults |
| CORS | `corscage` | origin reflection, wildcard credential mistakes, unsafe preflights |
| Cookies | `cookiecage` | CRLF injection, cookie tossing duplicates, weak cookie attributes |
| Redirects | `redirectcage` | open redirects, protocol relative redirects, dangerous schemes |
| JSON bodies | `jsoncage` | oversized bodies, duplicate keys, prototype pollution, deep objects |
| CSRF | `@aarivbuildz/csrfshield` | missing or mismatched cross-site request tokens |
| SSRF URL validation | `@aarivbuildz/urlguard` | loopback, private network, metadata IP, unapproved single-label names, and scheme abuse |
| Logging | `logcage` | secret leakage and CRLF log forging |
| Paths | `pathcage` | traversal outside an approved root |
| ZIP uploads | `zipcage` | zip slip, archive bombs, path tricks |
| Environment config | `envcage` | invalid config and accidental secret exposure |
| JWT authentication | `@aarivbuildz/jwtguard` | forged tokens, algorithm confusion, missing claims |
| Webhooks | `@aarivbuildz/hookverify` | forged provider signatures, and replayed deliveries while a `replayStore` remembers them |

## Native Node.js http

```js
import http from 'node:http';
import { createSecurityMiddleware } from 'node-appsec-middleware';

const security = createSecurityMiddleware({
  cors: { allowedOrigins: ['https://app.example.com'] },
  redirect: { allowedOrigins: ['https://app.example.com'] },
  json: { maxBytes: 64 * 1024 },
  csrf: { secrets: ['replace-this-csrf-secret-with-32-plus-random-bytes'] },
  urlGuard: { allowedSchemes: ['https:'], dns: true }
});

const server = http.createServer((req, res) => {
  security(req, res, () => {
    if (req.method === 'POST' && req.url === '/api/echo') {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ body: req.body }));
      return;
    }
    if (req.url?.startsWith('/go?')) {
      const target = new URL(req.url, 'http://localhost').searchParams.get('to');
      res.safeRedirect(target);
      return;
    }
    res.end(JSON.stringify({ ok: true, csrfToken: req.csrfToken }));
  });
});

server.listen(3000);
```

## Express

```js
import express from 'express';
import { createSecurityMiddleware } from 'node-appsec-middleware';

const app = express();

app.use(createSecurityMiddleware({
  cors: {
    allowedOrigins: ['https://app.example.com'],
    credentials: true
  },
  redirect: {
    allowedOrigins: ['https://app.example.com'],
    fallback: '/'
  },
  json: {
    maxBytes: 64 * 1024,
    rejectUnsafeIntegers: true
  },
  csrf: {
    secrets: ['replace-this-csrf-secret-with-32-plus-random-bytes']
  },
  urlGuard: {
    allowedSchemes: ['https:'],
    dns: true
  }
}));

app.post('/api/echo', (req, res) => {
  res.json({ body: req.body });
});

app.get('/go', (req, res) => {
  res.safeRedirect(req.query.to);
});

app.listen(3000);
```

Do not also register `express.json()` for routes this middleware protects. `jsoncage` consumes the request stream once and applies strict limits before parsing.

## Fastify

```js
import Fastify from 'fastify';
import { fastifyAppsecPlugin } from 'node-appsec-middleware';

const fastify = Fastify();

await fastify.register(fastifyAppsecPlugin, {
  cors: {
    allowedOrigins: ['https://app.example.com'],
    credentials: true
  },
  redirect: {
    allowedOrigins: ['https://app.example.com'],
    fallback: '/'
  },
  json: {
    maxBytes: 64 * 1024
  },
  csrf: {
    secrets: ['replace-this-csrf-secret-with-32-plus-random-bytes']
  },
  urlGuard: {
    allowedSchemes: ['https:'],
    dns: true
  }
});

fastify.post('/api/echo', async (request) => ({ body: request.body }));

fastify.get('/go', async (request, reply) => {
  reply.safeRedirect(new URL(request.raw.url, 'http://localhost').searchParams.get('to'));
});

await fastify.listen({ port: 3000 });
```

The plugin installs a strict `application/json` parser and, unless `json.allowJsonSuffix` is `false`, the same strict parser for `application/*+json` media types such as `application/problem+json`. Exact-match Fastify parsers registered for a specific suffix type still take precedence over the suffix parser. Fastify owns body parsing, while the plugin still applies headers, CORS, cookies, redirects, CSRF, URL validation, and redacted logging through `request.raw` and `reply.raw`.

## Koa

```js
import Koa from 'koa';
import { createKoaSecurityMiddleware } from 'node-appsec-middleware';

const app = new Koa();

app.use(createKoaSecurityMiddleware({
  cors: {
    allowedOrigins: ['https://app.example.com'],
    credentials: true
  },
  redirect: {
    allowedOrigins: ['https://app.example.com'],
    fallback: '/'
  },
  json: {
    maxBytes: 64 * 1024
  },
  csrf: {
    secrets: ['replace-this-csrf-secret-with-32-plus-random-bytes']
  },
  urlGuard: {
    allowedSchemes: ['https:'],
    dns: true
  }
}));

app.use((ctx) => {
  if (ctx.method === 'POST' && ctx.path === '/api/echo') {
    ctx.body = { body: ctx.req.body };
    return;
  }
  if (ctx.path === '/go') {
    ctx.safeRedirect(ctx.query.to);
    return;
  }
  ctx.body = { ok: true };
});

app.listen(3000);
```

Koa response helpers are exposed as `ctx.secureCookie`, `ctx.signSecureCookie`, and `ctx.safeRedirect`. The immutable security context is available at `ctx.state.appsec`.

## Shared middleware behavior

`createSecurityMiddleware(options)` returns an async `(req, res, next)` middleware. In normal mode it sends small JSON error responses. Set `passErrors: true` or provide `onError(error, req, res, next)` to integrate with a framework error pipeline.

If your own code throws or returns a rejected promise to the middleware, the answer is a plain 500. Express handles such errors itself.

Every feature can be disabled with `false` or `{ enabled: false }`. A misspelled setting throws an error when the middleware is created. Webhook settings are the exception, because providers can have settings of their own.

Request additions:

- `req.appsec`: immutable shared security context
- `req.body`: parsed bounded JSON for JSON requests
- `req.secureCookies`: validated inbound cookies when cookie parsing is enabled
- `req.csrfToken`: token issued or validated for cookie based browser flows. Your page sends it back in the `x-csrf-token` header

Response helpers:

- `res.secureCookie(name, value, options)`
- `res.signSecureCookie(name, value, options)`
- `res.safeRedirect(target, statusCode)`

`req.appsec` exposes immutable references to the underlying guards, including `validateUrl`, `assertSafeUrl`, and `safeFetch` when `urlGuard` is enabled.

## Standalone helpers

### Path guard

```js
import { createPathGuard } from 'node-appsec-middleware';

const paths = createPathGuard('/srv/uploads');
const safePath = paths.resolve(userControlledName);
```

### Environment guard

```js
import { t } from 'envcage';
import { createEnvGuard } from 'node-appsec-middleware';

const env = createEnvGuard({
  PORT: t.port(),
  API_SECRET: t.secret({ minLength: 16 })
});

console.log(env.config.PORT);
console.log(env.snapshot);
```

### ZIP upload guard

```js
import { createZipUploadGuard } from 'node-appsec-middleware';

const zip = createZipUploadGuard({ maxEntries: 100 });
const report = zip.assertSafe(uploadedZipBytes);
const result = await zip.extract(uploadedZipBytes, '/srv/extract-here');
```

### JWT authentication

```js
import { createJwtAuthMiddleware } from 'node-appsec-middleware';

const requireJwt = createJwtAuthMiddleware({
  secret: process.env.JWT_SECRET,
  algorithms: ['HS256'],
  issuer: 'https://issuer.example.com',
  audience: 'api'
});

app.use('/api/private', requireJwt);
```

Verified claims are attached to `req.auth` by default.

### Webhook verification

```js
import { createWebhookMiddleware, MemoryReplayStore } from 'node-appsec-middleware';

const githubWebhook = createWebhookMiddleware({
  provider: 'github',
  secret: process.env.GITHUB_WEBHOOK_SECRET,
  replayStore: new MemoryReplayStore()
});

app.post('/webhooks/github', githubWebhook, (req, res) => {
  console.log(req.webhook.provider, req.headers['x-github-event']);
  res.json({ ok: true });
});
```

With the `replayStore`, a delivery with the same signature is refused while the store retains it, including one you send again from the GitHub page. GitHub deliveries use the store ttl because GitHub signs no time. Timestamped providers can be retained longer when their acceptance window ends after the ttl. The middleware stores the exact signed bytes on `req.rawBody`. Never parse the body before verification.

GitHub cannot send your CSRF token. If you use `csrf`, add the webhook route before the shared middleware, or every delivery is refused with 403:

```js
app.post('/webhooks/github', githubWebhook, handleDelivery);
app.use(createSecurityMiddleware({ csrf: { secrets: [process.env.CSRF_SECRET] } }));
```

The same goes for an API that uses JWTs instead of cookies.

## Secure defaults are not universal defaults

This package is conservative by design. Before production use, configure your real origins, redirect targets, secret rotation policy, accepted webhook providers, JWT algorithms, issuer, audience, and outbound URL policy. `safeFetch` looks names up with the Node.js resolver unless you set `urlGuard.dns` to `false` or to a resolver of your own.

## Tests and verification

```sh
npm ci
npm run verify
```

The test suite starts real `node:http` servers and a real Fastify app, and sends attack payloads covering reflected CORS origins, open redirects, CRLF cookie injection, duplicate cookie tossing, prototype pollution, duplicate JSON keys, oversized bodies, forged JWT signatures, forged webhook signatures, replay rotation, CSRF mismatch, SSRF loopback targets, denied DNS answers, zip slip paths, encoded path traversal, and CRLF log forging.

## License

MIT. See [LICENSE](LICENSE).
