// Northstar Bank (demo) web server. node:http only. Synthetic data, simulated passkeys.
//   PORT (default 5266)  HOST (default 127.0.0.1)  BASE_PATH (default "/", e.g. "/bank-demo/")
//   TRUST_PROXY=1 only behind a proxy that sets X-Real-IP (per-visitor rate limit)
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createBank } from './bank.mjs';

const PORT = Number(process.env.PORT ?? 5266);
const HOST = process.env.HOST ?? '127.0.0.1';
let BASE = process.env.BASE_PATH ?? '/';
if (!BASE.startsWith('/')) BASE = `/${BASE}`;
if (!BASE.endsWith('/')) BASE = `${BASE}/`;
const PUBLIC = fileURLToPath(new URL('./public/', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };
const MAX_BODY = 10 * 1024;
const PER_MIN = 120;

const bank = await createBank();
const hits = new Map();

function limited(ip) {
  const now = Date.now();
  const list = (hits.get(ip) ?? []).filter((t) => t > now - 60000);
  list.push(now);
  hits.set(ip, list);
  if (hits.size > 5000) hits.clear();
  return list.length > PER_MIN;
}

function send(res, status, body, type = 'application/json; charset=utf-8') {
  const data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body, null, 2);
  res.writeHead(status, {
    'content-type': type,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
  });
  res.end(data);
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw Object.assign(new Error('body too large'), { status: 413 });
    chunks.push(c);
  }
  if (!size) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw Object.assign(new Error('body is not JSON'), { status: 400 });
  }
}

async function api(method, path, req) {
  if (method === 'GET' && path === 'api/state') return bank.state();
  if (method === 'GET' && path === 'api/receipts') return { receipts: bank.receipts() };
  if (method === 'GET' && path === 'api/receipts/verify') return bank.verifyReceipts();
  if (method === 'GET' && path === '.well-known/avow/jwks.json') return bank.jwks();
  if (method === 'GET' && path === '.well-known/avow/revoked.json') return bank.revokedJson();
  if (method !== 'POST') return null;
  if (path === 'api/reset') { await bank.reset(); return { ok: true }; }
  if (path === 'api/payments') return bank.makePayment(await readJson(req));
  if (path === 'api/attacks/run-all') {
    const results = await bank.runAll();
    return { asExpected: results.every((r) => r.asExpected), results };
  }
  let m = path.match(/^api\/payments\/(P\d{3})\/approve$/);
  if (m) return bank.approvePayment(m[1], (await readJson(req)).who);
  m = path.match(/^api\/payments\/(P\d{3})\/execute$/);
  if (m) return bank.executePayment(m[1]);
  m = path.match(/^api\/attacks\/([a-z-]{1,40})$/);
  if (m) return bank.runScenario(m[1]);
  return null;
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://localhost');
    let p = url.pathname;
    if (p === BASE.slice(0, -1) && BASE !== '/') return res.writeHead(301, { location: BASE }).end();
    if (!p.startsWith(BASE)) return send(res, 404, { error: 'not found' });
    p = p.slice(BASE.length);
    // Behind nginx (TRUST_PROXY=1) the client address is in X-Real-IP, which nginx sets itself.
    const ip = (process.env.TRUST_PROXY === '1' && typeof req.headers['x-real-ip'] === 'string' && req.headers['x-real-ip']) || req.socket.remoteAddress || '?';
    if (limited(ip)) return send(res, 429, { error: 'too many requests, wait a minute' });

    if (p.startsWith('api/') || p.startsWith('.well-known/')) {
      const out = await api(req.method ?? 'GET', p, req);
      return out === null ? send(res, 404, { error: 'not found' }) : send(res, 200, out);
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'method not allowed' });
    const file = p === '' ? 'index.html' : p;
    if (!/^[a-z0-9-]+\.(html|js|css|svg)$/.test(file)) return send(res, 404, 'not found', 'text/plain');
    const data = await readFile(join(PUBLIC, file)).catch(() => null);
    return data ? send(res, 200, data, TYPES[extname(file)]) : send(res, 404, 'not found', 'text/plain');
  } catch (err) {
    const status = err?.status ?? 500;
    if (status === 500) console.error(err);
    return send(res, status, { error: status === 500 ? 'internal error' : err.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Northstar Bank (demo) on http://${HOST}:${PORT}${BASE}  (synthetic data, simulated passkeys)`);
});
