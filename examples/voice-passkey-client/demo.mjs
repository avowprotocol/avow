/**
 * Simple usage example for @avowprotocol/sdk VoicePasskeyClient (Node.js).
 *
 * Set VOICE_PASSKEY_BASE_URL (and optionally VOICE_PASSKEY_API_KEY) to run against
 * your own server/staging URL. If unset, this script spins up a local in-memory mock
 * server on 127.0.0.1 so you can try the full flow offline.
 *
 *   node examples/voice-passkey-client/demo.mjs
 */
import http from 'node:http';
import { VoicePasskeyClient, computeAssurance } from '../../packages/sdk/dist/index.js';

async function startLocalMock() {
  const enrolled = new Set();
  let seq = 0;
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      const send = (code, obj) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (req.method === 'GET' && url.pathname.endsWith('/status')) {
        const key = `${url.searchParams.get('client_id')}|${url.searchParams.get('caller_ref')}`;
        return send(200, { ok: true, enrolled: enrolled.has(key), locked: false, failed_attempts: 0 });
      }
      const key = `${body.client_id}|${body.caller_ref}`;
      if (url.pathname.endsWith('/enrol')) {
        enrolled.add(key);
        return send(200, { ok: true, enrolled: true, status: 'enrolled' });
      }
      if (url.pathname.endsWith('/revoke')) {
        const existed = enrolled.delete(key);
        return send(200, { ok: true, revoked: existed });
      }
      if (url.pathname.endsWith('/verify')) {
        if (!enrolled.has(key)) return send(200, { ok: false, match: false, code: 'not_enrolled', message: 'Not enrolled' });
        seq += 1;
        const amr = body.amr ?? ['voice'];
        return send(200, {
          ok: true,
          match: true,
          score: 0.94,
          proof: {
            amr,
            assurance: computeAssurance(amr),
            auth_ref: `vp-example-${String(seq).padStart(4, '0')}`,
            auth_at: Math.floor(Date.now() / 1000),
          },
        });
      }
      return send(404, { ok: false, code: 'not_found' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return { server, url: `http://127.0.0.1:${port}` };
}

let baseUrl = (process.env.VOICE_PASSKEY_BASE_URL ?? '').trim();
let mock = null;
if (!baseUrl) {
  mock = await startLocalMock();
  baseUrl = mock.url;
  console.log(`(VOICE_PASSKEY_BASE_URL not set — using local mock server at ${baseUrl})`);
}

try {
  const client = new VoicePasskeyClient({
    baseUrl,
    ...(process.env.VOICE_PASSKEY_API_KEY ? { apiKey: process.env.VOICE_PASSKEY_API_KEY } : {}),
  });
  const cid = 'clinic-demo';
  const caller = '+15550100';

  console.log('1. Status (before enrol):', await client.status({ clientId: cid, callerRef: caller }));
  console.log('2. Enrol:                ', await client.enrol({ clientId: cid, callerRef: caller }));
  const vr = await client.verify({
    clientId: cid,
    callerRef: caller,
    amr: ['voice', 'passcode'],
    requiredAmr: ['voice', 'passcode'],
    minAssurance: 'high',
  });
  console.log('3. Verify (MFA proof):   ', vr.proof ?? vr);
  console.log('4. Revoke:               ', await client.revoke({ clientId: cid, callerRef: caller }));
  console.log('5. Status (after revoke):', await client.status({ clientId: cid, callerRef: caller }));
} finally {
  if (mock) await new Promise((r) => mock.server.close(r));
}
