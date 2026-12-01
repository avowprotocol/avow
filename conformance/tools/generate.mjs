#!/usr/bin/env node
// Regenerates the Avow Core 0.1 conformance vectors from the fixed TEST ONLY keys.
// Usage (from the repo root, after `npm run build`):  node conformance/tools/generate.mjs
//
// Ed25519 signatures are deterministic and every iat/jti/nonce below is fixed,
// so running this again produces byte-identical files.
import { mkdir, readFile, writeFile, access } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CompactSign, importJWK } from 'jose';
import * as avow from '../../packages/sdk/dist/index.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const keysDir = join(root, 'keys');
const vectorsDir = join(root, 'vectors');

// 2026-12-01 08:30 UTC = 14:00 in Asia/Kolkata (inside the 09:00-21:00 grant hours).
const NOW = 1796113800;
// 23:00 in Asia/Kolkata (outside the grant hours).
const NIGHT = NOW + 9 * 3600;
const DAY = 86400;

const ID = {
  operator: 'avow:voiceops.example:org:voiceops',
  principal: 'avow:clinic.example:org:clinic',
  mira: 'avow:voiceops.example:agent:mira',
  scheduler: 'avow:voiceops.example:agent:scheduler',
  rogue: 'avow:rogue.example:org:rogue',
  frontdesk: 'avow:hospital.example:agent:frontdesk',
};

// Which Avow ID each test key signs for, and where its public key is published.
const KEYS = {
  operator: { iss: ID.operator, publish: 'voiceops.example' },
  principal: { iss: ID.principal, publish: 'clinic.example' },
  rogue: { iss: ID.rogue, publish: 'rogue.example' },
  mira: { iss: ID.mira, publish: null }, // listed in Mira's card only
  scheduler: { iss: ID.scheduler, publish: null }, // listed in Scheduler's card only
  attacker: { iss: ID.mira, publish: null }, // never published anywhere
};

const exists = (p) => access(p).then(() => true, () => false);
const writeJson = (p, v) => writeFile(p, JSON.stringify(v, null, 2) + '\n');
const TEST_ONLY = 'TEST ONLY. This key is public and must never be used for anything real.';

async function loadKeys() {
  await mkdir(join(keysDir, 'jwks'), { recursive: true });
  const out = {};
  for (const [name, meta] of Object.entries(KEYS)) {
    const file = join(keysDir, `${name}.private.jwk.json`);
    if (!(await exists(file))) {
      const { privateJwk } = await avow.generateKeyPair();
      await writeJson(file, { _comment: TEST_ONLY, ...privateJwk });
    }
    const { _comment, ...privateJwk } = JSON.parse(await readFile(file, 'utf8'));
    const publicJwk = avow.publicJwkOf(privateJwk);
    await writeJson(join(keysDir, `${name}.public.jwk.json`), { _comment: TEST_ONLY, ...publicJwk });
    out[name] = { privateJwk, publicJwk, kid: privateJwk.kid, iss: meta.iss, publish: meta.publish };
  }
  const domains = {};
  for (const k of Object.values(out)) if (k.publish) (domains[k.publish] ??= []).push(k.publicJwk);
  for (const [domain, keys] of Object.entries(domains)) await writeJson(join(keysDir, 'jwks', `${domain}.json`), { keys });
  return out;
}

const K = await loadKeys();
const signer = (name, iss = K[name].iss) => ({ privateJwk: K[name].privateJwk, kid: K[name].kid, iss });
const sign = (typ, payload, s) => avow.signObject(avow.TYP[typ], { v: 'avow/0.1', ...payload }, s);

/** Signs arbitrary header/payload bytes, bypassing all SDK checks (for invalid vectors). */
async function rawSign(header, payload, keyName) {
  const key = await importJWK(K[keyName].privateJwk, 'EdDSA');
  const bytes = typeof payload === 'string' ? payload : JSON.stringify(payload);
  return new CompactSign(new TextEncoder().encode(bytes)).setProtectedHeader(header).sign(key);
}
const hdr = (typ, name, extra = {}) => ({ alg: 'EdDSA', typ: avow.TYP[typ], kid: K[name].kid, iss: K[name].iss, ...extra });
const tamperPayload = (jws, mutate) => {
  const [h, p, s] = jws.split('.');
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  mutate(payload);
  return `${h}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${s}`;
};

// ---------------------------------------------------------------- cards
const cardBase = async (sub, name, keyName, extra = {}) => ({
  iss: ID.operator,
  sub,
  iat: NOW - 30 * DAY,
  exp: NOW + 365 * DAY,
  jti: `card-${name.toLowerCase()}-v1`,
  kind: 'agent',
  name,
  operator: { id: ID.operator, name: 'VoiceOps', domain: 'voiceops.example' },
  principal: { id: ID.principal, name: 'Example Clinic', domain: 'clinic.example' },
  ai: true,
  version: '1',
  instructions_hash: await avow.hash(`${name} system prompt v1`),
  channels: [
    { type: 'voice', numbers: ['+918000000001'] },
    { type: 'whatsapp', numbers: ['+918000000002'] },
    { type: 'https', endpoints: ['https://api.voiceops.example/agents/' + name.toLowerCase()] },
  ],
  purposes: ['sales_followup', 'appointment', 'support'],
  max_scopes: ['message.send', 'booking.*', 'callback.schedule', 'agent.delegate'],
  keys: { keys: [K[keyName].publicJwk] },
  display: `${name} is an AI assistant run by VoiceOps for Example Clinic.`,
  ...extra,
});
const miraCard = await sign('card', await cardBase(ID.mira, 'Mira', 'mira'), signer('operator'));
const schedulerCard = await sign('card', await cardBase(ID.scheduler, 'Scheduler', 'scheduler'), signer('operator'));

// ---------------------------------------------------------------- grants
const rootGrantPayload = {
  iss: ID.principal,
  sub: ID.mira,
  iat: NOW - DAY,
  exp: NOW + 30 * DAY,
  jti: 'grant-root-1',
  scopes: ['message.send', 'booking.*', 'callback.schedule', 'agent.delegate'],
  limits: {
    purposes: ['sales_followup', 'appointment'],
    channels: ['voice', 'whatsapp', 'https'],
    hours: { tz: 'Asia/Kolkata', from: '09:00', to: '21:00' },
    countries: ['IN'],
    max_amount: { value: 0, currency: 'INR' },
    max_contacts_per_day: 2000,
    counterparties: null,
  },
  confirm: ['booking.create'],
  parent: null,
  display: 'Example Clinic allows Mira to call and message people who asked about its plans, 9 am-9 pm India time.',
};
const rootGrant = await sign('grant', rootGrantPayload, signer('principal'));
const rootHash = await avow.hash(rootGrant);

const childGrantPayload = {
  iss: ID.mira,
  sub: ID.scheduler,
  iat: NOW - 3600,
  exp: NOW + 7 * DAY,
  jti: 'grant-child-1',
  scopes: ['booking.request', 'booking.create'],
  limits: { purposes: ['appointment'], channels: ['https'], hours: { tz: 'Asia/Kolkata', from: '10:00', to: '18:00' } },
  confirm: ['booking.create'],
  parent: rootHash,
  display: 'Mira lets Scheduler request bookings for appointments, 10 am-6 pm India time.',
};
const childGrant = await sign('grant', childGrantPayload, signer('mira'));
const child = (over, jti) => sign('grant', { ...childGrantPayload, jti, ...over }, signer('mira'));

// ---------------------------------------------------------------- intents and envelopes
const frontdesk = { type: 'avow', value: ID.frontdesk };
const intentPayload = (over = {}) => ({
  iss: ID.mira,
  iat: NOW - 60,
  exp: NOW + 3540,
  jti: 'intent-1',
  to: frontdesk,
  purpose: 'appointment',
  purpose_text: 'Book a follow-up appointment for a patient who asked for one.',
  on_behalf_of: ID.principal,
  basis: 'request',
  basis_ref: 'web-form:2026-11-30T12:41:00Z',
  channel: 'https',
  ref: 'lead-1001',
  grant: rootHash,
  display: "Example Clinic's AI assistant Mira is requesting a follow-up appointment.",
  ...over,
});
const intent = (over, s = signer('mira')) => sign('intent', intentPayload(over), s);
const BODY = '{"slot":"2026-12-02T10:30:00+05:30","patient_ref":"p-7781"}';
const envelope = (opts, s = signer('mira')) =>
  avow.createEnvelope(
    {
      to: frontdesk,
      action: 'booking.request',
      body: BODY,
      iat: NOW - 10,
      nonce: `nonce-${opts.jti}`,
      ...opts,
    },
    s,
  );

const intent1 = await intent({});
const env1 = await envelope({ jti: 'env-1', intent: intent1, grant: rootGrant });

// ================================================================ verify.json
const receipt1 = await avow.createReceipt(
  { iat: NOW, jti: 'receipt-1', envelope: env1, intent: intent1, grant: rootGrant, action: 'booking.request', outcome: 'done', display: 'Requested a follow-up appointment.' },
  signer('mira'),
);

const verifyVectors = [
  { id: 'card-valid', description: 'A valid Agent Card signed by the operator key.', jws: miraCard, expect: { valid: true } },
  { id: 'intent-valid', description: 'A valid Intent signed by the agent key listed in its card.', jws: intent1, expect: { valid: true } },
  { id: 'grant-valid', description: 'A valid root Grant signed by the principal.', jws: rootGrant, expect: { valid: true } },
  { id: 'envelope-valid', description: 'A valid Envelope.', jws: env1, expect: { valid: true } },
  { id: 'receipt-valid', description: 'A valid Receipt (seq 1, no prev).', jws: receipt1, expect: { valid: true } },
  {
    id: 'expect-typ-mismatch',
    description: 'An Intent presented where a Grant is expected.',
    jws: intent1, expect_typ: 'avow-grant+jwt',
    expect: { valid: false, error: 'bad_typ' },
  },
  { id: 'malformed-two-parts', description: 'Not a compact JWS.', jws: 'eyJhbGciOiJFZERTQSJ9.e30', expect: { valid: false, error: 'malformed' } },
  {
    id: 'alg-hs256',
    description: 'alg is not EdDSA.',
    jws: await rawSign({ ...hdr('grant', 'principal'), alg: 'EdDSA' }, { ...rootGrantPayload, jti: 'alg-test' }, 'principal').then((j) => {
      const [, p, s] = j.split('.');
      return `${Buffer.from(JSON.stringify({ ...hdr('grant', 'principal'), alg: 'HS256' })).toString('base64url')}.${p}.${s}`;
    }),
    expect: { valid: false, error: 'bad_alg' },
  },
  {
    id: 'typ-jwt',
    description: 'typ is a generic JWT, not an Avow type.',
    jws: await rawSign(hdr('grant', 'principal', { typ: 'JWT' }), rootGrantPayload, 'principal'),
    expect: { valid: false, error: 'bad_typ' },
  },
  {
    id: 'missing-kid',
    description: 'The header has no kid.',
    jws: await rawSign({ alg: 'EdDSA', typ: avow.TYP.grant, iss: ID.principal }, rootGrantPayload, 'principal'),
    expect: { valid: false, error: 'missing_kid' },
  },
  {
    id: 'unknown-kid',
    description: 'The kid is not in the signer\'s JWK set.',
    jws: await rawSign(hdr('grant', 'principal', { kid: 'not-a-published-kid' }), rootGrantPayload, 'principal'),
    expect: { valid: false, error: 'unknown_key' },
  },
  {
    id: 'forged-signature',
    description: 'Signed by an unpublished key while claiming the agent\'s kid.',
    jws: await rawSign(hdr('intent', 'mira'), intentPayload({ v: 'avow/0.1', jti: 'forged' }), 'attacker'),
   
    expect: { valid: false, error: 'bad_signature' },
  },
  {
    id: 'tampered-payload',
    description: 'A valid grant whose payload was edited after signing (scope added).',
    jws: tamperPayload(rootGrant, (p) => p.scopes.push('payment.initiate')),
    expect: { valid: false, error: 'bad_signature' },
  },
  {
    id: 'iss-header-payload-mismatch',
    description: 'Header iss and payload iss differ.',
    jws: await rawSign(hdr('grant', 'principal'), { v: 'avow/0.1', ...rootGrantPayload, iss: ID.operator }, 'principal'),
    expect: { valid: false, error: 'iss_mismatch' },
  },
  {
    id: 'wrong-version',
    description: 'v is not "avow/0.1".',
    jws: await rawSign(hdr('grant', 'principal'), { ...rootGrantPayload, v: 'avow/9.9' }, 'principal'),
    expect: { valid: false, error: 'bad_version' },
  },
  {
    id: 'expired-grant',
    description: 'A grant past its exp.',
    jws: await sign('grant', { ...rootGrantPayload, jti: 'grant-expired', iat: NOW - 10 * DAY, exp: NOW - DAY }, signer('principal')),
    expect: { valid: false, error: 'expired' },
  },
  {
    id: 'iat-in-future',
    description: 'iat is more than 300 s in the future.',
    jws: await sign('intent', intentPayload({ jti: 'future', iat: NOW + 600, exp: NOW + 4000 }), signer('mira')),
   
    expect: { valid: false, error: 'iat_in_future' },
  },
  {
    id: 'iat-within-skew',
    description: 'iat 200 s in the future is accepted (clock skew allowance is 300 s).',
    jws: await sign('intent', intentPayload({ jti: 'skew', iat: NOW + 200, exp: NOW + 4000 }), signer('mira')),
   
    expect: { valid: true },
  },
  {
    id: 'intent-missing-exp',
    description: 'Intents must have exp.',
    jws: await rawSign(hdr('intent', 'mira'), (({ exp, ...p }) => ({ v: 'avow/0.1', ...p }))(intentPayload({ jti: 'no-exp' })), 'mira'),
   
    expect: { valid: false, error: 'missing_exp' },
  },
  {
    id: 'intent-unknown-purpose',
    description: 'purpose is not an Avow 0.1 purpose code.',
    jws: await rawSign(hdr('intent', 'mira'), { v: 'avow/0.1', ...intentPayload({ jti: 'bad-purpose', purpose: 'spam' }) }, 'mira'),
   
    expect: { valid: false, error: 'invalid_payload' },
  },
  {
    id: 'card-without-ai-disclosure',
    description: 'Cards must state ai: true/false.',
    jws: await rawSign(hdr('card', 'operator'), (({ ai, ...p }) => ({ v: 'avow/0.1', ...p }))(await cardBase(ID.mira, 'Mira', 'mira', { jti: 'no-ai' })), 'operator'),
    expect: { valid: false, error: 'invalid_payload' },
  },
  {
    id: 'card-with-private-key',
    description: 'A card must never publish a private key.',
    jws: await rawSign(hdr('card', 'operator'), { v: 'avow/0.1', ...(await cardBase(ID.mira, 'Mira', 'mira', { jti: 'priv', keys: { keys: [K.mira.privateJwk] } })) }, 'operator'),
    expect: { valid: false, error: 'invalid_payload' },
  },
  {
    id: 'display-too-long',
    description: 'display is longer than 280 characters.',
    jws: await rawSign(hdr('grant', 'principal'), { v: 'avow/0.1', ...rootGrantPayload, jti: 'long', display: 'x'.repeat(281) }, 'principal'),
    expect: { valid: false, error: 'invalid_payload' },
  },
  {
    id: 'receipt-seq1-with-prev',
    description: 'The first receipt in a log (seq 1) must not have prev.',
    jws: await rawSign(hdr('receipt', 'mira'), { v: 'avow/0.1', iss: ID.mira, iat: NOW, jti: 'r-bad', log: ID.mira, seq: 1, prev: rootHash, action: 'message.send', outcome: 'done' }, 'mira'),
   
    expect: { valid: false, error: 'invalid_payload' },
  },
];

// ================================================================ grant-chains.json
const grantVectors = [
  { id: 'root-valid', description: 'Root grant from the principal to Mira.', chain: [rootGrant], card: miraCard, expect: { ok: true, effective_scopes: rootGrantPayload.scopes } },
  {
    id: 'delegated-valid',
    description: 'Mira delegates booking.* (narrowed) to Scheduler. Leaf first.',
    chain: [childGrant, rootGrant], card: schedulerCard,
    expect: { ok: true, effective_scopes: childGrantPayload.scopes, effective_exp: childGrantPayload.exp, effective_limits: avow.mergeLimits(rootGrantPayload.limits, childGrantPayload.limits) },
  },
  {
    id: 'delegated-scope-widened',
    description: 'The delegated grant adds payment.initiate, which the parent does not have.',
    chain: [await child({ scopes: ['booking.request', 'payment.initiate'] }, 'grant-child-wide-scope'), rootGrant], card: schedulerCard,
    expect: { ok: false, error: 'scope_widened' },
  },
  {
    id: 'delegated-channel-widened',
    description: 'The delegated grant adds the sms channel.',
    chain: [await child({ limits: { ...childGrantPayload.limits, channels: ['https', 'sms'] } }, 'grant-child-wide-channel'), rootGrant], card: schedulerCard,
    expect: { ok: false, error: 'limit_widened' },
  },
  {
    id: 'delegated-hours-widened',
    description: 'The delegated grant allows 08:00-22:00, outside the parent\'s 09:00-21:00.',
    chain: [await child({ limits: { ...childGrantPayload.limits, hours: { tz: 'Asia/Kolkata', from: '08:00', to: '22:00' } } }, 'grant-child-wide-hours'), rootGrant], card: schedulerCard,
    expect: { ok: false, error: 'limit_widened' },
  },
  {
    id: 'delegated-contacts-widened',
    description: 'The delegated grant raises max_contacts_per_day.',
    chain: [await child({ limits: { max_contacts_per_day: 5000 } }, 'grant-child-wide-contacts'), rootGrant], card: schedulerCard,
    expect: { ok: false, error: 'limit_widened' },
  },
  {
    id: 'delegated-exp-widened',
    description: 'The delegated grant outlives its parent.',
    chain: [await child({ exp: NOW + 60 * DAY }, 'grant-child-wide-exp'), rootGrant], card: schedulerCard,
    expect: { ok: false, error: 'exp_widened' },
  },
  {
    id: 'delegated-wrong-issuer',
    description: 'The delegated grant is signed by the operator, not by the parent\'s sub (Mira).',
    chain: [await sign('grant', { ...childGrantPayload, iss: ID.operator, jti: 'grant-child-wrong-iss' }, signer('operator')), rootGrant], card: schedulerCard,
    expect: { ok: false, error: 'delegation_iss_mismatch' },
  },
  {
    id: 'delegated-wrong-parent-hash',
    description: 'parent does not match the hash of the next grant.',
    chain: [await child({ parent: await avow.hash('something else') }, 'grant-child-bad-parent'), rootGrant], card: schedulerCard,
    expect: { ok: false, error: 'chain_broken' },
  },
  {
    id: 'delegated-missing-parent',
    description: 'A delegated grant given without its parent.',
    chain: [childGrant], card: schedulerCard,
    expect: { ok: false, error: 'chain_incomplete' },
  },
  {
    id: 'untrusted-root',
    description: 'A validly signed root grant from an issuer that is neither the card\'s principal nor its operator.',
    chain: [await sign('grant', { ...rootGrantPayload, iss: ID.rogue, jti: 'grant-rogue' }, signer('rogue'))], card: miraCard,
    expect: { ok: false, error: 'untrusted_root' },
  },
  {
    id: 'exceeds-card-max-scopes',
    description: 'The grant gives payment.initiate, which is outside the card\'s max_scopes.',
    chain: [await sign('grant', { ...rootGrantPayload, jti: 'grant-too-wide', scopes: ['message.send', 'payment.initiate'] }, signer('principal'))], card: miraCard,
    expect: { ok: false, error: 'exceeds_card_scopes' },
  },
  {
    id: 'subject-mismatch',
    description: 'A grant for Mira checked against Scheduler\'s card.',
    chain: [rootGrant], card: schedulerCard,
    expect: { ok: false, error: 'sub_mismatch' },
  },
  {
    id: 'expired-parent',
    description: 'The parent grant has expired.',
    chain: [childGrant, await sign('grant', { ...rootGrantPayload, jti: 'grant-root-old', iat: NOW - 40 * DAY, exp: NOW - DAY }, signer('principal'))],
    card: schedulerCard,
    expect: { ok: false, error: 'expired' },
  },
];

// ================================================================ check-action.json
const childIntentPayload = {
  ...intentPayload(),
  iss: ID.scheduler,
  jti: 'intent-sched-1',
  ref: 'sched-lead-1',
  grant: await avow.hash(childGrant),
};
const schedIntent = await sign('intent', childIntentPayload, signer('scheduler'));
const step = (o) => ({ now: NOW, body: BODY, card: miraCard, grants: [rootGrant], ...o });

const intentDup = await intent({ jti: 'intent-1-resent' }); // same ref "lead-1001", new jti
const intentOtherRef = await intent({ jti: 'intent-2', ref: 'lead-1002' });
const intentPhoneIN = await intent({ jti: 'intent-tel-in', ref: 'lead-tel-in', channel: 'voice', to: { type: 'tel', value: '+919840012345' }, purpose: 'sales_followup' });
const intentPhoneGB = await intent({ jti: 'intent-tel-gb', ref: 'lead-tel-gb', channel: 'voice', to: { type: 'tel', value: '+447700900123' }, purpose: 'sales_followup' });
const intentNight = await intent({ jti: 'intent-night', ref: 'lead-night', iat: NIGHT - 60, exp: NIGHT + 3540 });
const intentSupport = await intent({ jti: 'intent-support', ref: 'lead-support', purpose: 'support' });
const intentCold = await intent({ jti: 'intent-cold', ref: 'lead-cold', purpose: 'sales_cold' });
const intentSms = await intent({ jti: 'intent-sms', ref: 'lead-sms', channel: 'sms' });
const intentOtherPrincipal = await intent({ jti: 'intent-obo', ref: 'lead-obo', on_behalf_of: ID.rogue });

const checkVectors = [
  {
    id: 'ok',
    description: 'A valid request: card, intent, envelope, grant and body all check out.',
    steps: [step({ envelope: env1, intent: intent1, expect: { status: 200 } })],
  },
  {
    id: 'body-tampered',
    description: 'The body was changed after the envelope was signed.',
    steps: [step({ envelope: env1, intent: intent1, body: BODY.replace('p-7781', 'p-0001'), expect: { status: 401, error: 'body_mismatch' } })],
  },
  {
    id: 'empty-body',
    description: 'No body: body_hash is the hash of the empty string.',
    steps: [step({ envelope: await envelope({ jti: 'env-empty', intent: intent1, grant: rootGrant, body: undefined }), intent: intent1, body: undefined, expect: { status: 200 } })],
  },
  {
    id: 'envelope-replay',
    description: 'The same envelope sent twice: the second is a replay.',
    steps: [
      step({ envelope: env1, intent: intent1, expect: { status: 200 } }),
      step({ now: NOW + 5, envelope: env1, intent: intent1, expect: { status: 401, error: 'replay' } }),
    ],
  },
  {
    id: 'duplicate-intent-ref',
    description: 'A second intent with the same iss + ref (a lead sent twice) is a duplicate; further actions under the original intent are fine.',
    steps: [
      step({ envelope: env1, intent: intent1, expect: { status: 200 } }),
      step({ envelope: await envelope({ jti: 'env-dup', intent: intentDup, grant: rootGrant }), intent: intentDup, expect: { status: 409, error: 'duplicate_intent' } }),
      step({ envelope: await envelope({ jti: 'env-1b', intent: intent1, grant: rootGrant }), intent: intent1, expect: { status: 200 } }),
      step({ envelope: await envelope({ jti: 'env-2', intent: intentOtherRef, grant: rootGrant }), intent: intentOtherRef, expect: { status: 200 } }),
    ],
  },
  {
    id: 'expired-envelope',
    description: 'The envelope is past its exp (300 s lifetime).',
    steps: [step({ now: NOW + 400, envelope: env1, intent: intent1, expect: { status: 401, error: 'expired' } })],
  },
  {
    id: 'envelope-wrong-intent',
    description: 'The envelope references a different intent.',
    steps: [step({ envelope: env1, intent: intentOtherRef, expect: { status: 401, error: 'intent_mismatch' } })],
  },
  {
    id: 'envelope-wrong-grant',
    description: 'The envelope references a different grant than the one presented.',
    steps: [step({
      envelope: await envelope({ jti: 'env-wrong-grant', intent: intent1, grant: await avow.hash('another grant') }),
      intent: intent1,
      expect: { status: 401, error: 'grant_mismatch' },
    })],
  },
  {
    id: 'envelope-other-issuer',
    description: 'The envelope is signed by the operator, but the intent by the agent.',
    steps: [step({ envelope: await envelope({ jti: 'env-op', intent: intent1, grant: rootGrant }, signer('operator')), intent: intent1, expect: { status: 401, error: 'issuer_mismatch' } })],
  },
  {
    id: 'forged-intent',
    description: 'An intent signed with a key that is not in the agent\'s card.',
    steps: [], // filled in below, once the forged intent exists
  },
  {
    id: 'scope-denied',
    description: 'The action payment.initiate is not granted.',
    steps: [step({ envelope: await envelope({ jti: 'env-pay', intent: intent1, grant: rootGrant, action: 'payment.initiate' }), intent: intent1, expect: { status: 403, error: 'scope_denied' } })],
  },
  {
    id: 'needs-confirmation',
    description: 'booking.create is granted but listed in confirm: allowed, with needs_confirmation.',
    steps: [step({ envelope: await envelope({ jti: 'env-create', intent: intent1, grant: rootGrant, action: 'booking.create' }), intent: intent1, expect: { status: 200, needs_confirmation: true } })],
  },
  {
    id: 'purpose-not-in-card',
    description: 'sales_cold is not one of the card\'s purposes.',
    steps: [step({ envelope: await envelope({ jti: 'env-cold', intent: intentCold, grant: rootGrant }), intent: intentCold, expect: { status: 403, error: 'purpose_not_in_card' } })],
  },
  {
    id: 'purpose-not-in-grant',
    description: 'support is in the card but not in the grant\'s limits.purposes.',
    steps: [step({ envelope: await envelope({ jti: 'env-support', intent: intentSupport, grant: rootGrant }), intent: intentSupport, expect: { status: 403, error: 'purpose_not_allowed' } })],
  },
  {
    id: 'channel-not-allowed',
    description: 'sms is neither in the card\'s channels nor in the grant.',
    steps: [step({ envelope: await envelope({ jti: 'env-sms', intent: intentSms, grant: rootGrant }), intent: intentSms, expect: { status: 403, error: 'channel_not_allowed' } })],
  },
  {
    id: 'principal-mismatch',
    description: 'on_behalf_of names someone other than the card\'s principal.',
    steps: [step({ envelope: await envelope({ jti: 'env-obo', intent: intentOtherPrincipal, grant: rootGrant }), intent: intentOtherPrincipal, expect: { status: 403, error: 'principal_mismatch' } })],
  },
  {
    id: 'outside-hours',
    description: 'At 23:00 India time, outside the grant\'s 09:00-21:00.',
    steps: [step({ now: NIGHT, envelope: await envelope({ jti: 'env-night', intent: intentNight, grant: rootGrant, iat: NIGHT - 10 }), intent: intentNight, expect: { status: 403, error: 'outside_hours' } })],
  },
  {
    id: 'country-allowed',
    description: 'A call to an Indian number (+91) under a countries: ["IN"] limit.',
    steps: [step({
      envelope: await envelope({ jti: 'env-tel-in', intent: intentPhoneIN, grant: rootGrant, to: { type: 'tel', value: '+919840012345' }, action: 'message.send' }),
      intent: intentPhoneIN,
      expect: { status: 200 },
    })],
  },
  {
    id: 'country-not-allowed',
    description: 'A call to a UK number (+44) under a countries: ["IN"] limit.',
    steps: [step({
      envelope: await envelope({ jti: 'env-tel-gb', intent: intentPhoneGB, grant: rootGrant, to: { type: 'tel', value: '+447700900123' }, action: 'message.send' }),
      intent: intentPhoneGB,
      expect: { status: 403, error: 'country_not_allowed' },
    })],
  },
  {
    id: 'delegated-ok',
    description: 'Scheduler acts under a grant delegated by Mira (chain leaf first).',
    steps: [step({
      card: schedulerCard,
      grants: [childGrant, rootGrant],
      envelope: await envelope({ jti: 'env-sched', intent: schedIntent, grant: childGrant }, signer('scheduler')),
      intent: schedIntent,
      expect: { status: 200 },
    })],
  },
  {
    id: 'delegated-scope-not-delegated',
    description: 'Scheduler tries message.send, which Mira did not pass on.',
    steps: [step({
      card: schedulerCard,
      grants: [childGrant, rootGrant],
      envelope: await envelope({ jti: 'env-sched-msg', intent: schedIntent, grant: childGrant, action: 'message.send' }, signer('scheduler')),
      intent: schedIntent,
      expect: { status: 403, error: 'scope_denied' },
    })],
  },
  {
    id: 'delegated-widened',
    description: 'Scheduler presents a delegated grant that widens the parent: rejected.',
    steps: await (async () => {
      const wide = await child({ scopes: ['booking.request', 'payment.initiate'] }, 'grant-child-wide-scope');
      const i = await sign('intent', { ...childIntentPayload, jti: 'intent-sched-wide', grant: await avow.hash(wide) }, signer('scheduler'));
      return [step({
        card: schedulerCard,
        grants: [wide, rootGrant],
        envelope: await envelope({ jti: 'env-sched-wide', intent: i, grant: wide }, signer('scheduler')),
        intent: i,
        expect: { status: 403, error: 'scope_widened' },
      })];
    })(),
  },
];
// Forged intent: signed by an unpublished key with Mira's kid.
const forgedIntent = await rawSign(hdr('intent', 'mira'), { v: 'avow/0.1', ...intentPayload({ jti: 'intent-forged', ref: 'lead-forged' }) }, 'attacker');
checkVectors.find((v) => v.id === 'forged-intent').steps = [
  step({ envelope: await envelope({ jti: 'env-forged', intent: forgedIntent, grant: rootGrant }), intent: forgedIntent, expect: { status: 401, error: 'bad_signature' } }),
];

// ================================================================ receipt-chains.json
const receipts = [];
for (const [i, r] of [
  { action: 'booking.request', outcome: 'done', display: 'Requested a follow-up appointment.' },
  { action: 'message.send', outcome: 'done', display: 'Sent the appointment confirmation on WhatsApp.' },
  { action: 'booking.request', outcome: 'duplicate', display: 'Ignored a duplicate request for the same lead.' },
  { action: 'optout.record', outcome: 'done', display: 'Recorded STOP: no further contact.' },
].entries()) {
  receipts.push(await avow.createReceipt({ iat: NOW + i * 60, jti: `receipt-log-${i + 1}`, intent: intent1, ...r }, signer('mira'), receipts[i - 1]));
}
const rewritten2 = await avow.createReceipt(
  { iat: NOW + 60, jti: 'receipt-log-2', intent: intent1, action: 'message.send', outcome: 'failed', display: 'Rewritten history.' },
  signer('mira'),
  receipts[0],
);
const otherLog = await avow.createReceipt(
  { iat: NOW + 120, jti: 'receipt-other-log', log: ID.scheduler, seq: 3, prev: await avow.hash(receipts[1]), action: 'message.send', outcome: 'done' },
  signer('mira'),
);
const receiptVectors = [
  { id: 'chain-valid', description: 'Four receipts, seq 1-4, each prev = hash of the one before.', receipts, expect: { ok: true, head: await avow.hash(receipts[3]) } },
  { id: 'segment-valid', description: 'A run that starts mid-log (seq 2-4) is verifiable on its own.', receipts: receipts.slice(1), expect: { ok: true } },
  {
    id: 'receipt-rewritten',
    description: 'Receipt 2 was replaced by a re-signed receipt with a different outcome; receipt 3 no longer links to it.',
    receipts: [receipts[0], rewritten2, receipts[2], receipts[3]],
    expect: { ok: false, broken_at: 2, error: 'prev_mismatch' },
  },
  {
    id: 'receipt-edited',
    description: 'Receipt 2\'s payload was edited without re-signing.',
    receipts: [receipts[0], tamperPayload(receipts[1], (p) => (p.outcome = 'cancelled')), receipts[2]],
    expect: { ok: false, broken_at: 1, error: 'bad_signature' },
  },
  { id: 'receipt-missing', description: 'Receipt 3 was removed.', receipts: [receipts[0], receipts[1], receipts[3]], expect: { ok: false, broken_at: 2, error: 'seq_gap' } },
  { id: 'receipts-reordered', description: 'Receipts out of order.', receipts: [receipts[0], receipts[2], receipts[1]], expect: { ok: false, broken_at: 1, error: 'seq_gap' } },
  { id: 'log-mismatch', description: 'A receipt from another log spliced in.', receipts: [receipts[0], receipts[1], otherLog], expect: { ok: false, broken_at: 2, error: 'log_mismatch' } },
];

// ================================================================ hash.json
const hashVectors = [];
for (const [id, input] of [['empty-string', ''], ['ascii', 'hello'], ['utf8', 'நன்றி ₹10,000'], ['jws', rootGrant], ['body', BODY]]) {
  hashVectors.push({ id, input, expect: await avow.hash(input) });
}
hashVectors.push({ id: 'bytes-hex', input_hex: '00ff10', expect: await avow.hash(new Uint8Array([0, 255, 16])) });

// ================================================================ write
const header = (title, extra = {}) => ({
  avow: 'avow/0.1',
  title,
  generated_by: 'conformance/tools/generate.mjs',
  now: NOW,
  // Agent keys are published in Agent Cards (§3.3 step 2). Verify these with the
  // operator's keys (keys/jwks/<domain>.json), then use their "keys" for agent-signed objects.
  cards: [miraCard, schedulerCard],
  ...extra,
});
await mkdir(vectorsDir, { recursive: true });
await writeJson(join(vectorsDir, 'verify.json'), { ...header('Signing and verification of single objects (§3.3)'), vectors: verifyVectors.map((v) => ({ now: NOW, ...v })) });
await writeJson(join(vectorsDir, 'grant-chains.json'), { ...header('Grant delegation chains (§6.2)'), vectors: grantVectors.map((v) => ({ now: NOW, ...v })) });
await writeJson(join(vectorsDir, 'check-action.json'), { ...header('Receiving an action: envelope, intent, grants and card together (§7, §9.1)'), vectors: checkVectors });
await writeJson(join(vectorsDir, 'receipt-chains.json'), { ...header('Receipt hash chains (§8)'), vectors: receiptVectors });
await writeJson(join(vectorsDir, 'hash.json'), { ...header('Avow hashes (§3.3)'), vectors: hashVectors });
const count = verifyVectors.length + grantVectors.length + checkVectors.length + receiptVectors.length + hashVectors.length;
console.log(`Wrote ${count} vectors to ${vectorsDir}`);
