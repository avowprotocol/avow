import { CompactSign, importJWK } from 'jose';
import { describe, expect, it } from 'vitest';
import {
  TYP,
  cardKeyResolver,
  createCard,
  createEnvelope,
  createGrant,
  createIntent,
  createReceipt,
  decode,
  generateKeyPair,
  hash,
  thumbprint,
  verify,
  type CardPayload,
} from '../src/index.js';
import { IDS, NOW, makeSigner, world } from './helpers.js';

describe('keys', () => {
  it('generates Ed25519 keys whose kid is the RFC 7638 thumbprint', async () => {
    const { privateJwk, publicJwk, kid } = await generateKeyPair();
    expect(publicJwk).toMatchObject({ kty: 'OKP', crv: 'Ed25519', kid });
    expect(publicJwk).not.toHaveProperty('d');
    expect(privateJwk).toHaveProperty('d');
    expect(await thumbprint(publicJwk)).toBe(kid);
    expect(kid).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});

describe('sign and verify all five object types', () => {
  it('round-trips card, intent, grant, envelope and receipt', async () => {
    const w = await world();
    const cardPayload = (await verify(w.card, { resolveKey: w.resolveKey, now: NOW, expectTyp: TYP.card })).payload;
    const resolveKey = cardKeyResolver(cardPayload, w.resolveKey);

    const grant = await verify(w.rootGrant, { resolveKey, now: NOW, expectTyp: TYP.grant });
    expect(grant.header).toMatchObject({ alg: 'EdDSA', typ: 'avow-grant+jwt', kid: w.principal.kid, iss: IDS.principal });

    const intent = await createIntent({ iat: NOW, to: { type: 'tel', value: '+447700900123' }, purpose: 'appointment', grant: w.rootGrant }, w.agent);
    const vi = await verify(intent, { resolveKey, now: NOW, expectTyp: TYP.intent });
    expect(vi.payload).toMatchObject({ v: 'avow/0.2', iss: IDS.agent, iat: NOW, exp: NOW + 3600, grant: await hash(w.rootGrant) });
    expect(vi.payload.jti).toMatch(/^[0-9a-f-]{36}$/);

    const env = await createEnvelope({ to: { type: 'avow', value: IDS.receiver }, intent, grant: w.rootGrant, action: 'booking.request', body: 'hi', iat: NOW }, w.agent);
    const ve = await verify(env, { resolveKey, now: NOW, expectTyp: TYP.envelope });
    expect(ve.payload).toMatchObject({ exp: NOW + 300, intent: await hash(intent), body_hash: await hash('hi'), action: 'booking.request' });
    expect(ve.payload.nonce.length).toBeGreaterThan(10);

    const receipt = await createReceipt({ iat: NOW, action: 'booking.request', outcome: 'done', envelope: env }, w.agent);
    const vr = await verify(receipt, { resolveKey, now: NOW, expectTyp: TYP.receipt });
    expect(vr.payload).toMatchObject({ log: IDS.agent, seq: 1, envelope: await hash(env) });
    expect(vr.payload.prev).toBeUndefined();
  });

  it('chains receipts with createReceipt(prev)', async () => {
    const agent = await makeSigner(IDS.agent);
    const r1 = await createReceipt({ action: 'message.send', outcome: 'done' }, agent);
    const r2 = await createReceipt({ action: 'message.send', outcome: 'failed' }, agent, r1);
    expect(decode(r2).payload).toMatchObject({ seq: 2, prev: await hash(r1), log: IDS.agent });
    await expect(createReceipt({ action: 'x.y', outcome: 'done', log: IDS.helper }, agent, r1)).rejects.toMatchObject({ code: 'log_mismatch' });
  });
});

describe('create* input checks', () => {
  it('rejects a payload iss that differs from the signer', async () => {
    const op = await makeSigner(IDS.operator);
    await expect(createGrant({ iss: IDS.principal, sub: IDS.agent, exp: NOW + 10, scopes: ['message.send'] } as never, op)).rejects.toMatchObject({ code: 'iss_mismatch' });
  });
  it('requires exp on grants', async () => {
    const p = await makeSigner(IDS.principal);
    await expect(createGrant({ sub: IDS.agent, scopes: ['message.send'] } as never, p)).rejects.toMatchObject({ code: 'missing_exp' });
  });
  it('gives a readable error for a bad purpose', async () => {
    const a = await makeSigner(IDS.agent);
    await expect(createIntent({ to: { type: 'tel', value: '+1' }, purpose: 'spam' }, a)).rejects.toThrow(/purpose.*not a purpose code/);
  });
  it('rejects cards whose operator is not the signer, or with a sub on another domain', async () => {
    const op = await makeSigner(IDS.operator);
    const base = { sub: IDS.agent, kind: 'agent' as const, name: 'A', ai: true, purposes: [], max_scopes: [] };
    await expect(createCard({ ...base, operator: { id: IDS.principal } }, op)).rejects.toThrow(/operator\.id must equal iss/);
    await expect(createCard({ ...base, sub: 'avow:other.example:agent:a', operator: { id: IDS.operator } }, op)).rejects.toThrow(/same domain/);
  });
  it('fills operator from the signer when omitted', async () => {
    const op = await makeSigner(IDS.operator);
    const card = await createCard({ sub: IDS.agent, kind: 'agent', name: 'A', ai: true, purposes: [], max_scopes: [] } as unknown as CardPayload, op);
    expect(decode<CardPayload>(card).payload.operator).toEqual({ id: IDS.operator });
  });
});

describe('verify checks', () => {
  async function setup() {
    const p = await makeSigner(IDS.principal);
    const resolveKey = async (iss: string, kid: string) => (iss === IDS.principal && kid === p.kid ? p.publicJwk : null);
    const grant = await createGrant({ iat: NOW, exp: NOW + 100, sub: IDS.agent, scopes: ['message.send'] }, p);
    return { p, resolveKey, grant };
  }
  const raw = async (privateJwk: Record<string, unknown>, header: Record<string, unknown>, payload: unknown) =>
    new CompactSign(new TextEncoder().encode(JSON.stringify(payload))).setProtectedHeader(header as never).sign(await importJWK(privateJwk as never, 'EdDSA'));

  it('accepts a valid object and checks expectTyp', async () => {
    const { resolveKey, grant } = await setup();
    await expect(verify(grant, { resolveKey, now: NOW })).resolves.toBeTruthy();
    await expect(verify(grant, { resolveKey, now: NOW, expectTyp: TYP.intent })).rejects.toMatchObject({ code: 'bad_typ' });
  });
  it('rejects exp reached, and iat too far in the future', async () => {
    const { resolveKey, grant } = await setup();
    await expect(verify(grant, { resolveKey, now: NOW + 100 })).rejects.toMatchObject({ code: 'expired' });
    await expect(verify(grant, { resolveKey, now: NOW - 301 })).rejects.toMatchObject({ code: 'iat_in_future' });
    await expect(verify(grant, { resolveKey, now: NOW - 300 })).resolves.toBeTruthy();
  });
  it('rejects a wrong alg or typ and an unknown kid', async () => {
    const { p, resolveKey } = await setup();
    const payload = { v: 'avow/0.1', iss: IDS.principal, iat: NOW, exp: NOW + 10, jti: 'x', sub: IDS.agent, scopes: ['message.send'] };
    const good = await raw(p.privateJwk, { alg: 'EdDSA', typ: TYP.grant, kid: p.kid, iss: IDS.principal }, payload);
    const [, body, sig] = good.split('.');
    const reheader = (h: object) => `${Buffer.from(JSON.stringify(h)).toString('base64url')}.${body}.${sig}`;
    await expect(verify(good, { resolveKey, now: NOW })).resolves.toBeTruthy();
    await expect(verify(reheader({ alg: 'none', typ: TYP.grant, kid: p.kid, iss: IDS.principal }), { resolveKey, now: NOW })).rejects.toMatchObject({ code: 'bad_alg' });
    await expect(verify(await raw(p.privateJwk, { alg: 'EdDSA', typ: 'JWT', kid: p.kid, iss: IDS.principal }, payload), { resolveKey, now: NOW })).rejects.toMatchObject({ code: 'bad_typ' });
    await expect(verify(await raw(p.privateJwk, { alg: 'EdDSA', typ: TYP.grant, kid: 'nope', iss: IDS.principal }, payload), { resolveKey, now: NOW })).rejects.toMatchObject({ code: 'unknown_key' });
  });
  it('resolves keys by kid among several keys (rotation)', async () => {
    const old = await makeSigner(IDS.principal);
    const current = await makeSigner(IDS.principal);
    const set = { keys: [old.publicJwk, current.publicJwk] };
    const { staticResolver } = await import('../src/index.js');
    const resolveKey = staticResolver({ 'clinic.example': set });
    for (const s of [old, current]) {
      const g = await createGrant({ iat: NOW, exp: NOW + 10, sub: IDS.agent, scopes: ['message.send'] }, s);
      expect((await verify(g, { resolveKey, now: NOW })).header.kid).toBe(s.kid);
    }
  });
  it('detects a changed payload or a signature from another key', async () => {
    const { p, resolveKey, grant } = await setup();
    const [h, , s] = grant.split('.');
    const forgedPayload = Buffer.from(JSON.stringify({ ...decode(grant).payload, scopes: ['payment.initiate'] })).toString('base64url');
    await expect(verify(`${h}.${forgedPayload}.${s}`, { resolveKey, now: NOW })).rejects.toMatchObject({ code: 'bad_signature' });
    const other = await makeSigner(IDS.principal);
    const forged = await createGrant({ iat: NOW, exp: NOW + 10, sub: IDS.agent, scopes: ['message.send'] }, { ...other, kid: p.kid });
    await expect(verify(forged, { resolveKey, now: NOW })).rejects.toMatchObject({ code: 'bad_signature' });
  });
  it('reports revoked objects', async () => {
    const { resolveKey, grant } = await setup();
    const jti = decode(grant).payload.jti;
    await expect(verify(grant, { resolveKey, now: NOW, isRevoked: async (_iss, j) => j === jti })).rejects.toMatchObject({ code: 'revoked' });
  });
  it('explains malformed input', async () => {
    const { resolveKey } = await setup();
    await expect(verify('hello', { resolveKey })).rejects.toMatchObject({ code: 'malformed' });
  });
});
