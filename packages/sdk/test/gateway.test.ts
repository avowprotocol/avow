import { describe, expect, it } from 'vitest';
import {
  STATUS_TEXT,
  cardKeyResolver,
  createCard,
  createReceipt,
  createWitnessedReceipt,
  decode,
  staticResolver,
  statusLabel,
  trustLabel,
  verify,
  verifyReceiptChain,
  verifyWitnessedReceipt,
  type CardPayload,
  type PayloadInput,
} from '../src/index.js';
import { NOW, makeSigner } from './helpers.js';

const ID = {
  platform: 'avow:platform.example:org:platform',
  gateway: 'avow:platform.example:machine:voice-gw',
  otherGateway: 'avow:platform.example:machine:other-gw',
  clinic: 'avow:clinic.example:org:clinic',
  agent: 'avow:clinic.example:agent:priya',
};

async function setup(o: { gateway?: Partial<PayloadInput<CardPayload>>; agent?: Partial<PayloadInput<CardPayload>>; gatewayKeyInDomain?: boolean } = {}) {
  const platform = await makeSigner(ID.platform);
  const clinic = await makeSigner(ID.clinic);
  const gw = await makeSigner(ID.gateway);
  const resolveKey = staticResolver({
    'platform.example': o.gatewayKeyInDomain ? [platform.publicJwk, gw.publicJwk] : [platform.publicJwk],
    'clinic.example': [clinic.publicJwk],
  });
  const gatewayCard = await createCard(
    {
      iat: NOW - 86400,
      sub: ID.gateway,
      kind: 'machine',
      name: 'Platform voice gateway',
      operator: { id: ID.platform, name: 'Platform Ltd' },
      ai: false,
      purposes: ['appointment'],
      max_scopes: ['call.place'],
      gateway: { channels: ['voice', 'whatsapp'], mode: 'hook' },
      ...(o.gatewayKeyInDomain ? {} : { keys: { keys: [gw.publicJwk] } }),
      ...o.gateway,
    },
    platform,
  );
  const subjectCard = await createCard(
    {
      iat: NOW - 86400,
      sub: ID.agent,
      kind: 'agent',
      name: 'Priya',
      operator: { id: ID.clinic, name: 'Green Leaf Clinic' },
      ai: true,
      purposes: ['appointment'],
      max_scopes: ['call.place', 'message.send', 'booking.create'],
      custody: { gateway: ID.gateway },
      ...o.agent,
    },
    clinic,
  );
  const witness = (extra: Record<string, unknown> = {}, prev?: string) =>
    createWitnessedReceipt({ iat: NOW, subject: ID.agent, action: 'message.send:whatsapp', outcome: 'done', display: 'The gateway saw Priya send the appointment details.', ...extra }, gw, prev);
  return { platform, clinic, gw, resolveKey, gatewayCard, subjectCard, witness };
}

describe('witnessed receipts (AP-0002)', () => {
  it('verifies a receipt the gateway signed about an agent whose key it holds', async () => {
    const s = await setup();
    const jws = await s.witness();
    const r = await verifyWitnessedReceipt(jws, { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW });
    expect(r).toMatchObject({ ok: true, label: 'wrapped', gateway: ID.gateway, subject: ID.agent, gatewayOperator: { name: 'Platform Ltd' } });
    const p = decode(jws).payload as unknown as Record<string, unknown>;
    expect(p).toMatchObject({ iss: ID.gateway, log: ID.gateway, subject: ID.agent, seq: 1 });
  });

  it('uses the gateway key from its domain when the card lists none', async () => {
    const s = await setup({ gatewayKeyInDomain: true });
    const r = await verifyWitnessedReceipt(await s.witness(), { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW });
    expect(r.ok).toBe(true);
  });

  it('accepts an agent that keeps its own key but lists the gateway in "gateways"', async () => {
    const s = await setup({ agent: { custody: undefined, gateways: [ID.otherGateway, ID.gateway] } });
    const r = await verifyWitnessedReceipt(await s.witness(), { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW });
    expect(r).toMatchObject({ ok: true, label: 'wrapped' });
  });

  it('chains in the gateway log like any receipt', async () => {
    const s = await setup();
    const r1 = await s.witness({ action: 'call.start' });
    const r2 = await s.witness({ action: 'booking.create', outcome: 'denied' }, r1);
    const r3 = await s.witness({ action: 'call.end' }, r2);
    const gwCard = (await verify(s.gatewayCard, { resolveKey: s.resolveKey, now: NOW, expectTyp: 'avow-card+jwt' })).payload;
    const chain = await verifyReceiptChain([r1, r2, r3], { resolveKey: cardKeyResolver(gwCard, s.resolveKey), now: NOW });
    expect(chain.ok).toBe(true);
    expect((decode(r3).payload as { seq: number }).seq).toBe(3);
    const broken = await verifyReceiptChain([r1, r3], { resolveKey: cardKeyResolver(gwCard, s.resolveKey), now: NOW });
    expect(broken).toMatchObject({ ok: false, code: 'seq_gap' });
  });

  it('rejects when the agent names a different gateway', async () => {
    const s = await setup({ agent: { custody: { gateway: ID.otherGateway } } });
    const r = await verifyWitnessedReceipt(await s.witness(), { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW });
    expect(r).toMatchObject({ ok: false, code: 'not_a_gateway' });
  });

  it('rejects when the agent names no gateway at all', async () => {
    const s = await setup({ agent: { custody: undefined } });
    const r = await verifyWitnessedReceipt(await s.witness(), { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW });
    expect(r).toMatchObject({ ok: false, code: 'not_a_gateway' });
  });

  it('rejects a signer whose card is not a gateway card', async () => {
    const s = await setup({ gateway: { gateway: undefined } });
    const r = await verifyWitnessedReceipt(await s.witness(), { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW });
    expect(r).toMatchObject({ ok: false, code: 'not_a_gateway' });
  });

  it('lets a sip gateway witness only call start and end', async () => {
    const s = await setup({ gateway: { gateway: { channels: ['voice'], mode: 'sip' } } });
    const opts = { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW };
    expect((await verifyWitnessedReceipt(await s.witness({ action: 'call.start' }), opts)).ok).toBe(true);
    expect(await verifyWitnessedReceipt(await s.witness({ action: 'booking.create' }), opts)).toMatchObject({ ok: false, code: 'not_seen_by_gateway' });
  });

  it('rejects a receipt about someone other than the subject card', async () => {
    const s = await setup();
    const r = await verifyWitnessedReceipt(await s.witness({ subject: 'avow:clinic.example:agent:ravi' }), { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW });
    expect(r).toMatchObject({ ok: false, code: 'sub_mismatch' });
  });

  it('rejects a receipt with no subject, and a receipt from another signer', async () => {
    const s = await setup();
    const plain = await createReceipt({ iat: NOW, action: 'call.start', outcome: 'done' }, s.gw);
    const opts = { resolveKey: s.resolveKey, gatewayCard: s.gatewayCard, subjectCard: s.subjectCard, now: NOW };
    expect(await verifyWitnessedReceipt(plain, opts)).toMatchObject({ ok: false, code: 'invalid_payload' });
    const forger = await makeSigner(ID.gateway);
    const forged = await createWitnessedReceipt({ iat: NOW, subject: ID.agent, action: 'call.start', outcome: 'done' }, forger);
    expect(await verifyWitnessedReceipt(forged, opts)).toMatchObject({ ok: false, code: 'unknown_key' });
  });

  it('does not trust a gateway card signed by the wrong operator', async () => {
    const s = await setup();
    const rogue = await makeSigner(ID.platform);
    const fakeCard = await createCard({ ...(decode(s.gatewayCard).payload as PayloadInput<CardPayload>), iss: undefined, jti: undefined } as never, rogue);
    const r = await verifyWitnessedReceipt(await s.witness(), { resolveKey: s.resolveKey, gatewayCard: fakeCard, subjectCard: s.subjectCard, now: NOW });
    expect(r).toMatchObject({ ok: false, code: 'unknown_key' });
  });

  it('createWitnessedReceipt needs a subject and writes into the gateway log', async () => {
    const s = await setup();
    await expect(createWitnessedReceipt({ action: 'call.start', outcome: 'done' } as never, s.gw)).rejects.toMatchObject({ code: 'invalid_payload' });
    await expect(createWitnessedReceipt({ subject: ID.agent, log: ID.agent, action: 'call.start', outcome: 'done' }, s.gw)).rejects.toMatchObject({ code: 'log_mismatch' });
    await expect(createWitnessedReceipt({ subject: ID.gateway, action: 'call.start', outcome: 'done' }, s.gw)).rejects.toMatchObject({ code: 'invalid_payload' });
  });
});

describe('gateway card fields (AP-0002)', () => {
  const base = async (extra: Partial<PayloadInput<CardPayload>>, kind: 'agent' | 'machine' = 'machine') => {
    const op = await makeSigner(ID.platform);
    return createCard(
      {
        sub: kind === 'machine' ? ID.gateway : 'avow:platform.example:agent:a',
        kind,
        name: 'x',
        operator: { id: ID.platform },
        ai: false,
        purposes: ['appointment'],
        max_scopes: ['call.place'],
        ...extra,
      },
      op,
    );
  };
  it('rejects bad gateway, custody and gateways values', async () => {
    await expect(base({ gateway: { channels: ['voice'], mode: 'hook' } }, 'agent')).rejects.toThrow(/only allowed on a card of kind "machine"/);
    await expect(base({ gateway: { channels: [], mode: 'hook' } })).rejects.toThrow(/at least one channel/);
    await expect(base({ gateway: { channels: ['fax' as never], mode: 'hook' } })).rejects.toThrow(/expected one of/);
    await expect(base({ gateway: { channels: ['voice'], mode: 'tap' as never } })).rejects.toThrow(/mode/);
    await expect(base({ custody: { gateway: 'avow:platform.example:agent:x' } }, 'agent')).rejects.toThrow(/kind "machine"/);
    await expect(base({ gateways: [ID.gateway, ID.gateway] }, 'agent')).rejects.toThrow(/repeat/);
    await expect(base({ gateways: [] }, 'agent')).rejects.toThrow(/1 to 16/);
    await expect(base({ gateway: { channels: ['voice', 'mcp'], mode: 'proxy' } })).resolves.toBeTypeOf('string');
  });
});

describe('labels', () => {
  const card = { sub: ID.agent } as CardPayload;
  it('trustLabel: custody means wrapped, otherwise verified', () => {
    expect(trustLabel(card)).toEqual({ label: 'verified' });
    expect(trustLabel({ ...card, gateways: [ID.gateway] })).toEqual({ label: 'verified' });
    expect(trustLabel({ ...card, custody: { gateway: ID.gateway } })).toEqual({ label: 'wrapped', gateway: ID.gateway });
  });
  it('statusLabel: reported, revoked and stopped win; no card is unverified', () => {
    expect(statusLabel()).toBe('unverified');
    expect(statusLabel({ card: null })).toBe('unverified');
    expect(statusLabel({ card })).toBe('verified');
    expect(statusLabel({ card: { ...card, custody: { gateway: ID.gateway } } })).toBe('wrapped');
    expect(statusLabel({ card, revoked: true })).toBe('reported');
    expect(statusLabel({ card, stopped: true })).toBe('reported');
    expect(statusLabel({ reported: true })).toBe('reported');
    expect(STATUS_TEXT.unverified.meaning).toMatch(/does not mean it is bad/);
  });
});
