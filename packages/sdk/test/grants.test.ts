import { describe, expect, it } from 'vitest';
import { cardKeyResolver, createGrant, decode, verify, verifyGrantChain, type CardPayload, type GrantPayload, type PayloadInput } from '../src/index.js';
import { IDS, NOW, world } from './helpers.js';

async function setup() {
  const w = await world();
  const card = decode<CardPayload>(w.card).payload;
  const helperCard = (await verify(w.helperCard, { resolveKey: w.resolveKey, now: NOW, expectTyp: 'avow-card+jwt' })).payload;
  const resolveKey = cardKeyResolver([card, helperCard], w.resolveKey);
  const delegate = (over: Partial<PayloadInput<GrantPayload>> = {}, signer = w.agent) =>
    createGrant(
      {
        iat: NOW - 10,
        exp: NOW + 3600,
        sub: IDS.helper,
        scopes: ['booking.request'],
        limits: { purposes: ['appointment'], hours: { tz: 'Asia/Kolkata', from: '10:00', to: '18:00' } },
        parent: w.rootGrant,
        ...over,
      },
      signer,
    );
  const check = (chain: string[], c: CardPayload = helperCard) => verifyGrantChain(chain, { resolveKey, now: NOW, card: c });
  return { w, card, helperCard, delegate, check };
}

describe('verifyGrantChain', () => {
  it('accepts a root grant from the principal within the card max_scopes', async () => {
    const { w, card, check } = await setup();
    const r = await check([w.rootGrant], card);
    expect(r).toMatchObject({ ok: true });
    expect(r.effective?.scopes).toEqual(['message.send', 'booking.*', 'agent.delegate']);
  });

  it('accepts a narrowing delegation and computes effective limits', async () => {
    const { w, delegate, check } = await setup();
    const child = await delegate();
    const r = await check([child, w.rootGrant]);
    expect(r.ok, r.reason).toBe(true);
    expect(r.effective?.limits).toEqual({
      purposes: ['appointment'],
      channels: ['voice', 'https'],
      hours: { tz: 'Asia/Kolkata', from: '10:00', to: '18:00' },
      countries: ['GB'],
    });
    expect(r.effective?.confirm).toEqual(['booking.create']);
    expect(r.grants).toHaveLength(2);
  });

  it('treats wildcard and resource scopes as covering narrower ones', async () => {
    const { w, delegate, check } = await setup();
    const r = await check([await delegate({ scopes: ['booking.request', 'booking.create'] }), w.rootGrant]);
    expect(r.ok, r.reason).toBe(true);
  });

  it.each([
    ['scopes', { scopes: ['booking.request', 'message.send', 'payment.initiate'] }, 'scope_widened'],
    ['wildcard wider than parent', { scopes: ['payment.*'] }, 'scope_widened'],
    ['purposes', { limits: { purposes: ['appointment', 'support'] } }, 'limit_widened'],
    ['channels', { limits: { channels: ['voice', 'sms'] } }, 'limit_widened'],
    ['countries', { limits: { countries: ['GB', 'US'] } }, 'limit_widened'],
    ['hours', { limits: { hours: { tz: 'Asia/Kolkata', from: '07:00', to: '12:00' } } }, 'limit_widened'],
    ['hours in another time zone', { limits: { hours: { tz: 'UTC', from: '10:00', to: '11:00' } } }, 'limit_widened'],
    ['exp', { exp: NOW + 2 * 86400 }, 'exp_widened'],
  ] as const)('rejects a delegation that widens %s', async (_name, over, code) => {
    const { w, delegate, check } = await setup();
    const r = await check([await delegate(over as never), w.rootGrant]);
    expect(r).toMatchObject({ ok: false, code });
    expect(r.reason).toBeTruthy();
  });

  it('checks a delegation against inherited limits when the grant above it sets none', async () => {
    const { w, delegate } = await setup();
    const resolveKey = cardKeyResolver([decode<CardPayload>(w.card).payload, decode<CardPayload>(w.helperCard).payload], w.resolveKey);
    const mid = await delegate({ scopes: ['booking.request', 'agent.delegate'], limits: {} }); // inherits the root's countries: ['GB']
    const leafWith = (limits: Record<string, unknown>) =>
      createGrant({ iat: NOW - 10, exp: NOW + 60, sub: 'avow:ops.example:agent:third', scopes: ['booking.request'], limits, parent: mid }, w.helper);
    const opts = { resolveKey, now: NOW, trustedRoots: [decode<GrantPayload>(w.rootGrant).payload.iss] };
    expect(await verifyGrantChain([await leafWith({ countries: ['GB', 'US'] }), mid, w.rootGrant], opts)).toMatchObject({ ok: false, code: 'limit_widened' });
    const ok = await verifyGrantChain([await leafWith({ countries: ['GB'] }), mid, w.rootGrant], opts);
    expect(ok.ok, ok.reason).toBe(true);
  });

  it('rejects limits looser than the parent for amounts and contacts', async () => {
    const w = await world({ grant: { limits: { max_amount: { value: 100, currency: 'INR' }, max_contacts_per_day: 10 } } });
    const card = decode<CardPayload>(w.card).payload;
    const helperCard = decode<CardPayload>(w.helperCard).payload;
    const resolveKey = cardKeyResolver([card, helperCard], w.resolveKey);
    const base = { iat: NOW, exp: NOW + 60, sub: IDS.helper, scopes: ['message.send'], parent: w.rootGrant };
    for (const [limits, ok] of [
      [{ max_amount: { value: 50, currency: 'INR' } }, true],
      [{ max_amount: { value: 500, currency: 'INR' } }, false],
      [{ max_amount: { value: 50, currency: 'USD' } }, false],
      [{ max_contacts_per_day: 11 }, false],
      [{ max_contacts_per_day: 5 }, true],
    ] as const) {
      const child = await createGrant({ ...base, limits }, w.agent);
      const r = await verifyGrantChain([child, w.rootGrant], { resolveKey, now: NOW, card: helperCard });
      expect(r.ok, `${JSON.stringify(limits)}: ${r.reason}`).toBe(ok);
    }
  });

  it('requires iss = parent sub, a matching parent hash and the full chain', async () => {
    const { w, delegate, check } = await setup();
    expect(await check([await delegate({}, w.operator), w.rootGrant])).toMatchObject({ code: 'delegation_iss_mismatch' });
    expect(await check([await delegate({ parent: 'sha256:' + 'A'.repeat(43) }), w.rootGrant])).toMatchObject({ code: 'chain_broken' });
    expect(await check([await delegate()])).toMatchObject({ code: 'chain_incomplete' });
    expect(await check([w.rootGrant, await delegate()])).toMatchObject({ ok: false, code: 'chain_broken' });
    expect(await check([])).toMatchObject({ code: 'chain_empty' });
  });

  it('requires the root to be issued by the principal or operator', async () => {
    const { w, card, check } = await setup();
    // A grant the agent gives itself is validly signed, but not rooted in its principal.
    const selfGrant = await createGrant({ iat: NOW, exp: NOW + 60, sub: IDS.agent, scopes: ['message.send'] }, w.agent);
    expect(await check([selfGrant], card)).toMatchObject({ ok: false, code: 'untrusted_root' });
    const fromOperator = await createGrant({ iat: NOW, exp: NOW + 60, sub: IDS.agent, scopes: ['message.send'] }, w.operator);
    expect(await check([fromOperator], card)).toMatchObject({ ok: true });
  });

  it('enforces the card max_scopes and subject', async () => {
    const { w, card, check } = await setup();
    const tooWide = await createGrant({ iat: NOW, exp: NOW + 60, sub: IDS.agent, scopes: ['data.read:patients'] }, w.principal);
    expect(await check([tooWide], card)).toMatchObject({ code: 'exceeds_card_scopes' });
    expect(await check([w.rootGrant])).toMatchObject({ code: 'sub_mismatch' });
  });

  it('works without a card (signatures and delegation rules only)', async () => {
    const { w, delegate, helperCard, card } = await setup();
    const resolveKey = cardKeyResolver([card, helperCard], w.resolveKey);
    const r = await verifyGrantChain([await delegate(), w.rootGrant], { resolveKey, now: NOW });
    expect(r.ok).toBe(true);
  });
});
