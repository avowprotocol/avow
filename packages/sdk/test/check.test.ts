import { describe, expect, it } from 'vitest';
import {
  cardKeyResolver,
  checkAction,
  createEnvelope,
  createGrant,
  createIntent,
  decode,
  memoryReplayStore,
  type CardPayload,
  type IntentInput,
} from '../src/index.js';
import { IDS, NOW, world } from './helpers.js';

const RECEIVER = { type: 'avow' as const, value: IDS.receiver };

async function setup(worldOpts: Parameters<typeof world>[0] = {}) {
  const w = await world(worldOpts);
  const seen = memoryReplayStore();
  const resolveKey = cardKeyResolver([decode<CardPayload>(w.card).payload, decode<CardPayload>(w.helperCard).payload], w.resolveKey);
  const intent = (over: Partial<IntentInput> = {}) =>
    createIntent({ iat: NOW - 5, to: RECEIVER, purpose: 'appointment', channel: 'https', ref: 'lead-1', grant: w.rootGrant, on_behalf_of: IDS.principal, ...over }, w.agent);
  const send = async (o: { intent?: string; body?: string; action?: string; now?: number; grants?: string[]; signer?: typeof w.agent; card?: string; sentBody?: string; to?: typeof RECEIVER | { type: 'tel'; value: string }; country?: string; amount?: { value: number; currency: string } } = {}) => {
    const i = o.intent ?? (await intent());
    const grants = o.grants ?? [w.rootGrant];
    const env = await createEnvelope({ to: o.to ?? RECEIVER, intent: i, grant: grants[0]!, action: o.action ?? 'booking.request', body: o.body ?? '{"a":1}', iat: (o.now ?? NOW) - 1 }, o.signer ?? w.agent);
    return checkAction({
      envelope: env,
      intent: i,
      grants,
      card: o.card ?? w.card,
      body: o.sentBody ?? o.body ?? '{"a":1}',
      resolveKey,
      now: o.now ?? NOW,
      seen,
      ...(o.country ? { country: o.country } : {}),
      ...(o.amount ? { amount: o.amount } : {}),
    });
  };
  return { w, seen, intent, send, resolveKey };
}

describe('checkAction', () => {
  it('accepts a valid request and returns the verified objects', async () => {
    const { send } = await setup();
    const r = await send();
    expect(r.ok, r.reason).toBe(true);
    expect(r).toMatchObject({ status: 200, needsConfirmation: false });
    expect(r.intent?.purpose).toBe('appointment');
    expect(r.grant?.sub).toBe(IDS.agent);
  });

  it('checks body_hash against the received body', async () => {
    const { send } = await setup();
    expect(await send({ body: 'original', sentBody: 'changed' })).toMatchObject({ status: 401, code: 'body_mismatch' });
    expect(await send({ body: '', sentBody: '' })).toMatchObject({ status: 200 });
  });

  it('accepts byte bodies', async () => {
    const { w, intent, resolveKey } = await setup();
    const i = await intent();
    const body = new Uint8Array([1, 2, 3]);
    const envelope = await createEnvelope({ to: RECEIVER, intent: i, grant: w.rootGrant, action: 'message.send', body, iat: NOW }, w.agent);
    const r = await checkAction({ envelope, intent: i, grants: [w.rootGrant], card: w.card, body, resolveKey, now: NOW });
    expect(r.ok, r.reason).toBe(true);
  });

  it('rejects a replayed envelope (same jti) until it expires', async () => {
    const { w, intent, resolveKey, seen } = await setup();
    const i = await intent();
    const envelope = await createEnvelope({ to: RECEIVER, intent: i, grant: w.rootGrant, action: 'message.send', iat: NOW }, w.agent);
    const input = { envelope, intent: i, grants: [w.rootGrant], card: w.card, resolveKey, seen };
    expect(await checkAction({ ...input, now: NOW })).toMatchObject({ status: 200 });
    expect(await checkAction({ ...input, now: NOW + 1 })).toMatchObject({ status: 401, code: 'replay' });
    // Without a store, replays cannot be detected (documented).
    expect(await checkAction({ ...input, now: NOW + 1, seen: undefined })).toMatchObject({ status: 200 });
  });

  it('does not use up the jti of a rejected request', async () => {
    const { w, intent, resolveKey, seen } = await setup();
    const i = await intent();
    const envelope = await createEnvelope({ to: RECEIVER, intent: i, grant: w.rootGrant, action: 'message.send', body: 'b', iat: NOW }, w.agent);
    const input = { envelope, intent: i, grants: [w.rootGrant], card: w.card, resolveKey, seen, now: NOW };
    expect(await checkAction({ ...input, body: 'wrong' })).toMatchObject({ code: 'body_mismatch' });
    expect(await checkAction({ ...input, body: 'b' })).toMatchObject({ status: 200 });
  });

  it('detects a duplicate intent ref (409) but allows more actions under the same intent', async () => {
    const { send, intent } = await setup();
    const first = await intent({ jti: 'a' });
    expect(await send({ intent: first })).toMatchObject({ status: 200 });
    expect(await send({ intent: first })).toMatchObject({ status: 200 });
    expect(await send({ intent: await intent({ jti: 'b' }) })).toMatchObject({ status: 409, code: 'duplicate_intent' });
    expect(await send({ intent: await intent({ jti: 'c', ref: 'lead-2' }) })).toMatchObject({ status: 200 });
    // After the first intent expires, the ref may be used again.
    const later = NOW + 3700;
    expect(await send({ now: later, intent: await intent({ jti: 'd', iat: later - 5 }) })).toMatchObject({ status: 200 });
  });

  it('enforces scopes and confirm', async () => {
    const { send } = await setup();
    expect(await send({ action: 'payment.initiate' })).toMatchObject({ status: 403, code: 'scope_denied' });
    expect(await send({ action: 'booking.create' })).toMatchObject({ status: 200, needsConfirmation: true });
  });

  it('enforces intent purpose within the card purposes and the grant', async () => {
    const { send, intent } = await setup();
    expect(await send({ intent: await intent({ purpose: 'survey' }) })).toMatchObject({ status: 403, code: 'purpose_not_in_card' });
    expect(await send({ intent: await intent({ purpose: 'support' }) })).toMatchObject({ status: 403, code: 'purpose_not_allowed' });
  });

  it('enforces channels (card and grant)', async () => {
    const { send, intent } = await setup();
    expect(await send({ intent: await intent({ channel: 'sms' }) })).toMatchObject({ code: 'channel_not_allowed' });
    expect(await send({ intent: await intent({ channel: 'whatsapp' }) })).toMatchObject({ code: 'channel_not_allowed' });
    expect(await send({ intent: await intent({ channel: undefined }) })).toMatchObject({ code: 'channel_not_allowed' });
  });

  it('enforces hours in the grant time zone', async () => {
    const { send, intent } = await setup();
    const at = (h: number, m = 0) => NOW + ((h - 14) * 60 + m) * 60; // NOW is 14:00 IST
    for (const [time, ok] of [[at(9), true], [at(8, 59), false], [at(20, 59), true], [at(21), false]] as const) {
      const r = await send({ now: time, intent: await intent({ iat: time - 5, ref: `t${time}` }) });
      expect(r.ok, `${time}: ${r.reason}`).toBe(ok);
      if (!ok) expect(r.code).toBe('outside_hours');
    }
  });

  it('enforces countries from the phone number, or from an explicit country', async () => {
    const { send, intent } = await setup();
    const call = async (value: string, country?: string) =>
      send({ to: { type: 'tel', value }, intent: await intent({ to: { type: 'tel', value }, channel: 'voice', ref: value + (country ?? '') }), action: 'message.send', ...(country ? { country } : {}) });
    expect(await call('+447700900123')).toMatchObject({ status: 200 });
    expect(await call('+12025550123')).toMatchObject({ status: 403, code: 'country_not_allowed' });
    expect(await call('+12025550123', 'GB')).toMatchObject({ status: 200 });
    expect(await call('12345')).toMatchObject({ status: 403, code: 'country_not_allowed' });
  });

  it('enforces counterparties and max_amount', async () => {
    const allowed = { type: 'tel' as const, value: '+447700900123' };
    const { send, intent } = await setup({
      grant: { scopes: ['message.send', 'payment.initiate'], limits: { counterparties: [allowed], max_amount: { value: 1000, currency: 'INR' } } },
    });
    const to = (value: string) => ({ type: 'tel' as const, value });
    expect(await send({ to: allowed, intent: await intent({ to: allowed, ref: 'x1' }), action: 'message.send' })).toMatchObject({ status: 200 });
    expect(await send({ intent: await intent({ to: to('+447700900999'), ref: 'x2' }), action: 'message.send' })).toMatchObject({ code: 'counterparty_not_allowed' });
    const pay = (amount: { value: number; currency: string }, ref: string) => intent({ to: allowed, ref }).then((i) => send({ intent: i, action: 'payment.initiate', amount }));
    expect(await pay({ value: 999, currency: 'INR' }, 'p1')).toMatchObject({ status: 200 });
    expect(await pay({ value: 1001, currency: 'INR' }, 'p2')).toMatchObject({ code: 'amount_exceeded' });
    expect(await pay({ value: 1, currency: 'USD' }, 'p3')).toMatchObject({ code: 'amount_exceeded' });
  });

  it('binds envelope, intent, grant and card together', async () => {
    const { w, send, intent } = await setup();
    expect(await send({ signer: w.operator })).toMatchObject({ status: 401, code: 'issuer_mismatch' });
    expect(await send({ card: w.helperCard })).toMatchObject({ status: 401, code: 'issuer_mismatch' });
    expect(await send({ intent: await intent({ grant: 'sha256:' + 'B'.repeat(43) }) })).toMatchObject({ code: 'grant_mismatch' });
    expect(await send({ intent: await intent({ on_behalf_of: 'avow:else.example:org:else' }) })).toMatchObject({ status: 403, code: 'principal_mismatch' });
  });

  it('runs the grant chain rules for delegated grants', async () => {
    const { w, resolveKey } = await setup();
    const child = await createGrant({ iat: NOW, exp: NOW + 600, sub: IDS.helper, scopes: ['booking.request'], parent: w.rootGrant }, w.agent);
    const i = await createIntent({ iat: NOW, to: RECEIVER, purpose: 'appointment', channel: 'https' }, w.helper);
    const envelope = await createEnvelope({ to: RECEIVER, intent: i, grant: child, action: 'booking.request', iat: NOW }, w.helper);
    const r = await checkAction({ envelope, intent: i, grants: [child, w.rootGrant], card: w.helperCard, resolveKey, now: NOW });
    expect(r.ok, r.reason).toBe(true);
    const r2 = await checkAction({ envelope, intent: i, grants: [child], card: w.helperCard, resolveKey, now: NOW });
    expect(r2).toMatchObject({ status: 401, code: 'chain_incomplete' });
  });

  it('checks the audience when given', async () => {
    const { w, intent, resolveKey } = await setup();
    const i = await intent();
    const envelope = await createEnvelope({ to: RECEIVER, intent: i, grant: w.rootGrant, action: 'message.send', iat: NOW }, w.agent);
    const base = { envelope, intent: i, grants: [w.rootGrant], card: w.card, resolveKey, now: NOW };
    expect(await checkAction({ ...base, audience: IDS.receiver })).toMatchObject({ status: 200 });
    expect(await checkAction({ ...base, audience: 'avow:other.example:agent:x' })).toMatchObject({ status: 401, code: 'audience_mismatch' });
  });

  it('never throws on garbage input', async () => {
    const { resolveKey } = await setup();
    const r = await checkAction({ envelope: 'x', intent: 'y', grants: ['z'], card: 'nope', resolveKey });
    expect(r).toMatchObject({ ok: false, status: 401, code: 'malformed' });
    expect(r.reason).toMatch(/^card:/);
  });

  it('uses collision-free replay keys and skips already-expired entries', async () => {
    const { replayKeys } = await import('../src/replay.js');
    expect(replayKeys.intent('a:b', 'c')).not.toBe(replayKeys.intent('a', 'b:c'));
    expect(replayKeys.envelope('a:b', 'c')).not.toBe(replayKeys.envelope('a', 'b:c'));
    const store = memoryReplayStore();
    expect(await store.putIfAbsent('k-exp', '1', NOW, NOW)).toBeNull();
    expect(store.size()).toBe(0);
    expect(await store.putIfAbsent('k-live', '1', NOW + 1, NOW)).toBeNull();
    expect(store.size()).toBe(1);
    expect(await store.putIfAbsent('k-live', '2', NOW + 10, NOW)).toBe('1');
    expect(await store.putIfAbsent('k-live', '2', NOW + 10, NOW + 1)).toBeNull();
  });

  it('does not burn a new envelope jti when intent ref is rejected as duplicate_intent', async () => {
    const { w, intent, resolveKey, seen } = await setup();
    const { replayKeys } = await import('../src/replay.js');
    const first = await intent({ jti: 'i-1', ref: 'same-ref' });
    const dup = await intent({ jti: 'i-2', ref: 'same-ref' });
    const env1 = await createEnvelope({ to: RECEIVER, intent: first, grant: w.rootGrant, action: 'message.send', iat: NOW }, w.agent);
    const env2 = await createEnvelope({ to: RECEIVER, intent: dup, grant: w.rootGrant, action: 'message.send', iat: NOW }, w.agent);
    expect(await checkAction({ envelope: env1, intent: first, grants: [w.rootGrant], card: w.card, resolveKey, now: NOW, seen })).toMatchObject({ status: 200 });
    expect(await checkAction({ envelope: env2, intent: dup, grants: [w.rootGrant], card: w.card, resolveKey, now: NOW, seen })).toMatchObject({ status: 409, code: 'duplicate_intent' });
    const env2Payload = decode<{ iss: string; jti: string; exp: number }>(env2).payload;
    expect(await seen.putIfAbsent(replayKeys.envelope(env2Payload.iss, env2Payload.jti), '1', env2Payload.exp, NOW)).toBeNull();
  });
});
