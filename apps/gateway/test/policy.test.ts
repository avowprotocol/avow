import { describe, expect, it } from 'vitest';
import { hashRef } from '@avowprotocol/sdk';
import { checkAction, checkCall, dayStart, type CallState } from '../src/policy.js';
import { AGENT_ID, GATEWAY_ID, nowS, world } from './fixtures.js';

const TO = '+919876543210';
const call = { to: TO, purpose: 'appointment', direction: 'outbound' as const, personHash: 'sha256:person' };

function state(over: Partial<CallState> = {}): CallState {
  return {
    now: nowS(), isStopped: async () => false, isRevoked: async () => false, isOptedOut: async () => false,
    countContacts: async () => 0, personContacts: async () => [], ...over,
  };
}
const reason = (d: { result: string; reason?: string }) => (d.result === 'allow' ? 'allow' : d.reason);

describe('policy: calls', () => {
  it('allows a call inside the grant', async () => {
    const w = await world();
    expect(reason(await checkCall(w.agent, call, state()))).toBe('allow');
  });

  it('Stop always wins, even over revocation and every other reason', async () => {
    const w = await world({ scopes: ['booking.create'] });
    const st = state({ isStopped: async () => true, isRevoked: async () => true });
    expect(reason(await checkCall(w.agent, call, st))).toBe('stopped');
    expect(reason(await checkAction(w.agent, { action: 'payment.initiate' }, st))).toBe('stopped');
  });

  it('revoked card or grant, and fails closed when revocation cannot be checked', async () => {
    const w = await world();
    expect(reason(await checkCall(w.agent, call, state({ isRevoked: async (_iss, jti) => jti === w.agent.grantPayloads[0]!.jti })))).toBe('revoked');
    expect(reason(await checkCall(w.agent, call, state({ isRevoked: async (_iss, jti) => jti === w.agent.card.jti })))).toBe('revoked');
    expect(reason(await checkCall(w.agent, call, state({ isRevoked: async () => { throw new Error('down'); } })))).toBe('revocation_unavailable');
  });

  it('expired grant', async () => {
    const t = nowS();
    const w = await world({ grantExp: t + 600, now: t });
    expect(reason(await checkCall(w.agent, call, state({ now: t + 601 })))).toBe('expired');
  });

  it('scope, purpose (card and grant), channel', async () => {
    expect(reason(await checkCall((await world({ scopes: ['booking.create'] })).agent, call, state()))).toBe('scope_denied');
    const w = await world({ limits: { purposes: ['support'] } });
    expect(reason(await checkCall(w.agent, { ...call, purpose: 'sales_cold' }, state()))).toBe('purpose_not_in_card');
    expect(reason(await checkCall(w.agent, call, state()))).toBe('purpose_not_allowed');
    expect(reason(await checkCall(w.agent, { ...call, purpose: 'support' }, state()))).toBe('allow');
    expect(reason(await checkCall((await world({ limits: { channels: ['whatsapp'] } })).agent, call, state()))).toBe('channel_not_allowed');
  });

  it('hours in the grant time zone', async () => {
    const t = Date.UTC(2027, 0, 5, 4, 0, 0) / 1000; // 09:30 in Kolkata
    const w = await world({ limits: { hours: { tz: 'Asia/Kolkata', from: '09:00', to: '21:00' } }, now: t, grantExp: t + 86400 * 30 });
    expect(reason(await checkCall(w.agent, call, state({ now: t })))).toBe('allow');
    expect(reason(await checkCall(w.agent, call, state({ now: t + 12 * 3600 })))).toBe('outside_hours'); // 21:30
  });

  it('countries from the calling code, and listed counterparties', async () => {
    const w = await world({ limits: { countries: ['IN'] } });
    expect(reason(await checkCall(w.agent, call, state()))).toBe('allow');
    expect(reason(await checkCall(w.agent, { ...call, to: '+447700900123' }, state()))).toBe('country_not_allowed');
    const w2 = await world({ limits: { counterparties: [{ type: 'tel', hash: await hashRef('+919800000001') }] } });
    expect(reason(await checkCall(w2.agent, { ...call, to: '+919800000001' }, state()))).toBe('allow');
    expect(reason(await checkCall(w2.agent, call, state()))).toBe('counterparty_not_allowed');
  });

  it('opt-outs and contact limits apply to outbound calls only', async () => {
    const w = await world({ limits: { max_contacts_per_day: 2, max_contacts_per_person: { count: 1, days: 7 } } });
    expect(reason(await checkCall(w.agent, call, state({ isOptedOut: async () => true })))).toBe('opted_out');
    expect(reason(await checkCall(w.agent, call, state({ countContacts: async () => 2 })))).toBe('limit_exceeded');
    expect(reason(await checkCall(w.agent, call, state({ personContacts: async () => [nowS() - 3600] })))).toBe('limit_exceeded');
    expect(reason(await checkCall(w.agent, { ...call, direction: 'inbound' }, state({ isOptedOut: async () => true, countContacts: async () => 9 })))).toBe('allow');
  });

  it('dayStart counts from local midnight', () => {
    const t = Date.UTC(2027, 0, 5, 20, 0, 0) / 1000; // 01:30 next day in Kolkata
    expect(dayStart(t, 'Asia/Kolkata')).toBe(t - 5400);
    expect(dayStart(t)).toBe(Date.UTC(2027, 0, 5) / 1000);
  });
});

describe('policy: actions', () => {
  it('scope, channel, amount and approval', async () => {
    const w = await world({ limits: { channels: ['voice', 'whatsapp'], max_amount: { value: 500, currency: 'INR' } }, confirm: ['payment.initiate'] });
    const st = state();
    expect(reason(await checkAction(w.agent, { action: 'message.send:whatsapp' }, st))).toBe('allow');
    expect(reason(await checkAction(w.agent, { action: 'message.send:sms' }, st))).toBe('scope_denied');
    expect(reason(await checkAction(w.agent, { action: 'booking.create', amount: { value: 900, currency: 'INR' } }, st))).toBe('amount_exceeded');
    expect(reason(await checkAction(w.agent, { action: 'booking.create', amount: { value: 100, currency: 'USD' } }, st))).toBe('amount_exceeded');
    expect(reason(await checkAction(w.agent, { action: 'payment.initiate', amount: { value: 100, currency: 'INR' } }, st))).toBe('approval_required');
    const w2 = await world({ limits: { channels: ['voice'] } });
    expect(reason(await checkAction(w2.agent, { action: 'message.send:whatsapp' }, st))).toBe('channel_not_allowed');
  });
});

describe('loading an agent', () => {
  it('needs custody naming this gateway, and the agent key in the card', async () => {
    const w = await world({ custody: null });
    await expect(w.load()).rejects.toThrow(/custody/);
    const w2 = await world({ custody: 'avow:clinic.example:machine:other-gateway' });
    await expect(w2.load()).rejects.toThrow(GATEWAY_ID);
    const w3 = await world();
    expect(w3.agent.id).toBe(AGENT_ID);
    expect(w3.agent.grantHash).toMatch(/^sha256:/);
  });
});
