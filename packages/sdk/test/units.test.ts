import { describe, expect, it } from 'vitest';
import {
  PURPOSES,
  SCOPES,
  callingCodeCountries,
  createReceipt,
  decode,
  hash,
  isValidScope,
  limitsWidening,
  memoryReplayStore,
  parseAvowId,
  scopeCovers,
  verifyReceiptChain,
  withinHours,
} from '../src/index.js';
import { IDS, NOW, makeSigner } from './helpers.js';

describe('parseAvowId', () => {
  it('parses valid IDs', () => {
    expect(parseAvowId('avow:voiceops.example:agent:mira')).toEqual({ domain: 'voiceops.example', kind: 'agent', name: 'mira' });
    expect(parseAvowId('avow:northwind.example:org:northwind-clinic')?.kind).toBe('org');
  });
  it.each(['avow:VoiceOps.example:agent:a', 'avow:voiceops.example:robot:a', 'avow:voiceops.example:agent:-a', 'voiceops.example:agent:a', 'avow:voiceops.example:agent:' + 'a'.repeat(64), 'avow:localhost:3000:agent:a', 42])(
    'rejects %s',
    (id) => expect(parseAvowId(id)).toBeNull(),
  );
});

describe('hash', () => {
  it('is sha256:<base64url> of UTF-8', async () => {
    expect(await hash('')).toBe('sha256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU');
    expect(await hash('abc')).toBe(await hash(new TextEncoder().encode('abc')));
  });
});

describe('scopes', () => {
  it('validates scope syntax', () => {
    for (const s of ['message.send', 'data.read:patients', 'booking.*', 'agent.delegate']) expect(isValidScope(s)).toBe(true);
    for (const s of ['message', 'Message.send', '*', 'booking.*.x', 'data.read:']) expect(isValidScope(s)).toBe(false);
  });
  it('covers by equality, wildcard and resource', () => {
    expect(scopeCovers('booking.*', 'booking.request')).toBe(true);
    expect(scopeCovers('booking.*', 'booking.request.urgent')).toBe(true);
    expect(scopeCovers('data.*', 'data.read:patients')).toBe(true);
    expect(scopeCovers('data.read', 'data.read:patients')).toBe(true);
    expect(scopeCovers('data.read:patients', 'data.read')).toBe(false);
    expect(scopeCovers('data.read:patients', 'data.read:billing')).toBe(false);
    expect(scopeCovers('booking.request', 'booking.*')).toBe(false);
    expect(scopeCovers('booking.*', 'bookingx.request')).toBe(false);
  });
  it('exports the constants', () => {
    expect(PURPOSES).toContain('sales_followup');
    expect(SCOPES).toContain('message.send');
  });
});

describe('hours', () => {
  const day = { tz: 'Asia/Kolkata', from: '09:00', to: '21:00' };
  it('uses the grant time zone, from inclusive and to exclusive', () => {
    expect(withinHours(NOW, day)).toBe(true); // 14:00 IST
    expect(withinHours(NOW + 7 * 3600, day)).toBe(false); // 21:00 IST
    expect(withinHours(NOW - 5 * 3600, day)).toBe(true); // 09:00 IST
  });
  it('supports windows across midnight', () => {
    const night = { tz: 'Asia/Kolkata', from: '22:00', to: '06:00' };
    expect(withinHours(NOW, night)).toBe(false);
    expect(withinHours(NOW + 10 * 3600, night)).toBe(true); // 00:00 IST
    expect(limitsWidening({ hours: { tz: 'Asia/Kolkata', from: '23:00', to: '01:00' } }, { hours: night })).toBeNull();
    expect(limitsWidening({ hours: { tz: 'Asia/Kolkata', from: '05:00', to: '07:00' } }, { hours: night })).toMatch(/outside/);
  });
});

describe('countries', () => {
  it('maps calling codes to countries (longest prefix)', () => {
    expect(callingCodeCountries('+91 00000 00000')).toEqual(['IN']);
    expect(callingCodeCountries('+447700900123')).toContain('GB');
    expect(callingCodeCountries('+18765550123')).toEqual(['JM']);
    expect(callingCodeCountries('+12125550123')).toEqual(['US', 'CA']);
    expect(callingCodeCountries('+77011234567')).toEqual(['KZ']);
    expect(callingCodeCountries('+60 3 0000 0000')).toEqual(['MY']);
    expect(callingCodeCountries('7700900123')).toBeNull();
  });
});

describe('limitsWidening', () => {
  it('lets a child omit limits (they are inherited) and treats null as unrestricted', () => {
    expect(limitsWidening({}, { channels: ['voice'] })).toBeNull();
    expect(limitsWidening({ channels: ['voice'] }, { channels: null })).toBeNull();
  });
  it('refuses to change limits it cannot compare', () => {
    expect(limitsWidening({ mandate_ref: 'b' }, { mandate_ref: 'a' })).toMatch(/cannot be compared/);
    expect(limitsWidening({ mandate_ref: 'a' }, { mandate_ref: 'a' })).toBeNull();
  });
});

describe('memoryReplayStore', () => {
  it('remembers keys until exp', async () => {
    const s = memoryReplayStore();
    expect(await s.putIfAbsent('k', 'v1', 100, 10)).toBeNull();
    expect(await s.putIfAbsent('k', 'v2', 100, 50)).toBe('v1');
    expect(await s.putIfAbsent('k', 'v3', 200, 100)).toBeNull();
  });
});

describe('verifyReceiptChain', () => {
  it('verifies a chain and detects tampering', async () => {
    const agent = await makeSigner(IDS.agent);
    const resolveKey = async (_iss: string, kid: string) => (kid === agent.kid ? agent.publicJwk : null);
    const r: string[] = [];
    for (let i = 0; i < 3; i++) r.push(await createReceipt({ iat: NOW, action: 'message.send', outcome: 'done' }, agent, r[i - 1]));
    expect(await verifyReceiptChain(r, { resolveKey, now: NOW })).toMatchObject({ ok: true, head: await hash(r[2]!) });
    const swapped = await createReceipt({ iat: NOW, action: 'message.send', outcome: 'denied' }, agent, r[0]);
    expect(await verifyReceiptChain([r[0]!, swapped, r[2]!], { resolveKey, now: NOW })).toMatchObject({ ok: false, brokenAt: 2, code: 'prev_mismatch' });
    expect(await verifyReceiptChain([r[0]!, r[2]!], { resolveKey, now: NOW })).toMatchObject({ ok: false, brokenAt: 1, code: 'seq_gap' });
    expect(await verifyReceiptChain([], { resolveKey })).toMatchObject({ ok: false });
  });

  it('refuses a receipt signed by anyone but the log owner', async () => {
    const agent = await makeSigner(IDS.agent);
    const other = await makeSigner(IDS.helper);
    const resolveKey = async (_iss: string, kid: string) => [agent, other].find((s) => s.kid === kid)?.publicJwk ?? null;
    const r1 = await createReceipt({ iat: NOW, action: 'message.send', outcome: 'done' }, agent);
    const r2 = await createReceipt({ iat: NOW, action: 'message.send', outcome: 'done' }, agent, r1);
    expect(await verifyReceiptChain([r1, r2], { resolveKey, now: NOW })).toMatchObject({ ok: true });
    const appended = await createReceipt({ iat: NOW, action: 'message.send', outcome: 'done' }, other, r2);
    expect(decode(appended).payload).toMatchObject({ iss: IDS.helper, log: IDS.agent, seq: 3 });
    expect(await verifyReceiptChain([r1, r2, appended], { resolveKey, now: NOW })).toMatchObject({ ok: false, brokenAt: 2, code: 'issuer_mismatch' });
    const forged = await createReceipt({ iat: NOW, log: IDS.agent, action: 'message.send', outcome: 'done' }, other);
    expect(await verifyReceiptChain([forged], { resolveKey, now: NOW })).toMatchObject({ ok: false, brokenAt: 0, code: 'issuer_mismatch' });
  });
});
