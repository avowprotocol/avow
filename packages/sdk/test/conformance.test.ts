import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  canonicalJson,
  cardKeyResolver,
  checkAction,
  checkTool,
  contactAllowed,
  hash,
  limitsWidening,
  toolDescriptionHash,
  memoryReplayStore,
  scopeAllowed,
  scopeCovers,
  staticResolver,
  verify,
  verifyGrantChain,
  verifyReceiptChain,
  verifyWitnessedReceipt,
  statusLabel,
  checkTransaction,
  transactionHash,
  partyHash,
  type CardPayload,
  type JwkSet,
  type KeyResolver,
} from '../src/index.js';

const dir = join(import.meta.dirname, '..', '..', '..', 'conformance');
const load = (name: string) => JSON.parse(readFileSync(join(dir, 'vectors', name), 'utf8'));

// What https://<domain>/.well-known/avow/jwks.json serves, for each test domain.
const domains: Record<string, JwkSet> = {};
for (const file of readdirSync(join(dir, 'keys', 'jwks'))) {
  domains[file.replace(/\.json$/, '')] = JSON.parse(readFileSync(join(dir, 'keys', 'jwks', file), 'utf8'));
}
const domainResolver = staticResolver(domains);

/** Domain keys for orgs, card keys for agents (the cards are verified first). */
async function resolverFor(file: { now: number; cards: string[] }): Promise<KeyResolver> {
  const cards: CardPayload[] = [];
  for (const jws of file.cards) cards.push((await verify(jws, { resolveKey: domainResolver, now: file.now, expectTyp: 'avow-card+jwt' })).payload);
  return cardKeyResolver(cards, domainResolver);
}

describe('conformance: verify.json', async () => {
  const file = load('verify.json');
  const resolveKey = await resolverFor(file);
  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const run = verify(v.jws, { resolveKey, now: v.now, ...(v.expect_typ ? { expectTyp: v.expect_typ } : {}) });
      if (v.expect.valid) await expect(run).resolves.toBeTruthy();
      else await expect(run).rejects.toMatchObject({ code: v.expect.error });
    });
  }
});

describe('conformance: grant-chains.json', async () => {
  const file = load('grant-chains.json');
  const resolveKey = await resolverFor(file);
  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const card = (await verify(v.card, { resolveKey, now: v.now, expectTyp: 'avow-card+jwt' })).payload;
      const r = await verifyGrantChain(v.chain, { resolveKey, now: v.now, card });
      expect({ ok: r.ok, error: r.code }).toEqual({ ok: v.expect.ok, error: v.expect.error });
      if (v.expect.effective_scopes) expect(r.effective?.scopes).toEqual(v.expect.effective_scopes);
      if (v.expect.effective_exp) expect(r.effective?.exp).toBe(v.expect.effective_exp);
      if (v.expect.effective_limits) expect(r.effective?.limits).toEqual(v.expect.effective_limits);
    });
  }
});

describe('conformance: check-action.json', async () => {
  const file = load('check-action.json');
  const resolveKey = await resolverFor(file);
  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const seen = memoryReplayStore();
      for (const [i, step] of v.steps.entries()) {
        const r = await checkAction({ ...step, resolveKey, seen });
        const got: Record<string, unknown> = { step: i, status: r.status };
        const want: Record<string, unknown> = { step: i, status: step.expect.status };
        if (step.expect.error) {
          got.error = r.code;
          want.error = step.expect.error;
        }
        if (step.expect.needs_confirmation !== undefined) {
          got.needs_confirmation = r.needsConfirmation;
          want.needs_confirmation = step.expect.needs_confirmation;
        }
        expect(got, r.reason).toEqual(want);
      }
    });
  }
});

describe('conformance: receipt-chains.json', async () => {
  const file = load('receipt-chains.json');
  const resolveKey = await resolverFor(file);
  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const r = await verifyReceiptChain(v.receipts, { resolveKey, now: file.now });
      expect({ ok: r.ok, brokenAt: r.brokenAt, error: r.code }).toEqual({ ok: v.expect.ok, brokenAt: v.expect.broken_at, error: v.expect.error });
      if (v.expect.head) expect(r.head).toBe(v.expect.head);
    });
  }
});

describe('conformance: witnessed-receipts.json (Core 0.3 §4.2, §8.2, §11.1)', async () => {
  const file = load('witnessed-receipts.json');
  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const r = await verifyWitnessedReceipt(v.receipt, { resolveKey: domainResolver, gatewayCard: v.gateway_card, subjectCard: v.subject_card, now: file.now });
      expect(r.ok ? { ok: true, label: r.label, gateway: r.gateway, subject: r.subject } : { ok: false, error: r.code }).toEqual(v.expect);
    });
  }
  for (const v of file.labels) {
    it(`${v.id}: ${v.description}`, async () => {
      const card = v.card ? (await verify(v.card, { resolveKey: domainResolver, now: file.now, expectTyp: 'avow-card+jwt' })).payload : null;
      expect(statusLabel({ card, revoked: !!v.revoked, stopped: !!v.stopped, reported: !!v.reported })).toBe(v.expect);
    });
  }
  for (const c of file.chains) {
    it(`${c.id}: ${c.description}`, async () => {
      const gw = (await verify(c.gateway_card, { resolveKey: domainResolver, now: file.now, expectTyp: 'avow-card+jwt' })).payload;
      const r = await verifyReceiptChain(c.receipts, { resolveKey: cardKeyResolver(gw, domainResolver), now: file.now });
      expect({ ok: r.ok, head: r.head }).toEqual(c.expect);
    });
  }
});

describe('conformance: banking.json (AP-0005, draft)', async () => {
  const file = load('banking.json');
  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const replay = memoryReplayStore();
      for (const n of v.used_nonces ?? []) await replay.putIfAbsent(`avow:txn:${n}`, 'used', file.now + 7200, file.now);
      const revoked: { iss: string; jti: string }[] = v.revoked ?? [];
      const r = await checkTransaction(v.txn, {
        submission: v.submission,
        approvals: v.approvals,
        grants: v.grants ?? file.grants,
        trustedRoots: file.trusted_roots,
        resolveKey: domainResolver,
        now: v.now ?? file.now,
        isRevoked: async (iss, jti) => revoked.some((x) => x.iss === iss && x.jti === jti),
        replay,
      });
      const got = r.ok ? { ok: true, approvers: r.approvers!.map((a) => a.id) } : { ok: false, error: r.code, ...(r.fields ? { fields: r.fields } : {}) };
      expect(got, r.reason).toEqual(v.expect);
    });
  }
  for (const v of file.txn_hashes) {
    it(`${v.id}: ${v.description}`, async () => {
      if (v.expect_error) await expect(transactionHash(v.txn)).rejects.toMatchObject({ code: v.expect_error });
      else expect(await transactionHash(v.txn)).toBe(v.expect);
    });
  }
  for (const v of file.party_hashes) {
    it(v.id, async () => expect(await partyHash(v.type, v.value, v.nonce)).toBe(v.expect));
  }
});

describe('conformance: hash.json', () => {
  const file = load('hash.json');
  for (const v of file.vectors) {
    it(v.id, async () => {
      const input = v.input_hex !== undefined ? Uint8Array.from(Buffer.from(v.input_hex, 'hex')) : v.input;
      expect(await hash(input)).toBe(v.expect);
    });
  }
});

describe('conformance: tools.json', async () => {
  const file = load('tools.json');
  const card = (await verify(file.card, { resolveKey: domainResolver, now: file.now, expectTyp: 'avow-card+jwt' })).payload;
  for (const v of file.canonical_json) {
    it(`canonical ${v.id}`, () => expect(canonicalJson(v.input)).toBe(v.expect));
  }
  for (const v of file.tool_hashes) {
    it(`tool hash ${v.id}`, async () => {
      expect(await hash(v.canonical)).toBe(v.expect);
      expect(await toolDescriptionHash(v.tool)).toBe(v.expect);
    });
  }
  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const r = await checkTool(card, v.tool, { server: v.server });
      expect({ ok: r.ok, error: r.code }).toEqual({ ok: v.expect.ok, error: v.expect.error });
    });
  }
});

describe('conformance: limits.json', () => {
  const file = load('limits.json');
  for (const v of file.limits_widening) {
    it(`widening ${v.id}`, () => expect(limitsWidening(v.child, v.parent) !== null).toBe(v.expect.widened));
  }
  for (const v of file.vectors) {
    it(`contact ${v.id}`, () => expect(contactAllowed(v.history, v.limit, file.now)).toBe(v.expect.allowed));
  }
});

describe('conformance: actions.json', () => {
  const file = load('actions.json');
  for (const v of file.scope_covers) {
    it(`covers ${v.id}`, () => expect(scopeCovers(v.granted, v.requested)).toBe(v.expect));
  }
  for (const v of file.deny) {
    it(`deny ${v.id}`, () => {
      // The deny rule from AP-0001, built from SDK scope functions. The TS SDK has no ActionGuard;
      // the Python conformance test runs these same vectors through the real guard.
      expect(scopeAllowed(v.scopes, v.action) && !scopeAllowed(v.deny, v.action)).toBe(v.expect_allowed);
    });
  }
});

describe('conformance: voice-passkey.json', async () => {
  const file = load('voice-passkey.json');
  const resolveKey = await resolverFor(file);
  const KNOWN_AMR = new Set(['voice', 'passcode', 'otp']);
  const RANK: Record<string, number> = { low: 1, medium: 2, high: 3 };
  const FORBIDDEN_DETAIL_KEYS = new Set(['pin', 'passcode', 'otp_code', 'raw_audio', 'audio', 'voiceprint']);

  const computeAssurance = (amr: string[]): string | null => {
    const known = new Set(amr.filter((m) => KNOWN_AMR.has(m)));
    if (known.size >= 2) return 'high';
    if (known.has('voice')) return 'medium';
    if (known.size === 1) return 'low';
    return null;
  };

  for (const v of file.assurance_levels) {
    it(`assurance ${v.id}`, () => expect(computeAssurance(v.amr)).toBe(v.expect));
  }

  it('receipt chain verifies and contains no raw secrets', async () => {
    const chain = file.receipts.map((r: { jws: string }) => r.jws);
    const res = await verifyReceiptChain(chain, { resolveKey, now: file.now + file.receipts.length });
    expect(res.ok, res.reason).toBe(true);
    for (const r of file.receipts) {
      const verified = await verify(r.jws, { resolveKey, now: file.now + file.receipts.length, expectTyp: 'avow-receipt+jwt' });
      const payload = verified.payload as unknown as { outcome: string; detail?: Record<string, unknown> };
      expect(payload.outcome).toBe(r.expect.outcome);
      const detail = payload.detail ?? {};
      for (const k of Object.keys(detail)) expect(FORBIDDEN_DETAIL_KEYS.has(k)).toBe(false);
      if (r.expect.assurance) expect(computeAssurance((detail.amr as string[]) ?? [])).toBe(r.expect.assurance);
      if (r.expect.code) expect(detail.code).toBe(r.expect.code);
    }
  });

  for (const v of file.checks) {
    it(`check ${v.id}: ${v.description}`, async () => {
      const seen = memoryReplayStore();
      for (const [i, step] of v.steps.entries()) {
        const req = step.requirement;
        const p = step.proof;
        let got: { ok: boolean; error?: string; assurance?: string };
        if (!p) got = { ok: false, error: 'auth_required' };
        else if (!p.auth_ref || !String(p.auth_ref).trim()) got = { ok: false, error: 'auth_failed' };
        else if (p.auth_at > step.now + 300 || step.now - p.auth_at > req.max_age_seconds) got = { ok: false, error: 'auth_expired' };
        else {
          const unique = Array.from(new Set(p.amr as string[]));
          const actual = computeAssurance(unique);
          if (req.required_amr.some((m: string) => !unique.includes(m)) || !actual) got = { ok: false, error: 'auth_insufficient' };
          else if (p.assurance && (!RANK[p.assurance] || RANK[p.assurance]! > RANK[actual]!)) got = { ok: false, error: 'auth_insufficient' };
          else if (RANK[actual]! < RANK[req.min_assurance]!) got = { ok: false, error: 'auth_insufficient' };
          else {
            const key = `avow:vp:${String(p.auth_ref).length}:${p.auth_ref}`;
            const prev = await seen.putIfAbsent(key, '1', p.auth_at + req.max_age_seconds, step.now);
            got = prev !== null ? { ok: false, error: 'auth_replay' } : { ok: true, assurance: actual };
          }
        }
        expect({ step: i, ...got }).toEqual({ step: i, ...step.expect });
      }
    });
  }
});
