import { describe, expect, it } from 'vitest';
import {
  approvalAssurance,
  checkTransaction,
  compareAmounts,
  createApproval,
  createGrant,
  createTransactionReceipt,
  decode,
  generateKeyPair,
  numberToDecimal,
  partyHash,
  staticResolver,
  transactionHash,
  txnDiff,
  validateApprovalRules,
  verify,
  type Signer,
  type Transaction,
} from '../src/index.js';

const NOW = 1_800_000_000;
const ORG = 'avow:acme.example:org:acme';
const MAKER = 'avow:acme.example:human:maker';
const BOSS = 'avow:acme.example:human:boss';

async function setup(limits: Record<string, unknown> | undefined) {
  const keys: Record<string, Signer> = {};
  const jwks: { keys: unknown[] } = { keys: [] };
  for (const id of [ORG, MAKER, BOSS]) {
    const { privateJwk, publicJwk } = await generateKeyPair();
    keys[id] = { privateJwk, kid: privateJwk.kid as string, iss: id };
    jwks.keys.push(publicJwk);
  }
  const grant = (sub: string, scopes: string[], l?: Record<string, unknown>) =>
    createGrant({ sub, scopes, exp: NOW + 86400, iat: NOW - 60, ...(l ? { limits: l } : {}) }, keys[ORG]!);
  const makerGrant = await grant(MAKER, ['payment.initiate'], limits);
  const bossGrant = await grant(BOSS, ['payment.approve']);
  const nonce = 'n-0123456789abcdef';
  const txn: Transaction = {
    action: 'payment.initiate',
    amount: { value: '5000', currency: 'INR' },
    beneficiary: { type: 'upi', hash: await partyHash('upi', 'abc@bank', nonce), name_hint: 'ABC' },
    purpose: 'vendor_payment',
    exp: NOW + 600,
    nonce,
  };
  const resolveKey = staticResolver({ 'acme.example': jwks as never });
  const submission = await createApproval({ decision: 'submit', txn, grant: makerGrant, iat: NOW - 30 }, keys[MAKER]!);
  const approve = (t = txn, extra: Record<string, unknown> = {}) =>
    createApproval({ decision: 'approve', txn: t, grant: bossGrant, iat: NOW - 20, auth: { amr: ['passkey'], auth_at: NOW - 40 }, ...extra }, keys[BOSS]!);
  const base = { submission, grants: [[makerGrant], [bossGrant]], trustedRoots: [ORG], resolveKey, now: NOW };
  return { keys, txn, submission, approve, base, resolveKey };
}

describe('amounts', () => {
  it('compares canonical decimals exactly', () => {
    expect(compareAmounts('100000', '100000')).toBe(0);
    expect(compareAmounts('100000.5', '100000')).toBe(1);
    expect(compareAmounts('99999.999999', '100000')).toBe(-1);
  });
  it('writes Core max_amount numbers as decimals, refusing exponents', () => {
    expect(numberToDecimal(100000)).toBe('100000');
    expect(numberToDecimal(2500.5)).toBe('2500.5');
    expect(numberToDecimal(1e21)).toBeNull();
    expect(numberToDecimal(-1)).toBeNull();
  });
});

describe('authentication', () => {
  it('never counts voice, and a passkey or two methods are high', () => {
    expect(approvalAssurance(['voice'])).toBeNull();
    expect(approvalAssurance(['voice', 'otp'])).toBe('low');
    expect(approvalAssurance(['passcode', 'otp'])).toBe('high');
    expect(approvalAssurance(['passkey'])).toBe('high');
    expect(approvalAssurance(['retina'])).toBeNull();
  });
});

describe('transactions', () => {
  it('lists changed fields in a fixed order', () => {
    const a = { action: 'x.y', amount: 1, beneficiary: 2, extra: 1 };
    expect(txnDiff(a, { ...a, amount: 9, beneficiary: 3, zz: 1 })).toEqual(['beneficiary', 'amount', 'zz']);
    expect(txnDiff(a, { ...a })).toEqual([]);
  });
  it('salts party hashes with the nonce', async () => {
    expect(await partyHash('upi', 'abc@bank', 'nonce-aaaaaaaaaaaa')).not.toBe(await partyHash('upi', 'abc@bank', 'nonce-bbbbbbbbbbbb'));
  });
  it('rejects bad rules', () => {
    expect(() => validateApprovalRules([{ currency: 'INR', count: 0 }])).toThrow(/count/);
    expect(() => validateApprovalRules([{ currency: 'INR', count: 1, over: '1.50' }])).toThrow(/over/);
    expect(() => validateApprovalRules([])).toThrow();
  });
});

describe('checkTransaction', () => {
  it('allows a transaction without rules and without approvals', async () => {
    const s = await setup(undefined);
    const r = await checkTransaction(s.txn, s.base);
    expect(r).toMatchObject({ ok: true, approvers: [], txn_hash: await transactionHash(s.txn) });
  });

  it('denies an amount no rule covers (fails closed)', async () => {
    const s = await setup({ approvals: [{ currency: 'INR', up_to: '1000', count: 1 }] });
    expect(await checkTransaction(s.txn, { ...s.base, approvals: [await s.approve()] })).toMatchObject({ ok: false, code: 'no_approval_rule' });
  });

  it('denies a currency no rule covers', async () => {
    const s = await setup({ approvals: [{ currency: 'USD', count: 1 }] });
    expect(await checkTransaction(s.txn, { ...s.base, approvals: [await s.approve()] })).toMatchObject({ ok: false, code: 'no_approval_rule' });
  });

  it('counts an approval for any role when the rule names none', async () => {
    const s = await setup({ approvals: [{ currency: 'INR', count: 1 }] });
    expect(await checkTransaction(s.txn, { ...s.base, approvals: [await s.approve()] })).toMatchObject({ ok: true, approvers: [{ id: BOSS }], rules: [0] });
  });

  it('honours a lower min_assurance and the auth age', async () => {
    const s = await setup({ approvals: [{ currency: 'INR', count: 1, min_assurance: 'low', max_auth_age_seconds: 10 }] });
    const otp = await s.approve(s.txn, { auth: { amr: ['otp'], auth_at: NOW - 25 } });
    expect(await checkTransaction(s.txn, { ...s.base, approvals: [otp] })).toMatchObject({ ok: true });
    const stale = await s.approve(s.txn, { auth: { amr: ['otp'], auth_at: NOW - 3600 } });
    expect(await checkTransaction(s.txn, { ...s.base, approvals: [stale] })).toMatchObject({ ok: false, code: 'auth_expired' });
  });

  it('refuses a submission that is not "submit"', async () => {
    const s = await setup(undefined);
    const fake = await createApproval({ decision: 'approve', txn: s.txn, grant: s.base.grants[0]![0]!, iat: NOW - 5 }, s.keys[MAKER]!);
    expect(await checkTransaction(s.txn, { ...s.base, submission: fake })).toMatchObject({ ok: false, code: 'invalid_payload' });
  });

  it('needs trusted roots', async () => {
    const s = await setup(undefined);
    expect(await checkTransaction(s.txn, { ...s.base, trustedRoots: [] })).toMatchObject({ ok: false, code: 'untrusted_root' });
  });

  it('refuses a malformed transaction', async () => {
    const s = await setup(undefined);
    const bad = { ...s.txn, amount: { value: '5,000', currency: 'INR' } };
    expect(await checkTransaction(bad, s.base)).toMatchObject({ ok: false, code: 'invalid_payload' });
  });

  it('signs approvals a verifier can read, with the txn_hash bound in', async () => {
    const s = await setup(undefined);
    const jws = await s.approve();
    const { payload } = await verify(jws, { resolveKey: s.resolveKey, now: NOW, expectTyp: 'avow-approval+jwt' });
    expect(payload.txn_hash).toBe(await transactionHash(s.txn));
    expect(payload.exp).toBe(s.txn.exp);
  });
});

describe('createTransactionReceipt', () => {
  it('records a denial with code, reason and fields, and no account data', async () => {
    const s = await setup({ approvals: [{ currency: 'INR', count: 1 }] });
    const changed = { ...s.txn, amount: { value: '50000', currency: 'INR' } };
    const r = await checkTransaction(changed, { ...s.base, approvals: [await s.approve()] });
    expect(r).toMatchObject({ ok: false, code: 'approval_mismatch', fields: ['amount'] });
    const receipt = await createTransactionReceipt(r, { signer: s.keys[ORG]! });
    const p = decode(receipt).payload as Record<string, any>;
    expect(p).toMatchObject({ action: 'payment.initiate', outcome: 'denied', detail: { code: 'approval_mismatch', fields: ['amount'], txn_hash: r.txn_hash } });
    expect(JSON.stringify(p)).not.toContain('abc@bank');
  });

  it('records an allowed payment as done with its approvals', async () => {
    const s = await setup({ approvals: [{ currency: 'INR', count: 1 }] });
    const ap = await s.approve();
    const r = await checkTransaction(s.txn, { ...s.base, approvals: [ap] });
    const receipt = await createTransactionReceipt(r, { signer: s.keys[ORG]!, execution_ref: 'UTR123' });
    const p = decode(receipt).payload as Record<string, any>;
    expect(p).toMatchObject({ outcome: 'done', detail: { approvals: [decode(ap).payload.jti], execution_ref: 'UTR123' } });
  });
});
