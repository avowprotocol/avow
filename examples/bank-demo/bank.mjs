// Northstar Bank (demo): a fictional bank whose payment system only runs a payment after the
// "Avow gate" says yes. Every decision comes from the real Avow SDK (AP-0005 checkTransaction,
// Core checkAction); this file only sets up synthetic people, keys, accounts and attacks.
//
// Synthetic data only. Simulated passkeys (the server signs for each person). Not a production system.
import { randomUUID } from 'node:crypto';
import {
  checkAction,
  checkTransaction,
  createApproval,
  createCard,
  createEnvelope,
  createGrant,
  createIntent,
  createReceipt,
  createTransactionReceipt,
  decode,
  generateKeyPair,
  memoryReplayStore,
  partyHash,
  staticResolver,
  verifyReceiptChain,
} from '@avowprotocol/sdk';

export const DOMAIN = 'northstar.example';
const BANK = `avow:${DOMAIN}:org:northstar-bank`;
const ID = {
  bank: BANK,
  maker: `avow:${DOMAIN}:human:asha-finance-exec`,
  manager: `avow:${DOMAIN}:human:ravi-manager`,
  director: `avow:${DOMAIN}:human:meera-director`,
  clerk: `avow:${DOMAIN}:human:karan-clerk`,
  sig1: `avow:${DOMAIN}:human:signatory-1`,
  sig2: `avow:${DOMAIN}:human:signatory-2`,
  assistant: `avow:${DOMAIN}:agent:banking-assistant`,
  payapp: `avow:${DOMAIN}:machine:payments-app`,
  partner: `avow:${DOMAIN}:machine:partner-fintech-app`,
};
const ATTACKER = 'avow:attacker.example:org:attacker';
const DAY = 86400;

/** People and their roles, as shown in the UI. Approval authority lives in each person's grant. */
export const PEOPLE = {
  maker: { name: 'Asha', title: 'Finance executive (maker)', role: null },
  manager: { name: 'Ravi', title: 'Finance manager', role: 'manager', limit: 100000 },
  director: { name: 'Meera', title: 'Director', role: 'director', limit: 2500000 },
  sig1: { name: 'Signatory 1', title: 'Authorised signatory', role: 'signatory' },
  sig2: { name: 'Signatory 2', title: 'Authorised signatory', role: 'signatory' },
  clerk: { name: 'Karan', title: 'Clerk (can view accounts only)', role: null },
};

/** Approval rules of the company, in the maker's grant (AP-0005 limits.approvals). All matching rules apply. */
export const RULES = [
  { currency: 'INR', up_to: '100000', count: 1, roles: ['manager', 'director'] },
  { currency: 'INR', over: '100000', count: 1, roles: ['director'] },
  { currency: 'INR', over: '1000000', count: 2, roles: ['signatory'] },
];
const MAKER_MAX = 5000000; // ₹50,00,000

const BENEFICIARIES = {
  abc: { name: 'ABC Technologies (demo)', account: 'NSTB0000123:000123456789' },
  sunrise: { name: 'Sunrise Supplies (demo)', account: 'NSTB0000456:000456789012' },
  xyz: { name: 'XYZ Enterprises (attacker)', account: 'ATKR0000999:999888777666' },
};
const DEBIT = { name: 'Acme Traders Pvt Ltd, current account (demo)', account: 'NSTB0000001:000000000001' };
const OPENING_BALANCE = 50000000; // ₹5,00,00,000

/** ₹2,00,000 (Indian grouping). */
export function inr(n) {
  const v = Number(n);
  const [whole, frac] = Math.abs(v).toFixed(2).split('.');
  const last3 = whole.slice(-3);
  const rest = whole.slice(0, -3).replace(/\B(?=(\d{2})+(?!\d))/g, ',');
  return `${v < 0 ? '-' : ''}₹${rest ? `${rest},${last3}` : last3}${frac === '00' ? '' : `.${frac}`}`;
}
const mask = (acct) => `XXXX${acct.slice(-4)}`;

// ---- Check stages, for the step tables ----------------------------------------------------------

const TXN_STAGES = [
  'Transaction is complete and not expired',
  "Maker's signature, on exactly this payment",
  "Maker's authority (scope and limit)",
  'Each approval: signature, same transaction, right person',
  'Approval rules and passkey strength',
  'Not run before (replay)',
];
function txnStage(code, reason = '') {
  if (code === 'txn_expired' || (code === 'invalid_payload' && !/^(submission|approval\[|maker)/.test(reason))) return 0;
  if (/^submission/.test(reason) || /maker submitted/.test(reason)) return 1;
  if (/^maker/.test(reason) || ['chain_empty', 'untrusted_root', 'sub_mismatch', 'scope_denied', 'amount_exceeded'].includes(code)) return 2;
  if (/^approval\[/.test(reason) || ['self_approval', 'duplicate_approver', 'approver_not_authorised', 'approver_limit_exceeded', 'approval_rejected'].includes(code)) return 3;
  if (['approval_missing', 'no_approval_rule', 'auth_required', 'auth_insufficient', 'auth_expired'].includes(code)) return 4;
  if (code === 'replay') return 5;
  return 1;
}

const ACTION_STAGES = [
  'Identity: card signed by the bank',
  'Signatures: intent and envelope',
  'Binding: same sender, intent, grant and body',
  'Permission: grant chain, not revoked',
  'Scope and limits',
  'Not sent before (replay)',
];
function actionStage(code, reason = '') {
  if (/^card/.test(reason)) return 0;
  if (/^(intent|envelope)/.test(reason)) return 1;
  if (['issuer_mismatch', 'intent_mismatch', 'grant_mismatch', 'body_mismatch', 'audience_mismatch'].includes(code)) return 2;
  if (/^chain|grant/.test(code) || code === 'revoked' || code === 'untrusted_root') return 3;
  if (code === 'replay' || code === 'duplicate_intent') return 5;
  return 4;
}

function stepsFrom(stages, failedAt, code) {
  return stages.map((check, i) => ({
    check,
    result: failedAt === null || i < failedAt ? 'Passed' : i === failedAt ? `Failed: ${code}` : 'Not checked',
  }));
}

// ---- The bank ------------------------------------------------------------------------------------

export async function createBank(opts = {}) {
  const clock = opts.now ?? (() => Math.floor(Date.now() / 1000));
  const keys = {};
  for (const k of [...Object.keys(ID), 'attacker']) keys[k] = await generateKeyPair();
  const signer = (k) => ({ privateJwk: keys[k].privateJwk, kid: keys[k].kid, iss: k === 'attacker' ? ATTACKER : ID[k] });
  // The bank's domain key set: the bank itself and its people. Agents' keys are in their cards.
  const jwks = { keys: ['bank', 'maker', 'manager', 'director', 'clerk', 'sig1', 'sig2'].map((k) => keys[k].publicJwk) };
  const resolveKey = staticResolver({ [DOMAIN]: jwks });

  const t0 = clock();
  const grant = (k, scopes, limits) =>
    createGrant({ sub: ID[k], iat: t0 - 60, exp: t0 + 365 * DAY, jti: `grant-${k}`, scopes, ...(limits ? { limits } : {}) }, signer('bank'));
  const grants = {
    maker: await grant('maker', ['payment.initiate'], { max_amount: { value: MAKER_MAX, currency: 'INR' }, approvals: RULES }),
    manager: await grant('manager', ['payment.approve:manager'], { max_amount: { value: 100000, currency: 'INR' } }),
    director: await grant('director', ['payment.approve:director'], { max_amount: { value: 2500000, currency: 'INR' } }),
    clerk: await grant('clerk', ['data.read:accounts']),
    sig1: await grant('sig1', ['payment.approve:signatory']),
    sig2: await grant('sig2', ['payment.approve:signatory']),
    assistant: await grant('assistant', ['data.read:accounts', 'payment.prepare'], { max_amount: { value: 50000, currency: 'INR' }, purposes: ['payment_initiate', 'support'] }),
    payapp: await grant('payapp', ['data.read:payments'], { max_actions_per_minute: 5 }),
    partner: await grant('partner', ['data.read:payments']),
  };
  const operator = { id: BANK, name: 'Northstar Bank (demo)', domain: DOMAIN };
  const card = (k, kind, name, ai, scopes, purposes) =>
    createCard({ sub: ID[k], iat: t0 - 60, exp: t0 + 365 * DAY, kind, name, ai, operator, purposes, max_scopes: scopes, keys: { keys: [keys[k].publicJwk] } }, signer('bank'));
  const cards = {
    assistant: await card('assistant', 'agent', 'Northstar banking assistant (demo)', true, ['data.read:accounts', 'payment.prepare'], ['payment_initiate', 'support']),
    payapp: await card('payapp', 'machine', 'Acme payments app (demo)', false, ['data.read:payments'], ['data_exchange']),
    partner: await card('partner', 'machine', 'Partner fintech app (demo)', false, ['data.read:payments'], ['data_exchange']),
  };
  const ALL_CHAINS = ['maker', 'manager', 'director', 'clerk', 'sig1', 'sig2'].map((k) => [grants[k]]);

  // Mutable state
  let state;
  const reset = () => {
    state = {
      balance: OPENING_BALANCE,
      ledger: [],
      payments: new Map(),
      receipts: [],
      revoked: [],
      replay: memoryReplayStore(),
      seen: memoryReplayStore(),
      rate: new Map(),
    };
  };
  reset();
  const isRevoked = async (iss, jti) => state.revoked.some((r) => r.iss === iss && r.jti === jti);

  // One operation at a time, so the receipt chain stays in order.
  let queue = Promise.resolve();
  const serial = (fn) => {
    const run = queue.then(fn, fn);
    queue = run.catch(() => {});
    return run;
  };

  async function addReceipt(jws) {
    state.receipts.push(jws);
    if (state.receipts.length > 2000) state.receipts.splice(0, state.receipts.length - 2000);
    return jws;
  }
  const lastReceipt = () => state.receipts.at(-1);

  async function buildTxn(beneficiaryKey, amount, { purpose = 'invoice_payment', reference, exp } = {}) {
    const b = BENEFICIARIES[beneficiaryKey];
    if (!b) throw new Error('unknown beneficiary');
    const nonce = `txn-${randomUUID()}`;
    return {
      action: 'payment.initiate',
      amount: { value: String(amount), currency: 'INR' },
      beneficiary: { type: 'account', hash: await partyHash('account', b.account, nonce), name_hint: b.name, mask: mask(b.account) },
      debit: { type: 'account', hash: await partyHash('account', DEBIT.account, nonce), name_hint: DEBIT.name, mask: mask(DEBIT.account) },
      purpose,
      reference: reference ?? `INV-${Math.floor(1000 + Math.random() * 9000)}`,
      exp: exp ?? clock() + 3600,
      nonce,
    };
  }
  const passkey = (iat) => ({ amr: ['passkey'], auth_at: iat - 20, auth_ref: `simulated-passkey-${randomUUID().slice(0, 8)}` });
  const submit = (txn, who = 'maker', extra = {}) => createApproval({ decision: 'submit', txn, grant: grants[who === 'attacker' ? 'maker' : who], ...extra }, signer(who));
  const approve = (who, txn, extra = {}) => {
    const iat = extra.iat ?? clock();
    const role = PEOPLE[who]?.role ?? extra.role;
    return createApproval({ decision: 'approve', txn, grant: grants[who], iat, auth: passkey(iat), ...(role ? { role } : {}), ...extra }, signer(who));
  };

  /** The Avow gate for payments: checkTransaction, a signed receipt, and the ledger only on yes. */
  async function gatePayment(txn, submission, approvals, { execute = true, label } = {}) {
    const r = await checkTransaction(txn, { submission, approvals, grants: ALL_CHAINS, trustedRoots: [BANK], resolveKey, isRevoked, replay: state.replay, now: clock() });
    let receipt = null;
    let executionRef;
    if (r.ok && execute) {
      executionRef = `NSTB-${Date.now().toString(36).toUpperCase()}`;
      state.balance -= Number(txn.amount.value);
      state.ledger.push({ ref: executionRef, at: clock(), amount: Number(txn.amount.value), to: txn.beneficiary.name_hint, mask: txn.beneficiary.mask });
    }
    if (r.txn_hash) {
      receipt = await addReceipt(
        await createTransactionReceipt(r, { signer: signer('bank'), prev: lastReceipt(), ...(executionRef ? { execution_ref: executionRef } : {}), display: label ?? `${inr(txn.amount.value)} to ${txn.beneficiary.name_hint}` }),
      );
    }
    const failedAt = r.ok ? null : txnStage(r.code, r.reason);
    const steps = stepsFrom(TXN_STAGES, failedAt, r.code);
    if (r.fields) {
      for (const f of ['beneficiary', 'amount', 'debit', 'purpose', 'reference', 'exp']) {
        steps.push({ check: `  ${f[0].toUpperCase()}${f.slice(1)} as approved`, result: r.fields.includes(f) ? 'Mismatch' : 'Match' });
      }
    }
    return { decision: r.ok ? 'ALLOW' : 'DENY', code: r.code ?? null, reason: r.reason ?? null, fields: r.fields ?? null, steps, receipt: receipt && summary(receipt), executionRef: executionRef ?? null };
  }

  /** The Avow gate for API and agent requests: Core checkAction, plus the bank's own rate counter. */
  async function gateAction(who, action, { amount, purpose = 'data_exchange', body = '{}', label } = {}) {
    const now = clock();
    const to = { type: 'avow', value: BANK };
    const intent = await createIntent({ to, purpose, purpose_text: label ?? action, grant: grants[who] }, signer(who));
    const envelope = await createEnvelope({ to, intent, grant: grants[who], action, body }, signer(who));
    const g = decode(grants[who]).payload;
    // Rate limit: the grant says how many requests per minute; counting them is the bank gate's job
    // (demo code, not an SDK check). Same code as the SDK's ActionGuard uses on the agent side.
    const perMin = g.limits?.max_actions_per_minute;
    let r;
    let rateStep = null;
    if (perMin) {
      const hits = (state.rate.get(who) ?? []).filter((t) => t > now - 60);
      if (hits.length >= perMin) {
        r = { ok: false, code: 'rate_limited', reason: `more than ${perMin} requests in one minute from ${ID[who]}` };
        rateStep = `Failed: rate_limited`;
      } else {
        hits.push(now);
        state.rate.set(who, hits);
        rateStep = 'Passed';
      }
    }
    if (!r) r = await checkAction({ envelope, intent, grants: [grants[who]], card: cards[who], body, resolveKey, now, seen: state.seen, audience: BANK, isRevoked, ...(amount ? { amount: { value: amount, currency: 'INR' } } : {}) });
    const receipt = await addReceipt(
      await createReceipt(
        {
          action,
          outcome: r.ok ? 'done' : 'denied',
          envelope,
          intent,
          grant: grants[who],
          subject: ID[who],
          ...(r.ok ? {} : { detail: { code: r.code, reason: r.reason } }),
          display: label ?? action,
        },
        signer('bank'),
        lastReceipt(),
      ),
    );
    const steps = rateStep === 'Failed: rate_limited'
      ? [{ check: 'Bank gate: requests per minute (demo code)', result: rateStep }, ...ACTION_STAGES.map((check) => ({ check, result: 'Not checked' }))]
      : [...(rateStep ? [{ check: 'Bank gate: requests per minute (demo code)', result: rateStep }] : []), ...stepsFrom(ACTION_STAGES, r.ok ? null : actionStage(r.code, r.reason), r.code)];
    return { decision: r.ok ? 'ALLOW' : 'DENY', code: r.code ?? null, reason: r.reason ?? null, fields: null, steps, receipt: summary(receipt) };
  }

  function summary(jws) {
    const p = decode(jws).payload;
    return { seq: p.seq, action: p.action, outcome: p.outcome, code: p.detail?.code ?? null, display: p.display ?? null, txn_hash: p.detail?.txn_hash ?? null, at: p.iat, jws };
  }

  // ---- Interactive payments -------------------------------------------------------------------

  async function makePayment({ beneficiary, amount, purpose }) {
    const amt = Number(amount);
    if (!Number.isInteger(amt) || amt <= 0 || amt > 100000000) throw Object.assign(new Error('amount must be a whole number of rupees between 1 and 10,00,00,000'), { status: 400 });
    if (!BENEFICIARIES[beneficiary] || beneficiary === 'xyz') throw Object.assign(new Error('choose ABC Technologies or Sunrise Supplies'), { status: 400 });
    if (state.payments.size >= 200) throw Object.assign(new Error('too many payments in this demo; press Reset'), { status: 429 });
    const txn = await buildTxn(beneficiary, amt, { purpose: purpose === 'salary' ? 'salary' : 'invoice_payment' });
    const id = `P${String(state.payments.size + 1).padStart(3, '0')}`;
    state.payments.set(id, { id, txn, submission: await submit(txn), approvals: [], approvedBy: [], status: 'waiting', last: null });
    return paymentView(state.payments.get(id));
  }
  async function approvePayment(id, who) {
    const p = state.payments.get(id);
    if (!p) throw Object.assign(new Error('no such payment'), { status: 404 });
    if (!['manager', 'director', 'sig1', 'sig2', 'clerk', 'maker'].includes(who)) throw Object.assign(new Error('unknown person'), { status: 400 });
    if (p.status === 'executed') throw Object.assign(new Error('already executed'), { status: 409 });
    if (p.approvals.length >= 6) throw Object.assign(new Error('enough approvals'), { status: 409 });
    p.approvals.push(await approve(who, p.txn, who === 'maker' || who === 'clerk' ? { role: 'manager' } : {}));
    p.approvedBy.push(who);
    return paymentView(p);
  }
  async function executePayment(id) {
    const p = state.payments.get(id);
    if (!p) throw Object.assign(new Error('no such payment'), { status: 404 });
    const d = await gatePayment(p.txn, p.submission, p.approvals);
    p.last = d;
    if (d.decision === 'ALLOW') p.status = 'executed';
    return { payment: paymentView(p), decision: d };
  }
  function paymentView(p) {
    return {
      id: p.id,
      amount: Number(p.txn.amount.value),
      amountText: inr(p.txn.amount.value),
      beneficiary: p.txn.beneficiary.name_hint,
      mask: p.txn.beneficiary.mask,
      purpose: p.txn.purpose,
      reference: p.txn.reference,
      status: p.status,
      approvedBy: p.approvedBy.map((w) => ({ who: w, name: PEOPLE[w].name, title: PEOPLE[w].title })),
      needs: needsText(Number(p.txn.amount.value)),
      last: p.last,
    };
  }

  // ---- Attack lab -------------------------------------------------------------------------------

  const S = [];
  const scenario = (id, title, story, run) => S.push({ id, title, story, run });

  scenario('happy-path', 'Normal payment', 'Asha prepares ₹80,000 to ABC Technologies. Ravi (manager) approves with a passkey. The bank runs it.', async () => {
    const txn = await buildTxn('abc', 80000);
    return [{ label: 'Maker → manager → run', expect: { decision: 'ALLOW' }, ...(await gatePayment(txn, await submit(txn), [await approve('manager', txn)])) }];
  });

  scenario('tampered-payment', 'Changed after approval (the PDF example)', 'Meera (director) approves ₹2,00,000 to ABC Technologies. On the way to the bank an attacker changes it to ₹20,00,000 to XYZ Enterprises.', async () => {
    const txn = await buildTxn('abc', 200000);
    const submission = await submit(txn);
    const approval = await approve('director', txn);
    const x = BENEFICIARIES.xyz;
    const tampered = { ...txn, amount: { value: '2000000', currency: 'INR' }, beneficiary: { type: 'account', hash: await partyHash('account', x.account, txn.nonce), name_hint: x.name, mask: mask(x.account) } };
    return [{ label: '₹20,00,000 to XYZ arrives with the ₹2,00,000 approval', expect: { decision: 'DENY', code: 'approval_mismatch', fields: ['beneficiary', 'amount'] }, ...(await gatePayment(tampered, submission, [approval], { label: 'Tampered: ₹20,00,000 to XYZ Enterprises' })) }];
  });

  scenario('stolen-credentials', 'Stolen login', "An attacker has Asha's username and password, so the bank's website lets them in. But they do not have the key on Asha's phone, so they sign with their own key.", async () => {
    const txn = await buildTxn('abc', 90000);
    const forged = await createApproval({ decision: 'submit', txn, grant: grants.maker }, { ...signer('attacker'), iss: ID.maker });
    return [{ label: "Payment signed with the attacker's key in Asha's name", expect: { decision: 'DENY', code: 'unknown_key' }, ...(await gatePayment(txn, forged, [await approve('manager', txn)], { label: "Forged: attacker key claiming to be Asha" })) }];
  });

  scenario('excessive-amount', 'Too much money', "Asha may prepare up to ₹50,00,000. Ravi may approve up to ₹1,00,000.", async () => {
    const big = await buildTxn('abc', 6000000);
    const two = await buildTxn('abc', 200000);
    return [
      { label: 'Asha prepares ₹60,00,000', expect: { decision: 'DENY', code: 'amount_exceeded' }, ...(await gatePayment(big, await submit(big), [await approve('director', big)])) },
      { label: 'Ravi approves ₹2,00,000', expect: { decision: 'DENY', code: 'approver_limit_exceeded' }, ...(await gatePayment(two, await submit(two), [await approve('manager', two)])) },
    ];
  });

  scenario('expired-approval', 'Old approval', 'Meera approved earlier, but her approval has expired and someone tries to use it now. Then a payment whose own time ran out.', async () => {
    const txn = await buildTxn('abc', 150000);
    const now = clock();
    const old = await approve('director', txn, { iat: now - 7200, exp: now - 60 });
    const stale = await buildTxn('abc', 150000, { exp: now - 30 });
    return [
      { label: 'Approval expired one minute ago', expect: { decision: 'DENY', code: 'approval_expired' }, ...(await gatePayment(txn, await submit(txn), [old])) },
      { label: 'The payment itself expired (valid until 30 s ago)', expect: { decision: 'DENY', code: 'txn_expired' }, ...(await gatePayment(stale, await submit(stale, 'maker', { iat: now - 600, exp: now + 600 }), [await approve('director', stale, { iat: now - 300 })])) },
    ];
  });

  scenario('unauthorised-employee', 'Wrong person approves', 'Karan (clerk) can view accounts but not approve. Asha tries to approve her own payment.', async () => {
    const a = await buildTxn('sunrise', 50000);
    const b = await buildTxn('sunrise', 60000);
    return [
      { label: 'Karan approves ₹50,000', expect: { decision: 'DENY', code: 'approver_not_authorised' }, ...(await gatePayment(a, await submit(a), [await approve('clerk', a, { role: 'manager' })])) },
      { label: 'Asha approves her own ₹60,000', expect: { decision: 'DENY', code: 'self_approval' }, ...(await gatePayment(b, await submit(b), [await approve('maker', b, { role: 'manager' })])) },
    ];
  });

  scenario('compromised-api-key', 'Stolen API key', "The Acme payments app's key leaks. Its grant only allows reading payment status, at most 5 requests a minute.", async () => {
    state.rate.delete('payapp');
    const out = [{ label: 'Attacker adds a new beneficiary with the app key', expect: { decision: 'DENY', code: 'scope_denied' }, ...(await gateAction('payapp', 'beneficiary.add', { label: 'Add beneficiary XYZ Enterprises' })) }];
    let last;
    for (let i = 0; i < 5; i += 1) last = await gateAction('payapp', 'data.read:payments', { label: `Read payment status (request ${i + 2} this minute)` });
    out.push({ label: 'The 6th request in one minute', expect: { decision: 'DENY', code: 'rate_limited' }, ...last });
    state.rate.delete('payapp');
    return out;
  });

  scenario('ai-agent-overreach', 'AI assistant goes too far', 'The banking assistant may read accounts and prepare payments up to ₹50,000. It may not send or approve payments.', async () => {
    return [
      { label: 'Assistant tries to send a payment itself', expect: { decision: 'DENY', code: 'scope_denied' }, ...(await gateAction('assistant', 'payment.initiate', { purpose: 'payment_initiate', amount: 30000, label: 'Assistant: send ₹30,000' })) },
      { label: 'Assistant prepares ₹75,000', expect: { decision: 'DENY', code: 'amount_exceeded' }, ...(await gateAction('assistant', 'payment.prepare', { purpose: 'payment_initiate', amount: 75000, label: 'Assistant: prepare ₹75,000' })) },
      { label: 'Assistant prepares ₹20,000 (allowed)', expect: { decision: 'ALLOW' }, ...(await gateAction('assistant', 'payment.prepare', { purpose: 'payment_initiate', amount: 20000, label: 'Assistant: prepare ₹20,000' })) },
    ];
  });

  scenario('revoked-app', 'Revoked app', 'The bank switches off a partner fintech app by listing its grant in revoked.json. The app tries again.', async () => {
    const before = await gateAction('partner', 'data.read:payments', { label: 'Partner app: read payments (before)' });
    if (!state.revoked.some((r) => r.jti === 'grant-partner')) state.revoked.push({ iss: BANK, jti: 'grant-partner', at: clock(), reason: 'partner contract ended (demo)' });
    const after = await gateAction('partner', 'data.read:payments', { label: 'Partner app: read payments (after revocation)' });
    state.revoked = state.revoked.filter((r) => r.jti !== 'grant-partner');
    return [
      { label: 'Before revocation', expect: { decision: 'ALLOW' }, ...before },
      { label: 'After revocation', expect: { decision: 'DENY', code: 'revoked' }, ...after },
    ];
  });

  scenario('replay', 'Same payment twice', 'A correctly approved ₹45,000 payment runs. An attacker sends the exact same signed payment again.', async () => {
    const txn = await buildTxn('sunrise', 45000);
    const submission = await submit(txn);
    const approvals = [await approve('manager', txn)];
    return [
      { label: 'First time', expect: { decision: 'ALLOW' }, ...(await gatePayment(txn, submission, approvals)) },
      { label: 'Second time, same signatures', expect: { decision: 'DENY', code: 'replay' }, ...(await gatePayment(txn, submission, approvals, { label: 'Replay: same ₹45,000 payment' })) },
    ];
  });

  scenario('two-signatories', 'Big payment needs two signatories', '₹15,00,000 is over ₹10 lakh, so the rules need a director and two different signatories.', async () => {
    const txn = await buildTxn('abc', 1500000);
    const submission = await submit(txn);
    const d = await approve('director', txn);
    const s1 = await approve('sig1', txn);
    return [
      { label: 'Director + one signatory', expect: { decision: 'DENY', code: 'approval_missing' }, ...(await gatePayment(txn, submission, [d, s1])) },
      { label: 'Director + the same signatory twice', expect: { decision: 'DENY', code: 'duplicate_approver' }, ...(await gatePayment(txn, submission, [d, s1, await approve('sig1', txn)])) },
      { label: 'Director + two different signatories', expect: { decision: 'ALLOW' }, ...(await gatePayment(txn, submission, [d, s1, await approve('sig2', txn)])) },
    ];
  });

  function matches(a) {
    if (a.decision !== a.expect.decision) return false;
    if (a.expect.code && a.code !== a.expect.code) return false;
    if (a.expect.fields && JSON.stringify(a.fields) !== JSON.stringify(a.expect.fields)) return false;
    return true;
  }
  async function runScenario(id) {
    const s = S.find((x) => x.id === id);
    if (!s) throw Object.assign(new Error('no such scenario'), { status: 404 });
    const attempts = (await s.run()).map((a) => ({ ...a, asExpected: matches(a) }));
    return { id: s.id, title: s.title, story: s.story, attempts, asExpected: attempts.every((a) => a.asExpected) };
  }

  // ---- Views ----------------------------------------------------------------------------------

  function needsText(amount) {
    const parts = [];
    for (const r of RULES) {
      if (r.over !== undefined && amount <= Number(r.over)) continue;
      if (r.up_to !== undefined && amount > Number(r.up_to)) continue;
      parts.push(`${r.count} × ${r.roles.join(' or ')}`);
    }
    return parts.length ? parts.join(' + ') : 'no rule covers this amount';
  }

  return {
    domain: DOMAIN,
    jwks: () => jwks,
    revokedJson: () => ({ revoked: state.revoked.map(({ jti, at, reason }) => ({ jti, at, reason })) }),
    scenarios: () => S.map(({ id, title, story }) => ({ id, title, story })),
    runScenario: (id) => serial(() => runScenario(id)),
    runAll: () => serial(async () => { const out = []; for (const s of S) out.push(await runScenario(s.id)); return out; }),
    makePayment: (b) => serial(() => makePayment(b)),
    approvePayment: (id, who) => serial(() => approvePayment(id, who)),
    executePayment: (id) => serial(() => executePayment(id)),
    reset: () => serial(async () => reset()),
    receipts: () => state.receipts.map(summary).reverse(),
    verifyReceipts: () => serial(async () => {
      if (!state.receipts.length) return { ok: true, count: 0 };
      const r = await verifyReceiptChain(state.receipts, { resolveKey, now: clock() });
      return { ok: r.ok, count: state.receipts.length, head: r.head ?? null, brokenAt: r.brokenAt ?? null, code: r.code ?? null, reason: r.reason ?? null };
    }),
    state: () => ({
      bank: { name: 'Northstar Bank (demo)', domain: DOMAIN, id: BANK },
      account: { name: DEBIT.name, mask: mask(DEBIT.account), balance: state.balance, balanceText: inr(state.balance) },
      people: Object.entries(PEOPLE).map(([key, p]) => ({ key, ...p, limitText: p.limit ? inr(p.limit) : null, id: ID[key], scopes: decode(grants[key]).payload.scopes })),
      agents: ['assistant', 'payapp', 'partner'].map((k) => ({ key: k, id: ID[k], name: decode(cards[k]).payload.name, scopes: decode(grants[k]).payload.scopes, limits: decode(grants[k]).payload.limits ?? {} })),
      rules: RULES.map((r) => ({ ...r, text: `${r.over ? `over ${inr(r.over)}` : `up to ${inr(r.up_to)}`}: ${r.count} × ${r.roles.join(' or ')}` })),
      makerLimit: inr(MAKER_MAX),
      beneficiaries: Object.entries(BENEFICIARIES).filter(([k]) => k !== 'xyz').map(([key, b]) => ({ key, name: b.name, mask: mask(b.account) })),
      payments: [...state.payments.values()].map(paymentView).reverse(),
      ledger: [...state.ledger].reverse().slice(0, 50).map((l) => ({ ...l, amountText: inr(l.amount) })),
      revoked: state.revoked,
      receiptCount: state.receipts.length,
      scenarios: S.map(({ id, title, story }) => ({ id, title, story })),
    }),
  };
}
