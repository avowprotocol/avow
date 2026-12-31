// node --test examples/bank-demo/test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { staticResolver, verifyReceiptChain } from '@avowprotocol/sdk';
import { createBank, inr, DOMAIN } from '../bank.mjs';

test('Indian number grouping', () => {
  assert.equal(inr(200000), '₹2,00,000');
  assert.equal(inr(50000000), '₹5,00,00,000');
  assert.equal(inr(999), '₹999');
});

test('every attack gives the expected Avow decision and the receipt chain verifies', async () => {
  const bank = await createBank();
  const results = await bank.runAll();
  assert.equal(results.length, 11);
  for (const s of results) for (const a of s.attempts) assert.ok(a.asExpected, `${s.id} / ${a.label}: got ${a.decision} ${a.code} (${a.reason})`);
  const tampered = results.find((s) => s.id === 'tampered-payment').attempts[0];
  assert.deepEqual(tampered.fields, ['beneficiary', 'amount']);
  const chain = await bank.verifyReceipts();
  assert.ok(chain.ok, chain.reason);
});

test('denied payments never touch the ledger; allowed ones do', async () => {
  const bank = await createBank();
  const start = bank.state().account.balance;
  await bank.runScenario('tampered-payment');
  await bank.runScenario('stolen-credentials');
  assert.equal(bank.state().account.balance, start);
  await bank.runScenario('happy-path');
  assert.equal(bank.state().account.balance, start - 80000);
});

test('interactive flow: ₹2,00,000 needs the director, not the manager', async () => {
  const bank = await createBank();
  const p = await bank.makePayment({ beneficiary: 'abc', amount: 200000 });
  await bank.approvePayment(p.id, 'manager');
  let r = await bank.executePayment(p.id);
  assert.equal(r.decision.code, 'approver_limit_exceeded');
  const q = await bank.makePayment({ beneficiary: 'abc', amount: 200000 });
  await bank.approvePayment(q.id, 'director');
  r = await bank.executePayment(q.id);
  assert.equal(r.decision.decision, 'ALLOW');
  assert.equal(r.payment.status, 'executed');
  r = await bank.executePayment(q.id);
  assert.equal(r.decision.code, 'replay');
});

test('a removed or edited receipt breaks the chain', async () => {
  const bank = await createBank();
  await bank.runScenario('happy-path');
  await bank.runScenario('replay');
  const jws = bank.receipts().reverse().map((r) => r.jws);
  const resolveKey = staticResolver({ [DOMAIN]: bank.jwks() });
  assert.ok((await verifyReceiptChain(jws, { resolveKey })).ok);
  const dropped = await verifyReceiptChain([jws[0], ...jws.slice(2)], { resolveKey });
  assert.equal(dropped.ok, false);
  const [h, p, sig] = jws[1].split('.');
  const body = JSON.parse(Buffer.from(p, 'base64url').toString());
  body.outcome = 'denied';
  const edited = await verifyReceiptChain([jws[0], `${h}.${Buffer.from(JSON.stringify(body)).toString('base64url')}.${sig}`, ...jws.slice(2)], { resolveKey });
  assert.equal(edited.ok, false);
  assert.equal(edited.brokenAt, 1);
});

test('bad input is refused', async () => {
  const bank = await createBank();
  await assert.rejects(bank.makePayment({ beneficiary: 'xyz', amount: 100 }), /choose/);
  await assert.rejects(bank.makePayment({ beneficiary: 'abc', amount: -5 }), /whole number/);
  await assert.rejects(bank.runScenario('nope'), /no such scenario/);
});
