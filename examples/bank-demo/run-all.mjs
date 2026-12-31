// Runs every Northstar Bank (demo) attack without a browser. Exits 1 if any result is not the expected one.
//   node examples/bank-demo/run-all.mjs
import { createBank } from './bank.mjs';

const bank = await createBank();
const results = await bank.runAll();
const rows = [];
for (const [i, s] of results.entries()) {
  for (const a of s.attempts) {
    rows.push([String(i + 1), s.title, a.label, `${a.expect.decision}${a.expect.code ? ` ${a.expect.code}` : ''}`, `${a.decision}${a.code ? ` ${a.code}` : ''}${a.fields ? ` [${a.fields.join(', ')}]` : ''}`, a.asExpected ? 'ok' : 'MISMATCH']);
  }
}
const head = ['#', 'Scenario', 'Try', 'Expected', 'Got', ''];
const w = head.map((h, c) => Math.max(h.length, ...rows.map((r) => r[c].length)));
const line = (r) => r.map((v, c) => v.padEnd(w[c])).join('  ');
console.log(line(head));
console.log(w.map((n) => '-'.repeat(n)).join('  '));
for (const r of rows) console.log(line(r));

const chain = await bank.verifyReceipts();
const bad = rows.filter((r) => r[5] !== 'ok').length;
console.log(`\n${rows.length - bad}/${rows.length} as expected. Receipt chain: ${chain.ok ? `OK (${chain.count} receipts)` : `BROKEN at ${chain.brokenAt}: ${chain.code}`}`);
process.exit(bad === 0 && chain.ok ? 0 : 1);
