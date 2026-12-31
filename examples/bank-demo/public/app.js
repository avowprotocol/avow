// Northstar Bank (demo) UI. Vanilla JS, relative URLs so it works under any BASE_PATH.
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

async function call(method, path, body) {
  const res = await fetch(path, { method, headers: body ? { 'content-type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function badge(decision) {
  return `<span class="badge ${decision === 'ALLOW' ? 'ok' : 'bad'}">${esc(decision)}</span>`;
}

function stepsTable(steps) {
  return `<table class="steps"><thead><tr><th>Check</th><th>Result</th></tr></thead><tbody>${steps
    .map((s) => {
      const cls = /^Failed|Mismatch/.test(s.result) ? 'bad' : /^Passed|Match/.test(s.result) ? 'ok' : 'muted';
      return `<tr><td>${esc(s.check)}</td><td class="${cls}">${esc(s.result)}</td></tr>`;
    })
    .join('')}</tbody></table>`;
}

function decisionBlock(d) {
  return `<div class="decision">
    <div>${badge(d.decision)} ${d.code ? `<code>${esc(d.code)}</code>` : ''} ${d.executionRef ? `<span class="small">bank ref ${esc(d.executionRef)}</span>` : ''}</div>
    ${d.reason ? `<p class="small reason">${esc(d.reason)}</p>` : ''}
    ${stepsTable(d.steps)}
    ${d.receipt ? `<p class="small muted">Receipt #${esc(d.receipt.seq)} (${esc(d.receipt.outcome)}) signed by the bank</p>` : ''}
  </div>`;
}

let state;
const lastRuns = new Map();

function render() {
  $('#acct').innerHTML = `<div class="small muted">${esc(state.account.name)} ${esc(state.account.mask)}</div><div class="bal">${esc(state.account.balanceText)}</div>`;
  $('#people').innerHTML = `<tr><th>Person</th><th>Role</th><th>May approve up to</th></tr>${state.people
    .map((p) => `<tr><td>${esc(p.name)}</td><td>${esc(p.title)}</td><td>${p.role ? esc(p.limitText ?? 'rules decide') : p.key === 'maker' ? `prepares up to ${esc(state.makerLimit)}` : 'nothing'}</td></tr>`)
    .join('')}`;
  $('#rules').innerHTML = state.rules.map((r) => `<li>${esc(r.text)}</li>`).join('');
  const sel = $('#beneficiary');
  if (!sel.options.length) sel.innerHTML = state.beneficiaries.map((b) => `<option value="${esc(b.key)}">${esc(b.name)} ${esc(b.mask)}</option>`).join('');

  $('#payments').innerHTML = state.payments.length
    ? state.payments
        .map((p) => {
          const approvers = ['manager', 'director', 'sig1', 'sig2', 'clerk']
            .map((w) => `<button class="ghost sm" data-approve="${esc(p.id)}" data-who="${w}">${esc(state.people.find((x) => x.key === w).name)}</button>`)
            .join(' ');
          return `<div class="pay ${esc(p.status)}">
            <div class="row"><strong>${esc(p.id)} · ${esc(p.amountText)} to ${esc(p.beneficiary)} ${esc(p.mask)}</strong><span class="status">${esc(p.status)}</span></div>
            <div class="small muted">${esc(p.purpose)} · ${esc(p.reference)} · needs ${esc(p.needs)}</div>
            <div class="small">Approved by: ${p.approvedBy.length ? p.approvedBy.map((a) => esc(a.name)).join(', ') : 'nobody yet'}</div>
            ${p.status === 'executed' ? '' : `<div class="actions"><span class="small">Approve with passkey (simulated):</span> ${approvers} <button data-execute="${esc(p.id)}">Send to bank</button></div>`}
            ${p.last ? decisionBlock(p.last) : ''}
          </div>`;
        })
        .join('')
    : '<p class="muted">No payments yet.</p>';

  $('#scenarios').innerHTML = state.scenarios
    .map((s, i) => {
      const run = lastRuns.get(s.id);
      return `<details class="scn" ${run ? 'open' : ''}>
        <summary><span class="num">${i + 1}</span> ${esc(s.title)} ${run ? (run.asExpected ? '<span class="badge ok">as expected</span>' : '<span class="badge bad">UNEXPECTED</span>') : ''}</summary>
        <p class="small">${esc(s.story)}</p>
        <button class="sm" data-attack="${esc(s.id)}">Run this attack</button>
        ${run ? run.attempts.map((a) => `<div class="attempt"><div class="small"><strong>${esc(a.label)}</strong> · expected ${esc(a.expect.decision)}${a.expect.code ? ` ${esc(a.expect.code)}` : ''}</div>${decisionBlock(a)}</div>`).join('') : ''}
      </details>`;
    })
    .join('');
}

async function refresh() {
  state = await call('GET', 'api/state');
  render();
  await loadReceipts();
}

async function loadReceipts() {
  const { receipts } = await call('GET', 'api/receipts');
  $('#rcount').textContent = `(${receipts.length})`;
  $('#receipts').innerHTML = receipts.length
    ? `<table class="steps"><thead><tr><th>#</th><th>Action</th><th>Outcome</th><th>Code</th><th>What</th></tr></thead><tbody>${receipts
        .slice(0, 100)
        .map((r) => `<tr><td>${esc(r.seq)}</td><td><code>${esc(r.action)}</code></td><td class="${r.outcome === 'done' ? 'ok' : 'bad'}">${esc(r.outcome)}</td><td>${esc(r.code ?? '')}</td><td>${esc(r.display ?? '')}</td></tr>`)
        .join('')}</tbody></table>`
    : '<p class="muted small">No receipts yet. Make a payment or run an attack.</p>';
}

function flash(msg, bad = true) {
  const el = $('#summary');
  el.innerHTML = `<p class="${bad ? 'bad' : 'ok'} small">${esc(msg)}</p>`;
}

document.addEventListener('click', async (e) => {
  const t = e.target.closest('button');
  if (!t) return;
  t.disabled = true;
  try {
    if (t.dataset.attack) {
      lastRuns.set(t.dataset.attack, await call('POST', `api/attacks/${t.dataset.attack}`));
      await refresh();
    } else if (t.dataset.approve) {
      await call('POST', `api/payments/${t.dataset.approve}/approve`, { who: t.dataset.who });
      await refresh();
    } else if (t.dataset.execute) {
      await call('POST', `api/payments/${t.dataset.execute}/execute`);
      await refresh();
    } else if (t.id === 'runall') {
      const r = await call('POST', 'api/attacks/run-all');
      for (const s of r.results) lastRuns.set(s.id, s);
      const tries = r.results.flatMap((s) => s.attempts);
      flash(`${tries.filter((a) => a.asExpected).length} of ${tries.length} tries gave the expected result. ${tries.filter((a) => a.decision === 'DENY').length} blocked, ${tries.filter((a) => a.decision === 'ALLOW').length} allowed.`, !r.asExpected);
      await refresh();
    } else if (t.id === 'verify') {
      const v = await call('GET', 'api/receipts/verify');
      $('#vresult').innerHTML = v.ok
        ? `<p class="ok small">Chain OK: ${esc(v.count)} receipts, every signature valid and every link in order. Head ${v.head ? `<code>${esc(v.head.slice(0, 24))}…</code>` : ''}</p>`
        : `<p class="bad small">Chain broken at ${esc(v.brokenAt)}: ${esc(v.code)} ${esc(v.reason)}</p>`;
    } else if (t.id === 'reset') {
      await call('POST', 'api/reset');
      lastRuns.clear();
      $('#vresult').innerHTML = '';
      $('#summary').innerHTML = '';
      await refresh();
    }
  } catch (err) {
    flash(err.message);
  } finally {
    t.disabled = false;
  }
});

$('#pay').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await call('POST', 'api/payments', { beneficiary: f.get('beneficiary'), amount: Number(f.get('amount')), purpose: f.get('purpose') });
    await refresh();
  } catch (err) {
    flash(err.message);
  }
});

refresh().catch((err) => flash(err.message));
