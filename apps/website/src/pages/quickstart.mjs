import { page, codeBlock, config } from "../layout.mjs";

const toc = [
  ["setup", "1. Install (1 min)"],
  ["keys", "2. Generate keys & Agent Card (2 min)"],
  ["grant-intent", "3. Grant & Intent (2 min)"],
  ["send", "4. Sign an Envelope (2 min)"],
  ["verify", "5. Verify on the receiver (3 min)"],
  ["full-script", "Full runnable script"],
  ["next", "Next steps"],
];

const fullScript = `import {
  generateKeyPair,
  createCard,
  createGrant,
  createIntent,
  createEnvelope,
  createReceipt,
  checkAction,
  staticResolver,
  memoryReplayStore,
} from '@avowprotocol/sdk';

const now = Math.floor(Date.now() / 1000);

// 1. Keys for the operator (clinic) and its AI agent (frontdesk)
const opKeys = await generateKeyPair();
const agentKeys = await generateKeyPair();

const operator = {
  privateJwk: opKeys.privateJwk,
  kid: opKeys.kid,
  iss: 'avow:clinic.example:org:clinic',
};
const agent = {
  privateJwk: agentKeys.privateJwk,
  kid: agentKeys.kid,
  iss: 'avow:clinic.example:agent:frontdesk',
};

// 2. Agent Card (signed by the operator, lists the agent's public key)
const card = await createCard({
  sub: agent.iss,
  kind: 'agent',
  name: 'Frontdesk AI',
  operator: { id: operator.iss, name: 'Example Clinic' },
  principal: { id: operator.iss, name: 'Example Clinic' },
  ai: true,
  channels: [{ type: 'sms', numbers: ['+447700900001'] }],
  purposes: ['appointment'],
  max_scopes: ['message.send', 'call.place'],
  keys: { keys: [agentKeys.publicJwk] },
}, operator);

// 3. Grant (permission) and Intent (why this contact is happening)
const grant = await createGrant({
  sub: agent.iss,
  scopes: ['message.send'],
  limits: { purposes: ['appointment'], channels: ['sms'] },
  exp: now + 3600,
}, operator);

const to = { type: 'tel', value: '+447700900123' };
const intent = await createIntent({
  to,
  purpose: 'appointment',
  purpose_text: 'Confirming your dental appointment on Friday.',
  on_behalf_of: operator.iss,
  basis: 'contract',
  channel: 'sms',
  ref: 'appt-4411',
  grant,
  exp: now + 3600,
}, agent);

// 4. Envelope bound to the exact message body
const body = 'Hi! Confirming your dental appointment on Friday at 10:00.';
const envelope = await createEnvelope({
  to,
  intent,
  grant,
  action: 'message.send',
  body,
}, agent);

// 5. Receiver verifies everything in one call
//    In production, replace staticResolver(...) with wellKnownResolver().
const resolveKey = staticResolver({
  'clinic.example': { keys: [opKeys.publicJwk] },
});
const seen = memoryReplayStore();

const result = await checkAction({
  envelope,
  intent,
  grants: [grant],
  card,
  body,
  resolveKey,
  seen,
});

console.log('Verified:', result.ok, 'status:', result.status);
console.log('Agent:', result.card?.name, 'Purpose:', result.intent?.purpose);

// 6. Record a signed receipt for the audit trail
const receipt = await createReceipt({
  log: agent.iss,
  envelope,
  intent,
  grant,
  action: 'message.send',
  outcome: result.ok ? 'done' : 'denied',
}, agent);

console.log('Receipt JWS:', receipt.slice(0, 40) + '...');`;

export default function quickstart() {
  const body = `
<header class="page-head">
  <div class="wrap">
    <p class="eyebrow">Quickstart · JavaScript</p>
    <h1>Verify your first agent in 10 minutes</h1>
    <p class="lead">Go from zero to signing and verifying an AI agent action in plain Node.js (ESM) using <code>@avowprotocol/sdk</code>—no database or hosted registry required.</p>
    <p class="notice"><strong>Prerequisites:</strong> Node.js 20+ and npm. Looking for the full API reference? See the <a href="/developers/">Developers guide</a>.</p>
  </div>
</header>

<div class="wrap docs">
  <aside class="toc" aria-label="On this page">
    <div class="toc-inner">
      <details>
        <summary>On this page</summary>
        <ol>${toc.map(([id, t]) => `<li><a href="#${id}">${t}</a></li>`).join("")}</ol>
      </details>
    </div>
  </aside>

  <article class="doc-body">
    <h2 id="setup">1. Install (1 min)</h2>
    <p>Create a new folder, initialise an ESM project, and install <code>@avowprotocol/sdk</code>:</p>
    ${codeBlock(`mkdir avow-quickstart && cd avow-quickstart
npm init -y
npm pkg set type=module
npm install @avowprotocol/sdk`, "sh", "Terminal")}

    <h2 id="keys">2. Generate keys &amp; Agent Card (2 min)</h2>
    <p>Create one Ed25519 key pair for the <strong>operator</strong> (the organisation) and one for the <strong>agent</strong>. The operator signs an <strong>Agent Card</strong> publishing the agent's public key, identity, and maximum allowed scopes.</p>
    ${codeBlock(`import { generateKeyPair, createCard } from '@avowprotocol/sdk';

const opKeys = await generateKeyPair();
const agentKeys = await generateKeyPair();

const operator = { privateJwk: opKeys.privateJwk, kid: opKeys.kid, iss: 'avow:clinic.example:org:clinic' };
const agent = { privateJwk: agentKeys.privateJwk, kid: agentKeys.kid, iss: 'avow:clinic.example:agent:frontdesk' };

const card = await createCard({
  sub: agent.iss,
  kind: 'agent',
  name: 'Frontdesk AI',
  operator: { id: operator.iss, name: 'Example Clinic' },
  principal: { id: operator.iss, name: 'Example Clinic' },
  ai: true,
  channels: [{ type: 'sms', numbers: ['+447700900001'] }],
  purposes: ['appointment'],
  max_scopes: ['message.send', 'call.place'],
  keys: { keys: [agentKeys.publicJwk] },
}, operator);`, "js", "quickstart.mjs (step 2)")}

    <h2 id="grant-intent">3. Grant &amp; Intent (2 min)</h2>
    <p>The operator issues a <strong>Grant</strong> (what the agent may do) and the agent signs an <strong>Intent</strong> (why it is contacting this recipient):</p>
    ${codeBlock(`import { createGrant, createIntent } from '@avowprotocol/sdk';

const now = Math.floor(Date.now() / 1000);

const grant = await createGrant({
  sub: agent.iss,
  scopes: ['message.send'],
  limits: { purposes: ['appointment'], channels: ['sms'] },
  exp: now + 3600,
}, operator);

const to = { type: 'tel', value: '+447700900123' };
const intent = await createIntent({
  to,
  purpose: 'appointment',
  purpose_text: 'Confirming your dental appointment on Friday.',
  on_behalf_of: operator.iss,
  basis: 'contract',
  channel: 'sms',
  ref: 'appt-4411',
  grant,
  exp: now + 3600,
}, agent);`, "js", "quickstart.mjs (step 3)")}

    <h2 id="send">4. Sign an Envelope (2 min)</h2>
    <p>Before sending the message or HTTP request, the agent signs an <strong>Envelope</strong> bound to the exact body hash, intent, and grant:</p>
    ${codeBlock(`import { createEnvelope } from '@avowprotocol/sdk';

const body = 'Hi! Confirming your dental appointment on Friday at 10:00.';
const envelope = await createEnvelope({
  to,
  intent,
  grant,
  action: 'message.send',
  body,
}, agent);`, "js", "quickstart.mjs (step 4)")}

    <h2 id="verify">5. Verify on the receiver (3 min)</h2>
    <p>The receiver calls <code>checkAction()</code> once. It verifies every signature, checks that the body was not altered, enforces the grant limits, and blocks replays with <code>memoryReplayStore()</code>.</p>
    ${codeBlock(`import { checkAction, staticResolver, memoryReplayStore } from '@avowprotocol/sdk';

// Local testing uses staticResolver; in production use wellKnownResolver()
const resolveKey = staticResolver({ 'clinic.example': { keys: [opKeys.publicJwk] } });
const seen = memoryReplayStore();

const result = await checkAction({
  envelope,
  intent,
  grants: [grant],
  card,
  body,
  resolveKey,
  seen,
});

console.log(result.ok, result.status, result.card?.name);
// true 200 "Frontdesk AI"`, "js", "quickstart.mjs (step 5)")}

    <h2 id="full-script">Full runnable script</h2>
    <p>Save this as <code>quickstart.mjs</code> and run <code>node quickstart.mjs</code>:</p>
    ${codeBlock(fullScript, "js", "quickstart.mjs")}

    <h2 id="next">Next steps</h2>
    <ul>
      <li><strong>Publish your keys in production:</strong> host your operator's public JWK set at <code>https://&lt;your-domain&gt;/.well-known/avow/jwks.json</code> and switch <code>staticResolver</code> to <code>wellKnownResolver()</code>.</li>
      <li><strong>Get 6-digit verify codes for calls:</strong> register your Agent Card and Intent on a registry (<code>POST /api/v1/cards</code> and <code>POST /api/v1/intents</code>) so humans can check them on <a href="/v/">/v/</a>.</li>
      <li><strong>Explore the full API:</strong> see the <a href="/developers/">Developers reference</a> or run <code>npx @avowprotocol/cli --help</code>.</li>
    </ul>
    <div class="btn-row">
      <a class="btn btn-primary" href="/developers/">Developers reference</a>
      <a class="btn" href="/v/">Verify page</a>
    </div>
  </article>
</div>
`;

  return page({
    path: "/quickstart/",
    title: "Quickstart: Verify your first agent in 10 minutes (JS)",
    crumb: "Quickstart",
    description:
      "Step-by-step 10-minute JavaScript quickstart for @avowprotocol/sdk: generate keys, sign an Agent Card, Grant, Intent and Envelope, and verify with checkAction.",
    body,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: "Verify your first AI agent in 10 minutes (JavaScript)",
        description:
          "10-minute Node.js quickstart for @avowprotocol/sdk covering Agent Cards, Grants, Intents, Envelopes, checkAction verification and Receipts.",
        url: `${config.siteUrl}/quickstart/`,
        proficiencyLevel: "Beginner",
        author: { "@type": "Organization", name: "The Avow contributors", url: config.github },
        publisher: { "@id": `${config.siteUrl}/#org` },
      },
    ],
  });
}
