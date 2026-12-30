import { page, codeBlock, jsonBlock, config, esc } from "../layout.mjs";

export const DOCS_SECTIONS = [
  {
    group: "Getting Started",
    items: [
      { path: "/docs/", title: "Overview & Architecture", summary: "How Avow SDKs, CLI, MCP, Guard, Monitor, and Registry fit together." },
      { path: "/docs/concepts/", title: "Core Concepts & Objects", summary: "Agent Card, Intent, Grant, Envelope, Receipt, and assurance levels L0–L3." },
    ],
  },
  {
    group: "SDKs & Tools",
    items: [
      { path: "/docs/sdk-js/", title: "JavaScript / TypeScript SDK", summary: "Sign and verify Avow objects in Node.js, Deno, Bun, and browsers." },
      { path: "/docs/sdk-python/", title: "Python SDK, Guard & Monitor", summary: "Python 3.9+ SDK, computer-use action guard, and activity monitor." },
      { path: "/docs/cli-mcp/", title: "CLI & MCP Server", summary: "Command-line workflows and read-only MCP verification tools for AI assistants." },
    ],
  },
  {
    group: "Integration & Operations",
    items: [
      { path: "/docs/registry-api/", title: "Registry HTTP API", summary: "REST endpoints for cards, 6-digit verify codes, revocations, log heads, and reports." },
      { path: "/docs/deployment/", title: "Self-Hosting & .well-known", summary: "Publish JWKS/revocation files and deploy your own registry with Docker & Caddy." },
    ],
  },
];

const FLAT_DOCS = DOCS_SECTIONS.flatMap((s) => s.items);

function docsPage({ path, title, eyebrow, lead, description, body, toc = [] }) {
  const idx = FLAT_DOCS.findIndex((d) => d.path === path);
  const prev = idx > 0 ? FLAT_DOCS[idx - 1] : null;
  const next = idx >= 0 && idx < FLAT_DOCS.length - 1 ? FLAT_DOCS[idx + 1] : null;

  const sidebar = DOCS_SECTIONS.map(
    (sec) => `
      <div class="docs-group">
        <p class="docs-group-h">${esc(sec.group)}</p>
        <ul>
          ${sec.items
            .map((item) => `<li><a href="${item.path}"${item.path === path ? ' class="active" aria-current="page"' : ""}>${esc(item.title)}</a></li>`)
            .join("")}
        </ul>
      </div>`
  ).join("");

  const onPage = toc.length
    ? `<div class="docs-group"><p class="docs-group-h">On this page</p><ol>${toc.map(([id, label]) => `<li><a href="#${id}">${esc(label)}</a></li>`).join("")}</ol></div>`
    : "";

  const pager =
    prev || next
      ? `<nav class="docs-pager" aria-label="Documentation pagination">
          <div>${prev ? `<a href="${prev.path}"><span class="small muted">Previous</span><strong>← ${esc(prev.title)}</strong></a>` : ""}</div>
          <div style="text-align:right">${next ? `<a href="${next.path}"><span class="small muted">Next</span><strong>${esc(next.title)} →</strong></a>` : ""}</div>
        </nav>`
      : "";

  const fullBody = `
<header class="page-head">
  <div class="wrap">
    <p class="eyebrow">${esc(eyebrow)}</p>
    <h1>${esc(title)}</h1>
    <p class="lead">${lead}</p>
  </div>
</header>

<div class="wrap docs">
  <aside class="toc" aria-label="Developer documentation">
    <div class="toc-inner">
      <details>
        <summary>Documentation menu</summary>
        ${sidebar}
        ${onPage}
      </details>
    </div>
  </aside>

  <article class="doc-body">
    ${body}
    ${pager}
  </article>
</div>
`;

  return page({
    path,
    current: "/docs/",
    title: `${title} — Avow Docs`,
    crumb: path === "/docs/" ? "Docs" : title,
    description,
    body: fullBody,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: title,
        description,
        url: `${config.siteUrl}${path}`,
        author: { "@type": "Organization", name: "The Avow contributors", url: config.github },
        publisher: { "@id": `${config.siteUrl}/#org` },
      },
    ],
  });
}

export function docsOverview() {
  const cards = DOCS_SECTIONS.map(
    (sec) => `
      <h2 id="${sec.group.toLowerCase().replace(/[^a-z0-9]+/g, "-")}">${esc(sec.group)}</h2>
      <div class="docs-cards">
        ${sec.items
          .map(
            (item) => `<a class="docs-card" href="${item.path}">
              <strong>${esc(item.title)}</strong>
              <span class="small muted">${esc(item.summary)}</span>
            </a>`
          )
          .join("")}
      </div>`
  ).join("");

  return docsPage({
    path: "/docs/",
    eyebrow: "Documentation",
    title: "Developer Docs",
    lead: `Structured guides for building, verifying, and operating Avow Core ${config.specVersion} across TypeScript, Python, CLI, MCP, and the Registry API.`,
    description:
      "Avow developer documentation hub: architecture overview, core objects, TypeScript and Python SDKs, CLI, MCP server, Registry API, and self-hosting.",
    toc: [
      ["architecture", "How the pieces fit together"],
      ["getting-started", "Getting Started"],
      ["sdks-tools", "SDKs & Tools"],
      ["integration-operations", "Integration & Operations"],
    ],
    body: `
    <h2 id="architecture">How the pieces fit together</h2>
    <p>Avow separates <strong>cryptographic verification</strong> (decentralised, checked against each operator's own <code>/.well-known/avow/jwks.json</code>) from optional <strong>registry services</strong> (6-digit verify codes for phone calls, phone number lookup, and revocation mirroring).</p>
    <div class="table-wrap"><table>
      <thead><tr><th scope="col">Component</th><th scope="col">Package / Path</th><th scope="col">Role</th></tr></thead>
      <tbody>
        <tr><td><strong>TypeScript SDK</strong></td><td><code>@avowprotocol/sdk</code></td><td>Sign &amp; verify all 5 Avow objects, HTTP headers, A2A bindings, MCP tool hashes</td></tr>
        <tr><td><strong>Python SDK &amp; Guard</strong></td><td><code>avowprotocol</code></td><td>Python signing/verification, action guard for computer-use agents, and monitor</td></tr>
        <tr><td><strong>CLI</strong></td><td><code>@avowprotocol/cli</code></td><td>Generate keys, create/verify JWS objects, and check receipt/grant chains</td></tr>
        <tr><td><strong>MCP Server</strong></td><td><code>@avowprotocol/mcp</code></td><td>Read-only tools for AI assistants to check verify codes, agents, and MCP tools</td></tr>
        <tr><td><strong>Registry</strong></td><td><code>apps/registry</code></td><td>Fastify + Postgres service for agent lookup, 6-digit codes, log heads, and reports</td></tr>
      </tbody>
    </table></div>
    <div class="btn-row">
      <a class="btn btn-primary" href="/docs/sdk-js/">Start with JS SDK</a>
      <a class="btn" href="/developers/">Full SDK reference</a>
      <a class="btn" href="/playground/">Interactive Playground</a>
    </div>
    ${cards}
    `,
  });
}

export function docsConcepts() {
  return docsPage({
    path: "/docs/concepts/",
    eyebrow: "Docs · Getting Started",
    title: "Core Concepts & Objects",
    lead: "The five signed JSON Web Signature (JWS) objects, how keys resolve over HTTPS, and what assurance levels L0–L3 mean.",
    description:
      "Learn Avow Core 0.2 concepts: Agent Card, Intent, Grant, Envelope, Receipt, Ed25519 key resolution, and L0–L3 assurance levels.",
    toc: [
      ["objects", "The five Avow objects"],
      ["identifiers", "Avow IDs"],
      ["levels", "Assurance levels (L0–L3)"],
    ],
    body: `
    <h2 id="objects">The five Avow objects</h2>
    <p>Every Avow object is a compact JWS signed with <code>EdDSA</code> (Ed25519) and typed via the <code>typ</code> header:</p>
    <div class="table-wrap"><table>
      <thead><tr><th scope="col">Object</th><th scope="col">JWS <code>typ</code></th><th scope="col">Signed by</th><th scope="col">Answers</th></tr></thead>
      <tbody>
        <tr><td><strong>Agent Card</strong></td><td><code>avow-card+jwt</code></td><td>Operator</td><td>Who the agent is, its public keys, channels, and allowed purposes/scopes</td></tr>
        <tr><td><strong>Intent</strong></td><td><code>avow-intent+jwt</code></td><td>Agent</td><td>Who is being contacted, why (<code>purpose</code>), and on whose behalf</td></tr>
        <tr><td><strong>Grant</strong></td><td><code>avow-grant+jwt</code></td><td>Principal / Operator</td><td>What scopes and limits (hours, countries, amount) the agent has</td></tr>
        <tr><td><strong>Envelope</strong></td><td><code>avow-env+jwt</code></td><td>Agent</td><td>Binds a single action and <code>body_hash</code> to an Intent and Grant</td></tr>
        <tr><td><strong>Receipt</strong></td><td><code>avow-receipt+jwt</code></td><td>Agent / Log owner</td><td>Hash-chained, tamper-evident record of what actually happened</td></tr>
      </tbody>
    </table></div>

    <h2 id="identifiers">Avow IDs</h2>
    <p>Every operator, principal, and agent is identified by an Avow ID bound to a domain name:</p>
    ${codeBlock(`avow:<domain>:<kind>:<name>
// Examples:
avow:clinic.example:org:clinic
avow:clinic.example:agent:frontdesk`, "txt", "Avow ID format")}

    <h2 id="levels">Assurance levels (L0–L3)</h2>
    <ul>
      <li><strong>L0 (Self-asserted):</strong> Signature is valid against a submitted key, but the operator's domain has not been verified. Treated as unverified on <a href="/v/">/v/</a>.</li>
      <li><strong>L1 (Domain verified):</strong> Signing key matches <code>https://&lt;domain&gt;/.well-known/avow/jwks.json</code>.</li>
      <li><strong>L2 (Organisation verified):</strong> Legal entity verified by the registry operator.</li>
      <li><strong>L3 (Regulated):</strong> Sector licence (e.g. banking or healthcare) verified by the registry operator.</li>
    </ul>
    `,
  });
}

export function docsSdkJs() {
  return docsPage({
    path: "/docs/sdk-js/",
    eyebrow: "Docs · SDKs & Tools",
    title: "JavaScript / TypeScript SDK",
    lead: "Install @avowprotocol/sdk in Node.js 20+, Deno, Bun, Cloudflare Workers, or browsers to sign and verify agent actions.",
    description:
      "Guide to @avowprotocol/sdk: install, generate Ed25519 keys, sign Cards, Grants, Intents, Envelopes, and verify incoming HTTP requests.",
    toc: [
      ["install", "Install"],
      ["sign", "Create & sign objects"],
      ["verify", "Verify incoming actions"],
    ],
    body: `
    <h2 id="install">Install</h2>
    ${codeBlock(`npm install @avowprotocol/sdk`, "sh", "Terminal")}

    <h2 id="sign">Create &amp; sign objects</h2>
    ${codeBlock(`import { generateKeyPair, createCard, createGrant, createIntent, createEnvelope } from '@avowprotocol/sdk';

const opKeys = await generateKeyPair();
const agentKeys = await generateKeyPair();
const operator = { privateJwk: opKeys.privateJwk, kid: opKeys.kid, iss: 'avow:clinic.example:org:clinic' };
const agent = { privateJwk: agentKeys.privateJwk, kid: agentKeys.kid, iss: 'avow:clinic.example:agent:frontdesk' };

const card = await createCard({
  sub: agent.iss,
  kind: 'agent',
  name: 'Frontdesk AI',
  operator: { id: operator.iss, name: 'Example Clinic' },
  ai: true,
  purposes: ['appointment'],
  max_scopes: ['message.send'],
  keys: { keys: [agentKeys.publicJwk] },
}, operator);`, "js", "sign.mjs")}

    <h2 id="verify">Verify incoming actions</h2>
    <p>Use <code>checkAction()</code> for direct payload verification or <code>verifyHttpRequest()</code> for HTTP servers:</p>
    ${codeBlock(`import { checkAction, wellKnownResolver, memoryReplayStore } from '@avowprotocol/sdk';

const result = await checkAction({
  envelope,
  intent,
  grants: [grant],
  card,
  body,
  resolveKey: wellKnownResolver(),
  seen: memoryReplayStore(),
});

if (!result.ok) {
  // Respond with result.status (401, 403, or 409) and result.code
}`, "js", "verify.mjs")}
    <p>For the full function table, A2A binding, and HTTP header helpers, see the <a href="/developers/">Developers reference</a>.</p>
    `,
  });
}

export function docsSdkPython() {
  return docsPage({
    path: "/docs/sdk-python/",
    eyebrow: "Docs · SDKs & Tools",
    title: "Python SDK, Guard & Monitor",
    lead: "Use the avowprotocol PyPI package (Python 3.9+) for signing, LangChain / Browser-Use / OpenAI Agents integrations, action guardrails, and monitoring.",
    description:
      "Python SDK documentation for avowprotocol: installation, signing and verifying objects, action guard for computer-use agents, and avow-monitor.",
    toc: [
      ["install", "Install"],
      ["usage", "Sign & verify in Python"],
      ["guard-monitor", "Action Guard & Monitor"],
    ],
    body: `
    <h2 id="install">Install</h2>
    ${codeBlock(`pip install avowprotocol`, "sh", "Terminal")}

    <h2 id="usage">Sign &amp; verify in Python</h2>
    <p>The Python SDK passes the same normative <code>conformance/</code> test vectors as the TypeScript SDK:</p>
    ${codeBlock(`from avow import generate_key_pair, create_card, verify

keys = generate_key_pair()
signer = {"privateJwk": keys["privateJwk"], "kid": keys["kid"], "iss": "avow:example.com:org:example"}
card = create_card({
    "sub": "avow:example.com:agent:assistant",
    "kind": "agent",
    "name": "Assistant",
    "operator": {"id": signer["iss"], "name": "Example"},
    "ai": True,
    "purposes": ["support"],
    "max_scopes": ["message.send"],
}, signer)`, "python", "example.py")}

    <h2 id="guard-monitor">Action Guard &amp; Monitor</h2>
    <ul>
      <li><strong>Integrations:</strong> Built-in connectors for LangChain, Browser-Use, and OpenAI Agents SDK under <code>avow.integrations</code>.</li>
      <li><strong>Action Guard:</strong> Enforces signed Grant limits and confirmation rules before computer-use agents execute tool calls.</li>
      <li><strong>Monitor:</strong> Tracks agent receipt logs and exports activity as CSV (<code>packages/python/src/avow/monitor</code>).</li>
    </ul>
    `,
  });
}

export function docsCliMcp() {
  return docsPage({
    path: "/docs/cli-mcp/",
    eyebrow: "Docs · SDKs & Tools",
    title: "CLI & MCP Server",
    lead: "Use @avowprotocol/cli for terminal signing and verification, and @avowprotocol/mcp to give AI assistants read-only verification tools.",
    description:
      "Reference for @avowprotocol/cli commands (keygen, card, intent, grant, verify, tool check) and @avowprotocol/mcp server setup.",
    toc: [
      ["cli", "Avow CLI (@avowprotocol/cli)"],
      ["mcp", "Avow MCP Server (@avowprotocol/mcp)"],
    ],
    body: `
    <h2 id="cli">Avow CLI (<code>@avowprotocol/cli</code>)</h2>
    ${codeBlock(`npx @avowprotocol/cli keygen --iss avow:example.com:org:example --out keys/
npx @avowprotocol/cli card create --key keys/example.private.jwk.json --payload card.json --out card.jwt
npx @avowprotocol/cli verify card.jwt
npx @avowprotocol/cli tool hash tool.json
npx @avowprotocol/cli tool check tool.json --card card.jwt`, "sh", "Terminal")}

    <h2 id="mcp">Avow MCP Server (<code>@avowprotocol/mcp</code>)</h2>
    <p>The MCP server never holds private keys. It exposes read-only tools (<code>avow_lookup_code</code>, <code>avow_find_agent</code>, <code>avow_verify</code>, <code>avow_check_action</code>, <code>avow_check_tool</code>) to any MCP-compatible assistant:</p>
    ${jsonBlock({
      mcpServers: {
        avow: {
          command: "npx",
          args: ["-y", "@avowprotocol/mcp"],
        },
      },
    }, "mcp-config.json")}
    `,
  });
}

export function docsRegistryApi() {
  return docsPage({
    path: "/docs/registry-api/",
    eyebrow: "Docs · Integration & Operations",
    title: "Registry HTTP API",
    lead: "Public REST endpoints for registering Agent Cards, issuing 6-digit verify codes, looking up agents, syncing revocations, and anchoring receipt log heads.",
    description:
      "Avow Registry HTTP API v1 reference: POST /api/v1/cards, POST /api/v1/intents, GET /api/v1/verify/code/:code, GET /api/v1/agents, revocations, and log heads.",
    toc: [
      ["endpoints", "API v1 endpoints"],
      ["example-code", "Issue & verify a 6-digit code"],
    ],
    body: `
    <h2 id="endpoints">API v1 endpoints</h2>
    <p>Writes are authenticated by Ed25519 Avow signatures—no user accounts are required for API calls.</p>
    <div class="table-wrap"><table>
      <thead><tr><th scope="col">Method</th><th scope="col">Path</th><th scope="col">Purpose</th></tr></thead>
      <tbody>
        <tr><td><code>POST</code></td><td><code>/api/v1/cards</code></td><td>Register or update an Agent Card (L1 if domain JWKS verifies, otherwise L0)</td></tr>
        <tr><td><code>GET</code></td><td><code>/api/v1/cards/:id</code></td><td>Fetch public card summary, level, revocation status, and report count</td></tr>
        <tr><td><code>GET</code></td><td><code>/api/v1/agents?domain=&amp;number=</code></td><td>Search registered agents by operator domain or E.164 phone number</td></tr>
        <tr><td><code>POST</code></td><td><code>/api/v1/intents</code></td><td>Register a signed Intent and receive a 6-digit <code>code</code> and <code>verify_url</code></td></tr>
        <tr><td><code>GET</code></td><td><code>/api/v1/verify/code/:code</code></td><td>Look up a 6-digit verify code in plain language</td></tr>
        <tr><td><code>POST</code></td><td><code>/api/v1/verify</code></td><td>Verify and explain any compact Avow JWS</td></tr>
        <tr><td><code>POST</code></td><td><code>/api/v1/revocations/sync</code></td><td>Pull an operator's <code>/.well-known/avow/revoked.json</code></td></tr>
        <tr><td><code>POST</code></td><td><code>/api/v1/log-heads</code></td><td>Publish the latest receipt hash of an agent log</td></tr>
        <tr><td><code>POST</code></td><td><code>/api/v1/reports</code></td><td>Report an agent or verify code</td></tr>
      </tbody>
    </table></div>

    <h2 id="example-code">Issue &amp; verify a 6-digit code</h2>
    ${codeBlock(`curl -X POST https://avowprotocol.dev/api/v1/intents \\
  -H "Content-Type: application/json" \\
  -d '{"jws":"<signed-intent-jws>"}'

# Response:
# { "code": "429774", "spoken": "429 774", "verify_url": "https://avowprotocol.dev/v/429774", "expires_at": ... }`, "sh", "Terminal")}
    `,
  });
}

export function docsDeployment() {
  return docsPage({
    path: "/docs/deployment/",
    eyebrow: "Docs · Integration & Operations",
    title: "Self-Hosting & .well-known",
    lead: "Publish your domain's public keys for L1 verification and deploy your own Avow Registry + Website with Docker Compose and Caddy.",
    description:
      "How to publish /.well-known/avow/jwks.json and revoked.json for L1 domain verification and self-host the Avow registry with Docker Compose.",
    toc: [
      ["well-known", "Publish .well-known keys"],
      ["docker", "Run with Docker Compose"],
      ["env", "Environment variables"],
    ],
    body: `
    <h2 id="well-known">Publish <code>.well-known</code> keys</h2>
    <p>To earn automatic <strong>L1 (Domain verified)</strong> status, serve your operator's public Ed25519 JWK set over HTTPS:</p>
    <ul>
      <li><code>https://&lt;your-domain&gt;/.well-known/avow/jwks.json</code> — <code>{ "keys": [ ...publicJwks ] }</code></li>
      <li><code>https://&lt;your-domain&gt;/.well-known/avow/revoked.json</code> — <code>{ "revoked": [ { "jti": "...", "at": ... } ] }</code></li>
    </ul>

    <h2 id="docker">Run with Docker Compose</h2>
    <p>The repository's <code>deploy/</code> folder provides a production stack (Caddy 2 + Registry + PostgreSQL 16):</p>
    ${codeBlock(`cd deploy
cp .env.example .env   # set POSTGRES_PASSWORD, AVOW_SALT, etc.
docker compose up -d --build`, "sh", "Terminal")}

    <h2 id="env">Environment variables</h2>
    <div class="table-wrap"><table>
      <thead><tr><th scope="col">Variable</th><th scope="col">Purpose</th></tr></thead>
      <tbody>
        <tr><td><code>DATABASE_URL</code></td><td>PostgreSQL URL (uses in-memory store when omitted)</td></tr>
        <tr><td><code>PUBLIC_URL</code></td><td>Public origin of the registry service</td></tr>
        <tr><td><code>VERIFY_URL</code></td><td>Origin of the verify page used in generated <code>verify_url</code> links</td></tr>
        <tr><td><code>AVOW_SALT</code></td><td>32+ character random secret for hashing counterparty numbers and IPs (required in production)</td></tr>
        <tr><td><code>ADMIN_TOKEN_SHA256</code></td><td>Hex SHA-256 of the owner's Bearer token to enable <code>/admin</code></td></tr>
      </tbody>
    </table></div>
    `,
  });
}
