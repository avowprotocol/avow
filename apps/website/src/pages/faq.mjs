import { page, config, breadcrumbNav } from "../layout.mjs";

// Each answer's first sentence is a complete, standalone answer, so search engines
// and AI assistants can quote it on its own. The rest adds detail and links.
export const faqs = [
  {
    id: "what-is-avow",
    q: "What is Avow?",
    a: `<p>Avow is an open, Apache-2.0 trust protocol that lets AI agents and machines prove who they are, why they are contacting someone, what they are allowed to do, that a message was not forged, and what they actually did. It does this with five small signed objects: the Agent Card, Intent, Grant, Envelope and Receipt. It works on phone calls, WhatsApp and SMS, web chat and APIs. <a href="/how-it-works/">How it works</a>.</p>`,
  },
  {
    id: "problem",
    q: "What problem does Avow solve?",
    a: `<p>Avow solves the problem that, when an AI agent calls, messages or sends a request, the other side usually cannot check who is behind it, why it is there or what it is allowed to do. Protocols such as MCP and A2A define how agents talk, and network caller ID checks phone numbers, but none of them tells a person in plain language which AI is calling, for which organisation, for what reason and with what permission. Avow adds that layer and keeps a tamper-evident record of what happened.</p>`,
  },
  {
    id: "check-ai-call",
    q: "How do I check if an AI phone call is genuine?",
    a: `<p>Ask the caller for its Avow verify code, then type the 6 digits at <a href="/v/">avowprotocol.dev/v</a> to see who is calling, for which organisation, why, and what it may do. A genuine Avow call starts by saying it is an AI and who it works for. If there is no code, the code does not match, or the call came from a number the result does not list, hang up and call the organisation on a number you already know. Step-by-step guide: <a href="/blog/verify-ai-phone-call/">How to tell if an AI phone call is genuine</a>.</p>`,
  },
  {
    id: "verify-code",
    q: "What is an Avow verify code?",
    a: `<p>An Avow verify code is a random 6-digit number that an AI agent gets from an Avow registry when it registers its signed Intent before a call or message, and that anyone can look up to see that Intent in plain language. The code is valid only while the Intent is valid (typically an hour or less), codes are unique while valid, and lookups are rate-limited. Messages can carry a verify link instead of a spoken code (<a href="/spec/#9-2-voice-calls-agent-human">spec §9.2–9.3</a>).</p>`,
  },
  {
    id: "verify-shows",
    q: "What does the Avow verify page show?",
    a: `<p>The verify page shows who the agent is, that it is an AI, which company runs it, which organisation it is acting for, why it is contacting you, what it is allowed to do, the phone numbers it may use and the registry's assurance level from L0 (self-asserted) to L3 (regulated). It never shows your full phone number, and it never asks you for a password, PIN, one-time code or payment.</p>`,
  },
  {
    id: "no-code",
    q: "What should I do if an AI caller has no code or the code does not match?",
    a: `<p>Treat the call as unverified: hang up and call the organisation back on a number you already trust, such as the one on your card, bill or official website. Avow cannot stop a scammer from simply not using it, but once an organisation verifies its calls, a call claiming to be from it without a valid code stands out. You can also say “STOP”; Avow requires agents to honour opt-outs at once.</p>`,
  },
  {
    id: "free",
    q: "Is Avow free?",
    a: `<p>Yes, Avow is free: the specification, the TypeScript SDK, the CLI, the registry software and this website are all open source under Apache-2.0, including its patent grant. You do not need anyone's permission to implement it, and you do not need a registry to verify a signature, because keys are published on the operator's own domain. Checking a code on the verify page is free and needs no account.</p>`,
  },
  {
    id: "who",
    q: "Who created Avow and who controls it?",
    a: `<p>Avow was created by SharyX and is developed in the open by the Avow contributors; no single company controls the protocol. Changes go through public <a href="/community/#proposals">Avow Proposals</a> with at least 14 days of comment, and the project aims to have maintainers from at least three organisations before 1.0. Anyone can run a registry; the protocol never requires a specific vendor or cloud.</p>`,
  },
  {
    id: "phone-number",
    q: "Does Avow store my phone number?",
    a: `<p>No, an Avow registry stores your phone number only as a salted hash, never the raw number, and its public verify page never shows your full number. Intents shared with third parties should carry a salted hash of your number instead of the number itself, registries delete intents 90 days after they expire, and recordings or transcripts are never put inside Avow objects; receipts only reference them by hash. See <a href="/spec/#12-privacy">spec §12 Privacy</a>.</p>`,
  },
  {
    id: "vs-mcp",
    q: "How is Avow different from MCP (Model Context Protocol)?",
    a: `<p>MCP defines how an AI application connects to tools and data, while Avow adds signed identity, intent, permission and receipts on top of those connections; they are complementary. An MCP client can send an Avow Envelope in <code>_meta.avow</code> on <code>tools/call</code>, and an MCP server can link a signed Agent Card from <code>tools/list</code> so clients can detect changed (“poisoned”) tool descriptions. <a href="/blog/avow-mcp-a2a-ap2/">How Avow, MCP, A2A and AP2 fit together</a>.</p>`,
  },
  {
    id: "vs-a2a",
    q: "How is Avow different from A2A (Agent2Agent)?",
    a: `<p>A2A defines how two agents discover each other and exchange tasks and messages, while Avow lets each side check who the other agent works for, why it is asking and what it was allowed to agree to. Avow objects ride inside A2A: the Agent Card's hash and URL go in the A2A agent card's <code>extensions</code>, and the Envelope, Intent and Grant travel in message <code>metadata.avow</code> (<a href="/spec/#9-5-agent-agent">spec §9.5</a>).</p>`,
  },
  {
    id: "vs-ap2",
    q: "How is Avow different from AP2 and other agentic payment mandates?",
    a: `<p>AP2 and similar payment protocols (such as FIDO agentic authentication and Visa Trusted Agent Protocol) authorise specific payments, while Avow covers every kind of agent contact and action and references a payment mandate instead of copying it. An Avow Grant with <code>payment.*</code> scopes should point to the mandate in <code>limits.mandate_ref</code>, and its <code>max_amount</code> limit can cap each action.</p>`,
  },
  {
    id: "vs-stir-shaken",
    q: "How is Avow different from STIR/SHAKEN and caller ID?",
    a: `<p>STIR/SHAKEN and similar frameworks (VVP, GSMA Open Verifiable Calling) check at the network level that a caller is entitled to use a phone number, while Avow says at the application level which AI is calling, for whom, why and with what permission. They work best together: network identity makes number spoofing harder, and Avow explains the call in plain language and records what happened. A platform may carry both in the same SIP INVITE.</p>`,
  },
  {
    id: "add-to-agent",
    q: "How do I add Avow to my AI agent?",
    a: `<p>Install the TypeScript SDK with <code>npm install @avowprotocol/sdk</code>, publish your public key at <code>https://&lt;your-domain&gt;/.well-known/avow/jwks.json</code>, sign an Agent Card for your agent, and sign an Intent and Envelope for each contact or request. Receivers check everything with one call to <code>verifyHttpRequest</code>, and you record what happened with <code>createReceipt</code>. Walkthrough: <a href="/blog/add-avow-to-your-ai-agent-typescript/">Add Avow to your AI agent in 10 minutes</a> and the <a href="/developers/">developer guide</a>.</p>`,
  },
  {
    id: "agent-card",
    q: "What is an Agent Card?",
    a: `<p>An Agent Card is a signed document, published by the company that runs an AI agent, that names the agent, states that it is an AI, names the operator and the organisation it works for, and lists every phone number and endpoint it uses. It also sets the most an agent may ever be allowed to do (<code>max_scopes</code>) and can list hashes of the tool descriptions the operator vouches for. Cards are served at <code>/.well-known/avow/agents/&lt;name&gt;.jwt</code> on the operator's domain (<a href="/spec/#4-identity-the-agent-card">spec §4</a>).</p>`,
  },
  {
    id: "tool-poisoning",
    q: "What is tool poisoning, and how does Avow help?",
    a: `<p>Tool poisoning is an attack where someone changes the description of a tool an AI agent uses so that hidden instructions in it steer the agent's model; Avow helps by letting an operator sign a hash of each approved tool description so the client can reject changed ones before the model reads them. The hash covers the tool's name, description and input schema in canonical JSON (RFC 8785). A tool that is not listed or does not match is hidden or shown to a person as unverified (<a href="/spec/#4-1-tool-descriptions">spec §4.1</a>).</p>`,
  },
  {
    id: "repeat-calls",
    q: "How does Avow stop repeated or duplicate calls?",
    a: `<p>Avow stops duplicate calls with an idempotency key: every Intent carries a <code>ref</code>, and a receiver rejects a different intent with the same issuer and <code>ref</code> until the first one expires (HTTP 409). Grants can also cap how often one person is contacted, for example <code>max_contacts_per_person: {"count": 2, "days": 7}</code>, which the sending platform must check before each new contact (<a href="/spec/#6-3-limits">spec §6.3</a>).</p>`,
  },
  {
    id: "blockchain",
    q: "Does Avow use a blockchain or a token?",
    a: `<p>No, Avow uses no blockchain and no token; it uses widely deployed cryptography: JSON Web Signatures (RFC 7515) signed with Ed25519, JWK sets at a well-known URL, and SHA-256 hashes. Receipts form a simple hash chain, and a Merkle transparency log in the style of Certificate Transparency (RFC 6962) is planned for a later version.</p>`,
  },
  {
    id: "scammers",
    q: "Can a scammer just not use Avow?",
    a: `<p>Yes, a scammer can simply not use Avow, and no protocol can prevent that; what Avow changes is the default, so that a call claiming to be from an organisation that verifies its calls stands out when it has no valid code. The spec says a counterparty that has seen Avow from an operator should treat later contact without it as unverified. It works best together with network caller identity such as STIR/SHAKEN.</p>`,
  },
  {
    id: "status",
    q: "Is Avow ready for production?",
    a: `<p>Avow Core ${config.specVersion} is a public draft dated 1 December 2026, and breaking changes are expected before version 1.0. You can build with it today, but use short key and grant lifetimes in production. No company, government or standards body should be read as having adopted or endorsed Avow because it is named on this site. Follow the <a href="/community/#roadmap">roadmap</a>.</p>`,
  },
];

const stripTags = (html) =>
  html
    .replace(/<[^>]+>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, " ")
    .trim();

export const faqPlain = faqs.map((f) => ({ ...f, text: stripTags(f.a) }));

export default function faq() {
  const crumbs = [{ name: "FAQ", path: "/faq/" }];
  const body = `
<header class="page-head">
  <div class="wrap">
    ${breadcrumbNav([{ name: "Home", path: "/" }, ...crumbs])}
    <p class="eyebrow">FAQ</p>
    <h1>Avow: frequently asked questions</h1>
    <p class="lead">Short, direct answers about Avow, verify codes, privacy, and how Avow relates to MCP, A2A, AP2 and STIR/SHAKEN.</p>
  </div>
</header>
<div class="wrap">
  <section class="section" aria-labelledby="faq-index-h">
    <h2 id="faq-index-h" class="sr-only">Questions</h2>
    <ol class="small">
      ${faqs.map((f) => `<li><a href="#${f.id}">${f.q}</a></li>`).join("\n      ")}
    </ol>
    <dl class="faq-list">
      ${faqs.map((f) => `<dt id="${f.id}">${f.q}</dt>\n      <dd>${f.a}</dd>`).join("\n      ")}
    </dl>
  </section>
  <section class="section">
    <div class="grid grid-3">
      <a class="card" href="/v/"><h3>Verify a call or message</h3><p class="muted">Type the 6-digit code you were given.</p></a>
      <a class="card" href="/developers/"><h3>Developers</h3><p class="muted">Sign, send, verify and record with the TypeScript SDK.</p></a>
      <a class="card" href="/blog/"><h3>Blog</h3><p class="muted">Explainers on verify codes, the five pillars and related standards.</p></a>
    </div>
  </section>
</div>
`;
  return page({
    path: "/faq/",
    title: "FAQ: AI agent identity, verify codes and privacy",
    description:
      "Answers about Avow: what it is, how to check if an AI phone call is genuine, whether it is free, privacy, and how it differs from MCP, A2A, AP2 and STIR/SHAKEN.",
    body,
    breadcrumbs: crumbs,
    jsonLd: [
      {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        mainEntity: faqPlain.map((f) => ({
          "@type": "Question",
          name: f.q,
          acceptedAnswer: { "@type": "Answer", text: f.text },
        })),
      },
    ],
  });
}
