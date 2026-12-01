import { page, config } from "../layout.mjs";

export default function community() {
  const body = `
<header class="page-head">
  <div class="wrap">
    <p class="eyebrow">Community &amp; governance</p>
    <h1>Built in the open, owned by no one company</h1>
    <p class="lead">Avow is Apache-2.0 and run in the open so that any company, government or individual can use it and shape it. Developers, security researchers, lawyers, policy people and businesses with real use cases are all welcome.</p>
  </div>
</header>

<div class="wrap">
  <section class="section" aria-labelledby="contribute-h">
    <div class="section-head"><h2 id="contribute-h">How to contribute</h2></div>
    <div class="grid grid-3">
      <article class="card">
        <h3>Share a use case</h3>
        <p>Open an issue labelled <code>use-case</code>: who talks to whom, what could go wrong, and which laws apply where you are. This is the most useful thing you can do right now.</p>
        <p><a href="/use-cases/">See existing use cases →</a></p>
      </article>
      <article class="card">
        <h3>Write code</h3>
        <p>Fork, create a branch, run <code>npm install &amp;&amp; npm test</code>, and open a pull request with tests for new behaviour. Contributions are licensed under Apache-2.0; sign off your commits (<code>git commit -s</code>, Developer Certificate of Origin).</p>
      </article>
      <article class="card">
        <h3>Improve the spec</h3>
        <p>Typos, clarifications and bugs: a pull request is enough. New purpose codes, scopes, channel bindings or any normative change: open an <a href="#proposals">Avow Proposal</a>.</p>
      </article>
    </div>
  </section>

  <section class="section" id="proposals" aria-labelledby="proposals-h">
    <div class="explain" style="border-top:0;padding-top:0">
      <div>
        <h2 id="proposals-h">Avow Proposals (APs)</h2>
        <p>Changes to the spec go through an <strong>Avow Proposal</strong>: an issue that uses the AP template.</p>
        <ol class="steps">
          <li><strong>Problem.</strong> What breaks today, for whom, on which channel?</li>
          <li><strong>Proposal.</strong> The change, with examples.</li>
          <li><strong>Compatibility.</strong> What existing implementations must change.</li>
          <li><strong>Security and privacy impact.</strong> What could an attacker do with it; what personal data does it touch?</li>
        </ol>
        <p>Proposals stay open for comments for at least <strong>14 days</strong>. Maintainers decide by rough consensus and record the decision in the issue. Disagreements go to a call open to all contributors.</p>
      </div>
      <div>
        <h3 style="margin-top:0">Versions</h3>
        <p><code>0.x</code> drafts may change incompatibly. From <code>1.0</code>, the spec follows semantic versioning and keeps backward compatibility within a major version. The conformance test vectors are part of the spec.</p>
        <h3>Maintainers</h3>
        <p>Anyone who has contributed significantly for three months can be nominated. The project aims for maintainers from <strong>at least three different organisations before 1.0</strong>. Today the founding maintainer is the SharyX team.</p>
        <h3>Neutrality</h3>
        <p>No single company controls the spec. SharyX offers a hosted registry, but the protocol never requires a specific registry, vendor or cloud. Anyone can run a registry, and signatures verify without one.</p>
      </div>
    </div>
  </section>

  <section class="section" id="security" aria-labelledby="security-h">
    <div class="card" style="border-color:var(--accent-line)">
      <h2 id="security-h" style="margin-top:0">Reporting a vulnerability</h2>
      <p>Avow is a security protocol, so reports are taken seriously. <strong>Report privately</strong> to <a href="mailto:security@avowprotocol.dev">security@avowprotocol.dev</a>. Please don't open a public issue for a vulnerability.</p>
      <ul>
        <li>Include what you found, how to reproduce it and the version affected.</li>
        <li>We acknowledge within 3 working days and aim to fix critical issues within 30 days.</li>
        <li>We credit reporters who want credit.</li>
      </ul>
      <p class="small muted">Until the avowprotocol.dev mailbox is live, the repository's SECURITY.md lists a fallback address. Spec versions below 1.0 are drafts: use them in production only with short key and grant lifetimes.</p>
    </div>
  </section>

  <section class="section" id="roadmap" aria-labelledby="roadmap-h">
    <div class="section-head"><h2 id="roadmap-h">Roadmap</h2><p class="muted">Order, not dates. Each step lands when it's ready and reviewed.</p></div>
    <ol class="roadmap">
      <li><h3>Avow Core 0.1 draft</h3><p>The five objects, channel bindings, mapping to other standards, a reference SDK and CLI, conformance vectors.</p></li>
      <li class="now"><h3>Avow Core 0.2 draft <span class="tag">now</span></h3><p>Delegation needs <code>agent.delegate</code>, a per-person contact limit, the <code>political</code> purpose, signed MCP tool descriptions, and the rules 0.1 left open, now normative. Public comment open.</p></li>
      <li><h3>Registry</h3><p>Open-source registry: card indexing, operator vetting (assurance levels L0–L3), revocation mirroring, verify codes and the public verify page. A Merkle transparency log for receipt log heads (RFC 6962 style) is planned for a later version.</p></li>
      <li><h3>MCP and A2A profiles</h3><p>Detailed profiles for carrying Avow objects in MCP <code>_meta</code> and A2A extensions and metadata, plus mappings to IETF agent-identity work and W3C Verifiable Credentials once those settle.</p></li>
      <li><h3>Avow 1.0</h3><p>A stable spec under semantic versioning, multiple independent implementations passing the conformance suite, and maintainers from at least three organisations.</p></li>
    </ol>
  </section>

  <section class="section" aria-labelledby="licence-h">
    <div class="grid grid-2">
      <article class="card">
        <h2 id="licence-h" style="margin-top:0;font-size:1.3rem">Licence</h2>
        <p>The spec, SDK, CLI and this website are licensed under the <a href="https://www.apache.org/licenses/LICENSE-2.0" rel="noopener">Apache License 2.0</a>, including its patent grant. Use it commercially, fork it, embed it.</p>
      </article>
      <article class="card">
        <h2 style="margin-top:0;font-size:1.3rem">Created by SharyX</h2>
        <p>Avow was started by SharyX, a company that builds voice and messaging AI agents. It is developed in the open by the Avow contributors. Copyright 2026 The Avow contributors.</p>
      </article>
    </div>
    <p style="margin-top:1.4rem">Everyone is expected to be kind. See the Code of Conduct in the <a href="${config.repo}" rel="noopener">repository</a>.</p>
  </section>
</div>
`;
  return page({
    path: "/community/",
    title: "Community & governance",
    description:
      "How to contribute to Avow, how Avow Proposals work, how to report a vulnerability, the Apache-2.0 licence, and the roadmap from the 0.2 draft to 1.0.",
    body,
  });
}
