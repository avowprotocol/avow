import { page, esc, config } from "../layout.mjs";
import { renderMarkdown } from "../markdown.mjs";

export default function spec({ specSource, specPath }) {
  const rendered = renderMarkdown(specSource);
  const { headings, title } = rendered;
  // The page header shows the title, so drop the document's own <h1>.
  const html = rendered.html.replace(/<h1 [^>]*>[\s\S]*?<\/h1>\n?/, "");

  // Nested TOC: h2 with h3 children
  const items = [];
  for (const h of headings) {
    if (h.level === 2) items.push({ ...h, children: [] });
    else if (h.level === 3 && items.length) items[items.length - 1].children.push(h);
  }
  const tocHtml = items
    .map(
      (h) =>
        `<li><a href="#${h.id}">${esc(h.text)}</a>${
          h.children.length
            ? `<ol>${h.children.map((c) => `<li><a href="#${c.id}">${esc(c.text)}</a></li>`).join("")}</ol>`
            : ""
        }</li>`
    )
    .join("");

  const body = `
<header class="page-head">
  <div class="wrap">
    <p class="eyebrow">Specification</p>
    <h1>${esc(title || "Avow Core")}</h1>
    <div class="doc-meta">
      <span class="tag tag-gold">Draft</span>
      <span class="tag tag-plain">Version ${config.specVersion}</span>
      <span class="tag tag-plain">Apache-2.0</span>
    </div>
    <p class="notice"><strong>Draft.</strong> Breaking changes are expected before 1.0. Use in production only with short key and grant lifetimes. This page is generated at build time from <a href="${config.repo}/blob/main/${specPath}" rel="noopener"><code>${specPath}</code></a>; comments and proposals go to <a href="/community/#proposals">Avow Proposals</a>.</p>
  </div>
</header>
<div class="wrap docs">
  <aside class="toc" aria-label="Table of contents">
    <div class="toc-inner">
      <details>
        <summary>Contents</summary>
        <ol>${tocHtml}</ol>
      </details>
    </div>
  </aside>
  <article class="doc-body spec">
${html}
  </article>
</div>
`;

  return page({
    path: "/spec/",
    title: `Spec · ${title || "Avow Core"}`,
    description:
      "The Avow Core 0.2 draft specification: identifiers and keys, Agent Card and signed tool descriptions, Intent, Grant and limits, Envelope, Receipt, channel bindings, mapping to other standards, revocation, privacy, security and conformance.",
    body,
  });
}
