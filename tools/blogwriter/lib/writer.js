// One run: candidates → pick → read the article → write → fact-check → checks in code → publish or reject.
import { writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { feedList, fetchCandidates, blockedHosts, isBlockedHost } from './feeds.js';
import { fetchArticle, FetchRefused } from './article.js';
import { loadState, saveState, skipReason, recordUse, similarity } from './state.js';
import { renderPost, existingPosts, istDate, slugifyShort, uniqueSlug, wordCount } from './post.js';
import { checkPost, isFormatOnly, INTERNAL_LINKS, LIMITS } from './checks.js';
import { makeAsk, STR, obj } from './claude.js';

export const USER_AGENT = 'AvowBlogWriter/1.0 (+https://avowprotocol.dev/blog/)';

/** What Avow really is and does (Core 0.3 draft). The model may only describe Avow with these facts. */
export const AVOW_FACTS = `Avow is an open, Apache-2.0 trust protocol for AI agents and machines, a public DRAFT (Avow Core 0.3), created by SharyX and developed in the open. Nobody should be told it is a finished standard, that it is adopted or endorsed by any company, regulator or standards body, or that it "would have prevented" an attack.
Five signed objects (small JSON Web Signatures, Ed25519, keys published on the operator's own web domain at /.well-known/avow/jwks.json):
- Agent Card (identity): who the agent is, that it is an AI (ai: true), who runs it (operator) and who it acts for (principal), its phone/WhatsApp numbers and channels, purposes, the most it may ever do, and optionally signed hashes of its tool descriptions so a changed ("poisoned") MCP tool description is detected, and an instructions_hash that changes when its system prompt changes.
- Intent (why): signed before contact: purpose, who it is for, legal basis, expiry, and the person contacted is stored only as a hash.
- Grant (permission): who allowed the agent to do what: scopes such as message.send or payment.initiate, and limits such as max_amount per action, hours, countries, contacts per day, contacts per person, and a counterparties allow-list. Delegation can only narrow a grant, never widen it.
- Envelope (security): binds one message or request to the sender, intent and grant, including a hash of the exact request body, so changing the amount or the recipient after signing breaks the signature; a one-time ID (jti) with a short expiry stops replays.
- Receipt (accountability): a signed, hash-chained record of what was done, including refusals ("denied" receipts); evidence such as recordings is referenced by hash only.
On calls and messages, an agent gives a 6-digit verify code that anyone can check at avowprotocol.dev/v (who is calling, for whom, why, what it may do, which numbers it may use). WhatsApp/SMS messages can carry a "Check this message" link; emails can carry signed Avow headers; replying STOP records an opt-out that also blocks calls.
Revocation: an operator can revoke a key, card or grant at once (revoked.json on its domain).
Avow Gateway: a company can run a gateway that signs and records for agents that cannot sign themselves; those agents show as "Wrapped by <company>", not plain Verified. It checks limits, hours, opt-outs and stops before a call or message, and it can sit in front of APIs and MCP tool servers.
Status lookup at avowprotocol.dev: check a number, sender, domain or website and see one of four labels: Verified, Wrapped, Unverified (no proof, not an accusation), Reported.
SDKs: TypeScript (@avowprotocol/sdk, with an action guard and a Vercel AI SDK helper) and Python (avowprotocol, with guards for LangChain, OpenAI Agents SDK and browser-use) that check each tool action against the grant and write receipts.
Limits (be honest about them): Avow only helps when the organisation contacting you, or the system receiving a request, uses it; most do not yet. It does not stop a person being talked into paying a scammer who never claimed to be verified, does not patch software vulnerabilities, does not detect malware, does not stop a stolen password being used on a system without Avow, and a stolen signing key works until it is revoked. Voice matching is not proof of identity. Human authentication and banking approvals are still drafts or proposals, not finished features.`;

export const SYSTEM = `You write the blog of avowprotocol.dev, the site of Avow, an open trust protocol for AI agents. Each post takes one real, recent cyber attack, scam or security incident and explains, for ordinary people, shop and online-store owners and small businesses: what happened, who it affects, how signed identity, intent, permission and receipts (Avow) fit the problem, where Avow would not help, and what readers can do today.

House style: plain, calm, honest, no hype, no fear-mongering. British/Indian English spelling (organisation, licence as a noun, behaviour). Short paragraphs, concrete steps. Answer the reader's main question in the first two sentences. Use "you". Headings with "## " (and "### " if needed); "- " bullets; "1. " steps; **bold** sparingly; "> " for at most one tip box. No HTML, no tables, no images, no top-level "# " heading, no raw URLs.

Honesty rules (strict, a post breaking them is thrown away):
- Facts about the incident come ONLY from the source texts you are given, attributed to the publication ("BleepingComputer reports…"). Never add details, numbers, dates, names, amounts or quotes that are not in the sources. If the sources are unclear, say less.
- Never invent statistics, studies, surveys, experts or quotes. Do not write "research shows" or "experts say".
- Do not name private individuals. Name organisations only as the source does.
- Describe Avow only with the facts you are given about it. Never say Avow "would have prevented" or "stopped" the attack, never promise or guarantee anything, never say Avow is adopted, used, endorsed, certified or approved by any company, regulator or government. Say what it changes and what it does not.
- Never claim a company uses Avow. Never give legal or financial advice beyond common-sense safety steps.

${AVOW_FACTS}`;

const PICK = obj({ choices: { type: 'array', items: obj({ index: { type: 'integer' }, why: STR }) }, none_reason: STR });
const ARTICLE = obj({ enough_facts: { type: 'boolean' }, title: STR, description: STR, tags: { type: 'array', items: STR }, slug: STR, body: STR });
const FACTCHECK = obj({
  claims: { type: 'array', items: obj({ claim: STR, supported: { type: 'boolean' } }) },
  title: STR,
  description: STR,
  body: STR,
  publishable: { type: 'boolean' },
  problems: { type: 'array', items: STR },
});
const REPAIR = obj({ title: STR, description: STR, tags: { type: 'array', items: STR }, slug: STR });

/** How many stories are shown to the model, and how many it ranks. */
const SHOWN = 25;
const PICK_MAX = 10;

const LIMITS_TEXT = `Hard limits, checked by a program (count the characters): title at most ${LIMITS.titleMax} characters; description 120–160 characters (never more than ${LIMITS.descMax}); ${LIMITS.tagsMin}–${LIMITS.tagsMax} short lowercase tags; slug lowercase words joined by hyphens, at most 60 characters; body 800–1400 words.`;

const sourceBlock = (sources) => sources.map((s, i) => `=== SOURCE ${i + 1}: ${s.publication} — ${s.title}\nURL: ${s.url}\n${s.text}`).join('\n\n');

/**
 * opts: { fetch, env, out, statePath, dryRun, maxCandidates (articles to try, default 8), existingDirs, now, log, searchGapMs }
 * Returns { status: 'published' | 'none' | 'rejected', file?, post?, problems?, usage }.
 */
export async function run(opts) {
  const { fetch, env = {}, out, statePath, dryRun = false, maxCandidates = 8, existingDirs = [], now = Date.now(), log = () => {}, searchGapMs = 1000 } = opts;
  // Hosts we must not read: the static list, plus any host that answers 401, 403 or 429 during this run.
  const blocked = blockedHosts(env);
  const state = loadState(statePath);
  const posts = existingPosts([...existingDirs, out]);
  const takenSlugs = new Set(posts.map((p) => p.slug));
  const recentTitles = posts.map((p) => p.title);
  const day = Math.floor(now / 86400_000);

  const cands = (await fetchCandidates({ fetch, feeds: feedList(env, { day }), now, days: 7, log, userAgent: USER_AGENT, searchGapMs, blocked }))
    .filter((c) => {
      const why = skipReason(c, state, { now, recentTitles });
      if (why) log(`skip "${c.title}": ${why}`);
      return !why;
    })
    .slice(0, SHOWN);
  if (!cands.length) {
    log('no candidate stories');
    return { status: 'none', reason: 'no candidate stories' };
  }

  const { ask, usage } = makeAsk({ fetch, apiKey: env.ANTHROPIC_API_KEY, model: env.BLOG_MODEL || 'claude-sonnet-5-5', system: SYSTEM });

  const pick = await ask(
    `Recent security stories (last 7 days). Rank up to ${PICK_MAX}, best first, that make a genuinely useful post for ordinary people, shop or online-store owners and small businesses AND where signed identity, intent, permission, verify codes or receipts are relevant: impersonation calls or messages, phishing, fake support, payment redirection, stolen API keys or tokens, AI agent or MCP tool abuse, prompt injection leading to actions, supply-chain tampering, bot fraud, insider misuse. Skip pure patch notes, vulnerability lists, arrests and stories where Avow is irrelevant. If nothing fits, return an empty list and say why.

Recent posts on the blog (do not repeat their topics):
${recentTitles.slice(0, 14).map((t) => `- ${t}`).join('\n') || '- (none)'}

Stories:
${cands.map((c, i) => `${i}. ${c.title} (${c.source}${c.published ? `, ${new Date(c.published).toISOString().slice(0, 10)}` : ''})${c.summary ? `\n   ${c.summary}` : ''}`).join('\n')}`,
    PICK,
    { effort: 'low' }
  );
  const order = [...new Set((pick.choices || []).map((c) => c.index))].filter((i) => Number.isInteger(i) && cands[i]).slice(0, PICK_MAX);
  if (!order.length) {
    log(`model found nothing suitable: ${pick.none_reason || 'no reason given'}`);
    return { status: 'none', reason: pick.none_reason || 'nothing suitable', usage };
  }

  // Read the article (never from a headline alone) and write; if the article lacks the facts, try the next story.
  let story = null;
  let sources = [];
  let draft = null;
  const refused = (e) => {
    if (e instanceof FetchRefused && e.host && !blocked.has(e.host)) {
      blocked.add(e.host);
      log(`${e.host} refused us (HTTP ${e.status}): no more stories from it in this run`);
    }
  };
  let tries = 0;
  for (const i of order) {
    const c = cands[i];
    if (isBlockedHost(c.url, blocked)) {
      log(`skip "${c.title}": its host refused us earlier in this run`);
      continue;
    }
    if (tries >= maxCandidates) break;
    tries++;
    let first;
    try {
      first = await fetchArticle(c.url, { fetch, headline: c.title });
    } catch (e) {
      refused(e);
      log(`could not read "${c.title}": ${e.message}`);
      continue;
    }
    log(`reading "${c.title}" at ${first.url}`);
    sources = [{ ...first, title: first.title || c.title, publication: c.search ? c.source : c.feed }];
    const second = cands.find((x) => x !== c && similarity(x.title, c.title) >= 0.35 && new URL(x.url).hostname !== new URL(c.url).hostname && !isBlockedHost(x.url, blocked));
    if (second) {
      try {
        const a = await fetchArticle(second.url, { fetch, headline: second.title });
        if (a.url !== first.url) sources.push({ ...a, title: a.title || second.title, publication: second.search ? second.source : second.feed });
      } catch (e) {
        refused(e);
        log(`second source skipped: ${e.message}`);
      }
    }
    const d = await ask(
      `Write today's post about this story, using ONLY these sources for facts about the incident.

${sourceBlock(sources)}

First decide: do the sources contain enough facts to explain what happened (what the attackers did, how, and who was affected)? If not, set enough_facts to false, leave the other fields short, and stop. Never write a post that says you only have a headline or limited sources.

Structure (use these exact "## " headings, in this order, plus an opening of two or three sentences before the first heading):
## What happened
## Who this affects
## How Avow fits
## Where Avow would not help
## What you can do today
(In "What you can do today", give separate short lists for people and for shop or business owners.)

${LIMITS_TEXT} The title is specific to the story, no clickbait. You may link our pages with Markdown links to exactly these paths: ${INTERNAL_LINKS.join(', ')} (for example [check a code](/v/)), and the source URLs above. No other links, no "Sources" section (the site adds one). Do not repeat the title as a heading. Today's date in India is ${istDate(now)}.`,
      ARTICLE,
      { effort: 'medium' }
    );
    if (!d.enough_facts) {
      log(`not enough facts in the article for "${c.title}": trying the next story`);
      continue;
    }
    story = c;
    draft = d;
    break;
  }
  if (!story) return { status: 'none', reason: 'none of the chosen articles could be read with enough facts', usage };

  const checked = await ask(
    `Fact-check this draft against the sources. List every factual claim about the incident (who, what, when, how many, how much, how it worked) and mark each supported only if the sources clearly say it. Then return a corrected title, description and body: remove or soften every unsupported claim, keep the structure and headings, and fix anything that breaks the honesty rules (claims that Avow would have prevented the attack, guarantees, claims that anyone uses or endorses Avow, invented numbers, named private individuals). Keep the title at most ${LIMITS.titleMax} characters and the description 120–160 characters.
Set publishable to false if the post would mislead readers even after correction, if the sources lack the facts needed to explain the incident, or if the post talks about having only a headline or limited sources; list the problems.

${sourceBlock(sources)}

=== DRAFT
Title: ${draft.title}
Description: ${draft.description}

${draft.body}`,
    FACTCHECK,
    { effort: 'high' }
  );

  const post = {
    title: (checked.title || draft.title || '').trim(),
    description: (checked.description || draft.description || '').trim(),
    tags: [...new Set((draft.tags || []).map((t) => String(t).toLowerCase().trim()).filter(Boolean))].slice(0, 5),
    slug: uniqueSlug(slugifyShort(draft.slug || checked.title), takenSlugs),
    body: (checked.body || '').trim(),
    sources: sources.map((s) => ({ title: `${s.publication}: ${s.title}`.slice(0, 200), url: s.url })),
    date: istDate(now),
  };
  const sourceText = sources.map((s) => `${s.title}\n${s.text}`).join('\n');
  const ctx = { sourceText, fetchedUrls: sources.map((s) => s.url), takenSlugs };
  const factProblems = checked.publishable ? [] : ['fact-check marked it not publishable', ...(checked.problems || []).map((p) => `fact-check: ${p}`)];
  let problems = [...factProblems, ...checkPost(post, ctx)];

  // One repair call when the only problems are format ones (lengths, tags, slug); then every check again.
  if (!factProblems.length && isFormatOnly(problems)) {
    log(`format problems, asking for a repair: ${problems.join('; ')}`);
    const fix = await ask(
      `Fix only these format problems in a blog post's metadata, keeping the facts and meaning: ${problems.join('; ')}.
${LIMITS_TEXT}
Current title (${post.title.length} characters): ${post.title}
Current description (${post.description.length} characters): ${post.description}
Current tags: ${post.tags.join(', ')}
Current slug: ${post.slug}
Return the title, description, tags and slug (unchanged where they were fine).`,
      REPAIR,
      { effort: 'low' }
    );
    post.title = (fix.title || post.title).trim();
    post.description = (fix.description || post.description).trim();
    if (Array.isArray(fix.tags) && fix.tags.length) post.tags = [...new Set(fix.tags.map((t) => String(t).toLowerCase().trim()).filter(Boolean))].slice(0, 5);
    post.slug = uniqueSlug(slugifyShort(fix.slug || post.slug), takenSlugs);
    problems = checkPost(post, ctx);
  }
  const text = renderPost(post);
  const slug = post.slug;

  if (problems.length) {
    const dir = join(dirname(statePath), 'rejected');
    if (!dryRun) {
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, `${post.date}-${slug}.md`), `${text}\n<!-- rejected: ${JSON.stringify(problems)} -->\n`);
    }
    log(`REJECTED "${post.title}": ${problems.join('; ')}`);
    return { status: 'rejected', post, problems, text, usage };
  }

  if (dryRun) return { status: 'published', dryRun: true, post, text, usage, words: wordCount(post.body) };
  mkdirSync(out, { recursive: true });
  const file = join(out, `${slug}.md`);
  writeFileSync(file, text);
  recordUse(state, { at: new Date(now).toISOString(), storyUrls: [story.url, ...sources.map((s) => s.url)], storyTitle: story.title, postTitle: post.title, slug, tags: post.tags });
  saveState(statePath, state);
  log(`published ${file} (${wordCount(post.body)} words, ${usage.calls} model calls, ${usage.input}+${usage.output} tokens)`);
  return { status: 'published', file, post, text, usage };
}
