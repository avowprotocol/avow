// Checks in code, after the model's own fact-check. Any problem → the post is not published.

import { wordCount } from './post.js';

export const LIMITS = { titleMax: 70, descMin: 100, descMax: 170, wordsMin: 750, wordsMax: 1500, tagsMin: 3, tagsMax: 5 };

/** Internal pages a post may link to (anything else could break the site check). */
export const INTERNAL_LINKS = ['/', '/v/', '/verify/', '/spec/', '/developers/', '/how-it-works/', '/use-cases/', '/faq/', '/blog/', '/playground/', '/community/', '/about/', '/privacy/'];

export const BANNED = [
  [/\bwould\s+(?:have|'ve)\s+(?:prevented|stopped|blocked|avoided|caught)\b/i, 'claims Avow would have prevented the attack'],
  [/\b(?:could|would)\s+have\s+been\s+(?:prevented|stopped|avoided)\b/i, 'claims the attack would have been prevented'],
  [/\bguarantee[ds]?\b/i, 'makes a guarantee'],
  [/\b100\s?(?:%|per\s?cent)/i, 'claims 100%'],
  [/\b(?:unhackable|foolproof|bulletproof|unbreakable|hack-proof)\b/i, 'claims to be unbreakable'],
  [/\beliminat(?:e|es|ing)\s+(?:all\s+)?(?:fraud|scams?|risk|attacks?)/i, 'claims to eliminate fraud or risk'],
  [/\b(?:certified|compliant|approved|endorsed|recognised|recognized|mandated)\s+(?:by|with|under)\s+(?:the\s+)?(?:RBI|CERT-In|NPCI|SEBI|TRAI|regulators?|government|NIST|CISA|ENISA)\b/i, 'claims regulatory approval or compliance'],
  [/\b(?:RBI|CERT-In|NPCI|SEBI|TRAI)[- ](?:approved|certified|compliant|mandated)\b/i, 'claims regulatory approval or compliance'],
  [/\bAvow\s+is\s+(?:adopted|endorsed|used|deployed|trusted)\s+by\b/i, 'claims Avow is adopted or used by someone'],
  // A named (capitalised) organisation right before "uses Avow"; "a shop that uses Avow" is fine.
  [/\b[A-Z][\w&.'-]*(?:\s+[A-Z][\w&.'-]*)*\s+(?:uses|is\s+using|has\s+adopted|adopted|deployed|has\s+deployed|rolled\s+out|implemented|integrated)\s+Avow\b/, 'claims a company uses Avow'],
  [/\bAvow\b[^.\n]{0,60}\bpartner(?:s|ed|ship)?\b|\bpartner(?:s|ed|ship)?\b[^.\n]{0,60}\bAvow\b/i, 'claims a partnership involving Avow'],
  [/\b(?:studies|research|surveys?|experts?)\s+(?:show|shows|showed|found|suggest|suggests|say|says|agree|prove|proves)\b/i, 'cites unnamed research or experts'],
  // A post must never be written from a headline or admit it lacks the facts.
  [/\bonly\s+(?:have\s+|had\s+|has\s+|see\s+)?(?:the\s+|a\s+)?(?:headline|title)\b|\b(?:the\s+)?headline\s+(?:alone|says|said|states|suggests|tells)\b|\bsource\s+texts?\b|\bthe\s+sources?\s+(?:we|I)\s+(?:have|had|were\s+given)\b|\b(?:we|I)\s+(?:were|was|are|am)\s+(?:only\s+)?given\b|\bpage\s+furniture\b|\b(?:limited|little)\s+(?:source\s+)?(?:material|information)\s+(?:we|I)\s+(?:have|had)\b/i, 'written from a headline or admits missing facts'],
  [/<[a-z!/]/i, 'contains HTML'],
  [/^#\s/m, 'contains a top-level heading'],
];

const FIRST_NAMES = new Set(
  ('james john robert michael william david richard joseph thomas charles christopher daniel matthew anthony mark donald steven paul andrew joshua kevin brian george timothy ronald jason edward jeffrey ryan jacob gary nicholas eric jonathan stephen larry justin scott brandon benjamin samuel frank gregory raymond alexander patrick jack dennis jerry tyler aaron jose adam henry nathan douglas zachary peter kyle walter ethan jeremy harold keith christian roger noah gerald carl terry sean austin arthur lawrence jesse dylan bryan joe jordan billy bruce albert willie gabriel logan alan juan wayne roy ralph randy eugene vincent russell elijah louis bobby philip johnny ' +
   'mary patricia jennifer linda elizabeth barbara susan jessica sarah karen nancy lisa betty margaret sandra ashley kimberly emily donna michelle dorothy carol amanda melissa deborah stephanie rebecca sharon laura cynthia kathleen amy shirley angela helen anna brenda pamela nicole emma samantha katherine christine debra rachel catherine carolyn janet ruth maria heather diane virginia julie joyce victoria olivia kelly christina lauren joan evelyn judith megan cheryl andrea hannah martha jacqueline frances gloria ann teresa kathryn sara janice jean alice madison doris abigail julia judy grace denise amber marilyn beverly danielle theresa sophia marie diana brittany natalie isabella charlotte rose alexis kayla ' +
   'rahul amit sanjay vijay rajesh suresh ramesh arun anil sunil ravi kumar priya pooja neha anjali divya kavya lakshmi meena sunita anita deepak manoj ajay ashok vinod mohan krishna gopal hari karthik senthil murugan arjun rohit vikram nikhil aditya akash sachin rakesh mahesh ganesh prakash sathish sathya venkat srinivas raj ram shyam sita gita rekha usha shanti latha radha geetha mohammed mohammad ahmed ali hassan fatima aisha omar yusuf ibrahim abdul').split(/\s+/)
);
const NOT_SURNAMES = new Set('Security Bank Group Labs Inc Ltd Corp Agency Office Center Centre Police Department Ministry Team Systems Software Networks Technologies Cloud Health Hospital University College Store Stores Market Pay Card Cards Mobile Telecom'.split(' '));

/** Numbers in the body that are not in the source: amounts, counts, dates. */
export function unsupportedNumbers(body, sourceText) {
  const strip = (s) =>
    s
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/\]\([^)]*\)/g, ']')
      .replace(/^\s*\d+\.\s/gm, ' ')
      .replace(/\b6[- ]digit\b/gi, ' ')
      .replace(/\bAvow Core \d+(?:\.\d+)?\b/g, ' ')
      // Names of licences, protocols and versions are not facts about the incident.
      .replace(/\b(?:Apache-|GPL-?v?|LGPL-?v?|MPL-|OAuth |OpenID Connect |TLS ?v?|SSL ?v?|HTTP\/|IPv|Wi-Fi |WPA|FIDO|Web ?3\.?|5G|4G|3G)\d+(?:\.\d+)*\b/gi, ' ')
      .replace(/§\s?\d+(?:\.\d+)*/g, ' ')
      .replace(/\b(?:L[0-3]|Ed25519|SHA-?256|A2A|AP2|2FA|MFA|24\/7|RFC \d+|AP-\d{4})\b/g, ' ');
  const numRe = /(?<![\w.])(\d{1,3}(?:,\d{2,3})+|\d+(?:\.\d+)?)(?![\w])/g;
  const norm = (n) => n.replace(/,/g, '').replace(/\.0+$/, '');
  const inSource = new Set([...strip(sourceText).matchAll(numRe)].map((m) => norm(m[1])));
  const out = [];
  for (const m of strip(body).matchAll(numRe)) {
    const n = norm(m[1]);
    if (/^(2025|2026|2027)$/.test(n)) continue;
    if (!inSource.has(n)) out.push(m[1]);
  }
  return [...new Set(out)];
}

/** "Firstname Lastname" pairs that look like private people and are not in the source. */
export function unknownPersonNames(body, sourceText) {
  const out = [];
  for (const m of body.matchAll(/\b([A-Z][a-z]+)\s+([A-Z][a-z]+)\b/g)) {
    const [pair, first, last] = m;
    if (!FIRST_NAMES.has(first.toLowerCase()) || NOT_SURNAMES.has(last)) continue;
    if (sourceText.includes(pair)) continue;
    out.push(pair);
  }
  return [...new Set(out)];
}

/** Problems that are only about format (lengths, tags, slug): a repair call may fix these without new facts. */
const FORMAT_PROBLEM = /^(title must be|description must be|needs \d+–\d+ tags|bad slug|slug ".*" is already used)/;
export const isFormatOnly = (problems) => problems.length > 0 && problems.every((p) => FORMAT_PROBLEM.test(p));

/** Every problem with a finished post; empty = publishable. */
export function checkPost(post, { sourceText, fetchedUrls, takenSlugs }) {
  const problems = [];
  const { title, description, tags, slug, body, sources } = post;
  if (!title || title.length > LIMITS.titleMax) problems.push(`title must be 1–${LIMITS.titleMax} characters (${title?.length ?? 0})`);
  if (!description || description.length < LIMITS.descMin || description.length > LIMITS.descMax) problems.push(`description must be ${LIMITS.descMin}–${LIMITS.descMax} characters (${description?.length ?? 0})`);
  if (!Array.isArray(tags) || tags.length < LIMITS.tagsMin || tags.length > LIMITS.tagsMax) problems.push(`needs ${LIMITS.tagsMin}–${LIMITS.tagsMax} tags`);
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug || '') || slug.length > 80) problems.push('bad slug');
  if (takenSlugs?.has(slug)) problems.push(`slug "${slug}" is already used`);
  const words = wordCount(body || '');
  if (words < LIMITS.wordsMin || words > LIMITS.wordsMax) problems.push(`must be ${LIMITS.wordsMin}–${LIMITS.wordsMax} words (${words})`);
  if (!/^##\s+Where Avow would not help\s*$/im.test(body)) problems.push('missing the "## Where Avow would not help" section');
  if (!/^##\s+What you can do today\s*$/im.test(body)) problems.push('missing the "## What you can do today" section');
  if (/^##\s+Sources\s*$/im.test(body)) problems.push('has its own Sources section (the site adds one)');
  const meta = [title, description, ...(tags || [])].join('\n');
  for (const [re, why] of BANNED) if (re.test(body) || re.test(meta)) problems.push(why);
  // Links: only our own listed pages, or a source we actually read. No raw URLs.
  const fetched = new Set(fetchedUrls);
  for (const m of body.matchAll(/\]\(([^)\s]+)\)/g)) {
    const href = m[1];
    if (href.startsWith('/')) {
      if (!INTERNAL_LINKS.includes(href)) problems.push(`links to an unlisted page ${href}`);
    } else if (!fetched.has(href)) problems.push(`links to ${href}, which was not read`);
  }
  if (/(?<!\]\()https?:\/\/\S+/.test(body.replace(/\]\([^)]*\)/g, ']'))) problems.push('contains a raw link');
  if (!Array.isArray(sources) || !sources.length) problems.push('no sources');
  for (const s of sources || []) if (!fetched.has(s.url)) problems.push(`source ${s.url} was not read`);
  const nums = unsupportedNumbers(`${title}\n${description}\n${body}`, sourceText);
  if (nums.length) problems.push(`numbers not in the sources: ${nums.join(', ')}`);
  const names = unknownPersonNames(body, sourceText);
  if (names.length) problems.push(`names of people not in the sources: ${names.join(', ')}`);
  return [...new Set(problems)];
}
