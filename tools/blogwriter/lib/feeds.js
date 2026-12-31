// Candidate stories: RSS/Atom feeds of security news and official advisories, plus Bing News searches
// for the themes Avow covers. A tiny, tolerant parser: no dependencies, bad feeds are skipped.

export const DEFAULT_FEEDS = [
  { name: 'CISA', url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml' },
  { name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' },
  { name: 'The Record', url: 'https://therecord.media/feed' },
  { name: 'SecurityWeek', url: 'https://www.securityweek.com/feed/' },
  { name: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/' },
  { name: 'The Register', url: 'https://www.theregister.com/security/headlines.atom' },
  { name: 'Dark Reading', url: 'https://www.darkreading.com/rss.xml' },
  { name: 'Help Net Security', url: 'https://www.helpnetsecurity.com/feed/' },
  { name: 'Infosecurity Magazine', url: 'https://www.infosecurity-magazine.com/rss/news/' },
  { name: 'Malwarebytes', url: 'https://www.malwarebytes.com/blog/feed/index.xml' },
];

/** Article hosts that refuse automated reads (HTTP 403 even with browser headers): never picked. */
export const BLOCKED_HOSTS = ['thehackernews.com'];

export const hostOf = (u) => {
  try {
    return new URL(u).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return '';
  }
};
/** True when the URL's host is, or is under, one of the blocked hosts. */
export const isBlockedHost = (u, blocked) => {
  const h = hostOf(u);
  return [...blocked].some((b) => h === b || h.endsWith(`.${b}`));
};
/** Static list plus AVOW_BLOG_BLOCKED_HOSTS (comma list). */
export const blockedHosts = (env = {}) =>
  new Set([...BLOCKED_HOSTS, ...(env.AVOW_BLOG_BLOCKED_HOSTS || '').split(',').map((s) => s.trim().toLowerCase().replace(/^www\./, '')).filter(Boolean)]);

export const NEWS_QUERIES = [
  'AI voice scam', 'deepfake CEO fraud', 'WhatsApp scam India', 'SMS phishing scam', 'fake customer support scam',
  'business email compromise payment', 'API key leak', 'OAuth token theft', 'MCP vulnerability', 'prompt injection attack',
  'AI agent security incident', 'online store bot fraud', 'supply chain attack npm', 'UPI fraud India',
];

/** Bing News RSS search; India topics use the Indian edition. */
export const bingNewsUrl = (q) =>
  `https://www.bing.com/news/search?q=${encodeURIComponent(q)}&format=rss${/\bindia\b|\bupi\b/i.test(q) ? '&setlang=en-IN&cc=IN' : ''}`;

/** A Bing News item link is a click redirect carrying the publisher URL in its `url` parameter. */
export function bingPublisherUrl(link) {
  try {
    const u = new URL(link);
    if (!/(^|\.)bing\.com$/i.test(u.hostname)) return link;
    const target = u.searchParams.get('url');
    return target && /^https?:\/\//i.test(target) ? target : link;
  } catch {
    return link;
  }
}

/** Feeds to read: AVOW_BLOG_FEEDS (comma list of URLs, replaces the publisher feeds) or the defaults, plus news searches. */
export function feedList(env = {}, { day = 0, queries = 4 } = {}) {
  const custom = (env.AVOW_BLOG_FEEDS || '').split(',').map((s) => s.trim()).filter((s) => /^https?:\/\//.test(s));
  const feeds = custom.length ? custom.map((url) => ({ name: new URL(url).hostname, url })) : DEFAULT_FEEDS;
  // A different slice of the searches each day, so the themes rotate.
  const qs = Array.from({ length: Math.min(queries, NEWS_QUERIES.length) }, (_, i) => NEWS_QUERIES[(day * queries + i) % NEWS_QUERIES.length]);
  return [...feeds, ...qs.map((q) => ({ name: `Bing News: ${q}`, url: bingNewsUrl(q), search: true }))];
}

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
export function decodeEntities(s) {
  return s
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => safeChar(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => safeChar(Number(d)))
    .replace(/&([a-z]+);/gi, (m, n) => ENTITIES[n.toLowerCase()] ?? m);
}
const safeChar = (n) => (n > 0 && n < 0x110000 ? String.fromCodePoint(n) : '');

const stripCdata = (s) => s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
// Escaped HTML inside a feed (Atom type="html", RSS descriptions) is decoded, its tags removed, then decoded again.
const clean = (s) => decodeEntities(decodeEntities(stripCdata(s || '')).replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
function tag(block, name) {
  const m = block.match(new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'i'));
  return m ? m[1] : '';
}
function attr(block, name, a) {
  const m = block.match(new RegExp(`<${name}\\s[^>]*${a}=["']([^"']+)["']`, 'i'));
  return m ? decodeEntities(m[1]) : '';
}

/** RSS 2.0 <item> or Atom <entry> → {title, url, published (ms or null), summary, source}. */
export function parseFeed(xml, feedName = '') {
  if (typeof xml !== 'string' || !xml.includes('<')) return [];
  const blocks = [...xml.matchAll(/<(item|entry)(?:\s[^>]*)?>([\s\S]*?)<\/\1>/gi)].map((m) => m[2]);
  const out = [];
  for (const b of blocks) {
    const title = clean(tag(b, 'title'));
    let url = clean(tag(b, 'link'));
    if (!/^https?:\/\//.test(url)) url = attr(b, 'link', 'href');
    if (!/^https?:\/\//.test(url)) {
      const guid = clean(tag(b, 'guid'));
      if (/^https?:\/\//.test(guid)) url = guid;
    }
    const dateText = clean(tag(b, 'pubDate') || tag(b, 'published') || tag(b, 'updated') || tag(b, 'dc:date'));
    const t = Date.parse(dateText);
    const source = clean(tag(b, 'source')) || clean(tag(b, 'News:Source')) || feedName;
    url = bingPublisherUrl(url);
    let summary = clean(tag(b, 'description') || tag(b, 'summary') || tag(b, 'content'));
    if (summary.length > 400) summary = summary.slice(0, 400) + '…';
    if (title && /^https?:\/\//.test(url)) out.push({ title, url, published: Number.isFinite(t) ? t : null, summary, source });
  }
  return out;
}

/** Words that make a story a likely fit for Avow; used to rank candidates before the model sees them. */
const THEME_WORDS = [
  'scam', 'phishing', 'smishing', 'vishing', 'deepfake', 'voice', 'impersonat', 'fraud', 'whatsapp', 'sms', 'call',
  'business email', 'bec', 'invoice', 'payment', 'beneficiary', 'wire', 'api key', 'token', 'oauth', 'credential',
  'ai agent', 'agentic', 'mcp', 'prompt injection', 'llm', 'chatbot', 'supply chain', 'npm', 'pypi', 'bot',
  'e-commerce', 'store', 'shop', 'retail', 'insider', 'bank', 'upi', 'fake support', 'customer support', 'otp',
];
export function themeScore(c) {
  const text = `${c.title} ${c.summary || ''}`.toLowerCase();
  return THEME_WORDS.reduce((n, w) => n + (text.includes(w) ? 1 : 0), 0);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Read every feed (failures are logged and skipped), keep the last `days` days, newest and most on-theme first.
 * Publisher feeds are read in parallel; news searches one at a time, `searchGapMs` apart (search engines answer 429 to bursts).
 */
export async function fetchCandidates({ fetch, feeds, now = Date.now(), days = 7, log = () => {}, timeoutMs = 15000, userAgent, searchGapMs = 1000, blocked = new Set() }) {
  const all = [];
  const read = async (f) => {
    try {
      const r = await fetch(f.url, { headers: { 'user-agent': userAgent, accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml' }, signal: AbortSignal.timeout(timeoutMs) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const items = parseFeed(await r.text(), f.name);
      for (const it of items) all.push({ ...it, feed: f.name, search: Boolean(f.search) });
      log(`feed ok ${f.name}: ${items.length}`);
    } catch (e) {
      log(`feed failed ${f.name} (${f.url}): ${e.message}`);
    }
  };
  const searches = feeds.filter((f) => f.search);
  await Promise.all([
    ...feeds.filter((f) => !f.search).map(read),
    (async () => {
      for (const [i, f] of searches.entries()) {
        if (i > 0 && searchGapMs > 0) await sleep(searchGapMs);
        await read(f);
      }
    })(),
  ]);
  const cutoff = now - days * 86400_000;
  const seen = new Set();
  return all
    .filter((c) => {
      if (!isBlockedHost(c.url, blocked)) return true;
      log(`skip "${c.title}": ${hostOf(c.url)} does not allow automated reads`);
      return false;
    })
    .filter((c) => (c.published == null || (c.published >= cutoff && c.published <= now + 86400_000)))
    .filter((c) => {
      const k = c.url.split('#')[0].replace(/^https?:\/\/(www\.)?/, '');
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    })
    .map((c) => ({ ...c, score: themeScore(c) }))
    .sort((a, b) => b.score - a.score || (b.published ?? 0) - (a.published ?? 0));
}
