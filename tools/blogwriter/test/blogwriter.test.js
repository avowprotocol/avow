import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, existsSync, readdirSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseFeed, fetchCandidates, feedList, bingNewsUrl, bingPublisherUrl } from '../lib/feeds.js';
import { extractText, publisherUrlFrom } from '../lib/article.js';
import { loadState, saveState, skipReason, recordUse, similarity, normUrl } from '../lib/state.js';
import { checkPost, unsupportedNumbers, unknownPersonNames } from '../lib/checks.js';
import { renderPost, slugifyShort, istDate, uniqueSlug } from '../lib/post.js';
import { run as runReal } from '../lib/writer.js';
import { fetchArticle, unreadableReason, BROWSER_HEADERS } from '../lib/article.js';
import { fetchCandidates as fc2 } from '../lib/feeds.js';
// Tests do not wait between Google News searches.
const run = (o) => runReal({ searchGapMs: 0, ...o });
import { parseArgs } from '../index.js';
import { NOW, RSS, ATOM, ARTICLE_HTML, SOURCE_PARAS, THN_HTML, THN_TEXT_SAMPLE, THIN_HTML, goodBody, makeFetch } from './helpers.js';

const SOURCE = SOURCE_PARAS.join('\n');
const tmp = () => mkdtempSync(join(tmpdir(), 'avow-blog-'));
const env = { ANTHROPIC_API_KEY: 'test-key', AVOW_BLOG_FEEDS: 'https://feed.example/rss,https://feed.example/atom,https://feed.example/broken' };

test('parseFeed reads RSS and Atom, decodes entities and CDATA', () => {
  const r = parseFeed(RSS, 'Sec');
  assert.equal(r.length, 3);
  assert.equal(r[0].title, 'Scammers clone bank voices in WhatsApp payment scam');
  assert.equal(r[0].url, 'https://news.example/whatsapp-voice-scam');
  assert.equal(r[0].summary, 'A voice phishing wave hit shop owners.');
  assert.ok(r[0].published > 0);
  const a = parseFeed(ATOM, 'Atom');
  assert.equal(a[0].title, 'Stolen API keys & MCP tools abused');
  assert.equal(a[0].url, 'https://atom.example/mcp-keys');
  assert.deepEqual(parseFeed('not xml'), []);
  assert.deepEqual(parseFeed(undefined), []);
});

test('Bing News: the click link gives the publisher URL and the source name', () => {
  const xml = `<rss xmlns:News="https://www.bing.com/news/search?q=x&amp;format=rss"><channel><item><title>Big scam hits shops</title>
<link>http://www.bing.com/news/apiclick.aspx?ref=FexRss&amp;aid=&amp;tid=abc&amp;url=https%3a%2f%2fpaper.example%2fnews%2fbig-scam%3fid%3d7&amp;c=123&amp;mkt=en-in</link>
<pubDate>Tue, 29 Dec 2026 10:00:00 GMT</pubDate><News:Source>The Paper</News:Source></item>
<item><title>No url param</title><link>https://www.bing.com/news/apiclick.aspx?tid=x</link></item></channel></rss>`;
  const x = parseFeed(xml, 'Bing News: q');
  assert.equal(x[0].url, 'https://paper.example/news/big-scam?id=7');
  assert.equal(x[0].source, 'The Paper');
  assert.equal(x[1].url, 'https://www.bing.com/news/apiclick.aspx?tid=x');
  assert.equal(bingPublisherUrl('https://paper.example/a'), 'https://paper.example/a');
  assert.match(bingNewsUrl('WhatsApp scam India'), /format=rss&setlang=en-IN&cc=IN$/);
  assert.match(bingNewsUrl('API key leak'), /q=API%20key%20leak&format=rss$/);
});

test('fetchCandidates skips failing feeds and old items, ranks on-theme stories first', async () => {
  const logs = [];
  const c = await fetchCandidates({ fetch: makeFetch(), feeds: feedList(env, { day: 0, queries: 1 }), now: NOW, log: (m) => logs.push(m), userAgent: 'test', searchGapMs: 0 });
  assert.ok(logs.some((l) => l.includes('feed failed') && l.includes('broken')));
  assert.ok(!c.some((x) => x.title === 'Old story'));
  assert.equal(c[0].title, 'Scammers clone bank voices in WhatsApp payment scam');
});

test('feedList rotates the news searches and accepts custom feeds', () => {
  const a = feedList({}, { day: 0 }).filter((f) => f.search).map((f) => f.url);
  const b = feedList({}, { day: 1 }).filter((f) => f.search).map((f) => f.url);
  assert.notDeepEqual(a, b);
  assert.ok(a.every((u) => u.startsWith('https://www.bing.com/news/search?')));
  assert.equal(feedList({ AVOW_BLOG_FEEDS: 'https://x.example/rss' }).filter((f) => !f.search).length, 1);
  assert.ok(!feedList({}).some((f) => /thehackernews|news\.google/.test(f.url)));
});

test('extractText keeps the article and drops scripts, nav and footer', () => {
  const t = extractText(ARTICLE_HTML);
  assert.ok(t.includes('at least 120 shop owners'));
  assert.ok(!t.includes('var x'));
  assert.ok(!t.includes('Copyright footer'));
  assert.ok(!t.includes('Home | News'));
  assert.equal(publisherUrlFrom('<a href="https://news.google.com/x">g</a><a href="https://paper.example/story">p</a>'), 'https://paper.example/story');
});

test('dedupe: same story within 60 days, and topics close to recent posts, are skipped', () => {
  const s = { used: [] };
  recordUse(s, { at: new Date(NOW - 10 * 86400_000).toISOString(), storyUrls: ['https://www.news.example/a?utm_source=x'], storyTitle: 'Bank voice clone scam hits shops', postTitle: 'Voice clones of bank staff', slug: 'x', tags: [] });
  assert.equal(skipReason({ url: 'https://news.example/a', title: 'Different' }, s, { now: NOW }), 'story already used');
  assert.match(skipReason({ url: 'https://other.example/b', title: 'Bank voice clone scam hits more shops' }, s, { now: NOW }), /too close/);
  assert.equal(skipReason({ url: 'https://other.example/c', title: 'Ransomware gang leaks hospital files' }, s, { now: NOW }), null);
  const old = { used: [{ at: new Date(NOW - 90 * 86400_000).toISOString(), url: 'https://news.example/a', title_norm: 'x' }] };
  assert.equal(skipReason({ url: 'https://news.example/a', title: 'Totally new words here' }, old, { now: NOW }), null);
  assert.equal(normUrl('https://www.a.example/p/?utm_medium=x#top'), 'a.example/p');
  assert.ok(similarity('Bank voice clone scam', 'bank voice clone scam') === 1);
});

test('state saves atomically and loads', () => {
  const d = tmp();
  const p = join(d, 'sub', 'state.json');
  assert.deepEqual(loadState(p).used, []);
  saveState(p, { used: [{ at: 'x' }] });
  assert.equal(loadState(p).used.length, 1);
});

const goodPost = (over = {}) => ({
  title: 'Cloned bank voices on WhatsApp: what shop owners can do',
  description: 'Scammers used cloned voices of bank staff on WhatsApp calls to shop owners. What happened, how signed verify codes help and their limits.',
  tags: ['scams', 'voice cloning', 'whatsapp'],
  slug: 'cloned-bank-voices',
  body: goodBody(),
  sources: [{ title: 'News Example: story', url: 'https://news.example/whatsapp-voice-scam' }],
  ...over,
});
const ctx = { sourceText: SOURCE, fetchedUrls: ['https://news.example/whatsapp-voice-scam'], takenSlugs: new Set(['taken']) };

test('checkPost passes a good post', () => {
  assert.deepEqual(checkPost(goodPost(), ctx), []);
});

test('checkPost: numbers must come from the source', () => {
  assert.deepEqual(unsupportedNumbers('It hit 120 shops and cost ₹4,50,000 in 2026; a 6-digit code; Avow Core 0.3 §9.2.', SOURCE), []);
  assert.deepEqual(unsupportedNumbers('It hit 5,000 shops and 37 banks.', SOURCE), ['5,000', '37']);
  assert.deepEqual(unsupportedNumbers('Avow is Apache-2.0 and works with OAuth 2.0, TLS 1.3 and HTTP/2.', SOURCE), []);
  assert.deepEqual(unsupportedNumbers('Version 2.0 leaked 42 records.', SOURCE), ['2.0', '42']);
  assert.ok(checkPost(goodPost({ body: goodBody('Losses reached 9,999 rupees.') }), ctx).some((p) => p.includes('9,999')));
});

test('checkPost: banned claims', () => {
  for (const bad of ['Avow would have prevented this attack.', 'We guarantee safety.', 'It is 100% safe.', 'Avow is unhackable.', 'Avow is certified by the RBI.', 'Avow is adopted by banks.', 'Big Bank uses Avow for calls.', 'Avow partnered with the bank.']) {
    assert.ok(checkPost(goodPost({ body: goodBody(bad) }), ctx).length > 0, bad);
  }
  assert.deepEqual(checkPost(goodPost({ body: goodBody('A shop that uses Avow can show a code.') }), ctx), []);
});

test('checkPost: names of private people not in the source', () => {
  assert.deepEqual(unknownPersonNames('Priya Sharma lost money. Security Bank said no.', SOURCE), ['Priya Sharma']);
  assert.deepEqual(unknownPersonNames('News Example reports. Rahul Security Team said.', SOURCE), []);
  assert.ok(checkPost(goodPost({ body: goodBody('John Smith was called.') }), ctx).some((p) => p.includes('John Smith')));
});

test('checkPost: required sections, links, sources, lengths and slug', () => {
  assert.ok(checkPost(goodPost({ body: goodBody().replace('## Where Avow would not help', '## Limits') }), ctx).some((p) => p.includes('Where Avow would not help')));
  assert.ok(checkPost(goodPost({ body: goodBody('See [this](https://evil.example/x).') }), ctx).some((p) => p.includes('not read')));
  assert.ok(checkPost(goodPost({ body: goodBody('See [spec](/spec/#4-identity).') }), ctx).some((p) => p.includes('unlisted page')));
  assert.ok(checkPost(goodPost({ body: goodBody('Visit https://raw.example now.') }), ctx).some((p) => p.includes('raw link')));
  assert.ok(checkPost(goodPost({ sources: [{ title: 'x', url: 'https://other.example' }] }), ctx).some((p) => p.includes('was not read')));
  assert.ok(checkPost(goodPost({ slug: 'taken' }), ctx).some((p) => p.includes('already used')));
  assert.ok(checkPost(goodPost({ title: 'x'.repeat(71) }), ctx).some((p) => p.includes('title')));
  assert.ok(checkPost(goodPost({ body: '## What happened\nshort' }), ctx).some((p) => p.includes('words')));
  assert.ok(checkPost(goodPost({ body: goodBody('<b>html</b>') }), ctx).some((p) => p.includes('HTML')));
});

test('renderPost writes front matter the website can parse', async () => {
  const text = renderPost({ ...goodPost(), date: '2026-12-31' });
  assert.match(text, /^---\ntitle: "Cloned bank voices/);
  assert.match(text, /\nsources: \[\{"title":"News Example: story","url":"https:\/\/news\.example\/whatsapp-voice-scam"\}\]\n/);
  assert.match(text, /\nai_assisted: true\n---\n/);
  const { parsePost } = await import('../../../apps/website/src/pages/blog.mjs');
  const p = parsePost('cloned-bank-voices', text);
  assert.equal(p.aiAssisted, true);
  assert.equal(p.sources[0].url, 'https://news.example/whatsapp-voice-scam');
  assert.equal(p.tags.length, 3);
});

test('slugs, IST dates', () => {
  assert.equal(slugifyShort('Cloned Bank Voices: WhatsApp Scam!'), 'cloned-bank-voices-whatsapp-scam');
  assert.ok(slugifyShort('a'.repeat(30) + ' ' + 'b'.repeat(30) + ' ' + 'c'.repeat(30)).length <= 70);
  assert.equal(istDate(Date.parse('2026-12-31T20:00:00Z')), '2027-01-01');
  assert.equal(uniqueSlug('x', new Set(['x', 'x-2'])), 'x-3');
});

test('parseArgs', () => {
  const o = parseArgs(['run', '--out', '/tmp/p', '--state', '/tmp/s.json', '--dry-run', '--max-candidates', '5']);
  assert.equal(o.dryRun, true);
  assert.equal(o.maxCandidates, 5);
  assert.ok(o.existingDirs[0].endsWith('apps/website/src/blog'));
  assert.throws(() => parseArgs(['run', '--out', '/tmp/p']));
  assert.throws(() => parseArgs(['write']));
});

test('full run (network and model mocked): publishes a post and records the story', async () => {
  const d = tmp();
  const out = join(d, 'posts');
  const statePath = join(d, 'state', 'state.json');
  const calls = [];
  const r = await run({ fetch: makeFetch({ calls }), env, out, statePath, now: NOW, existingDirs: [] });
  assert.equal(r.status, 'published', JSON.stringify(r.problems));
  const text = readFileSync(r.file, 'utf8');
  assert.match(text, /ai_assisted: true/);
  assert.match(text, /date: 2026-12-31/);
  assert.equal(loadState(statePath).used.length, 1);
  assert.equal(calls.filter((u) => u.startsWith('https://api.anthropic.com/')).length, 3);
  // The same story is not used again the next day.
  const r2 = await run({ fetch: makeFetch(), env, out, statePath, now: NOW + 86400_000, existingDirs: [] });
  assert.notEqual(r2.status, 'published');
});

test('full run: a failing check rejects, writes nothing to the blog and keeps the state', async () => {
  const d = tmp();
  const out = join(d, 'posts');
  const statePath = join(d, 'state.json');
  const r = await run({ fetch: makeFetch({ body: goodBody('Avow would have prevented this. 777 people.') }), env, out, statePath, now: NOW, existingDirs: [] });
  assert.equal(r.status, 'rejected');
  assert.ok(r.problems.some((p) => p.includes('prevented')));
  assert.ok(r.problems.some((p) => p.includes('777')));
  assert.ok(!existsSync(out));
  assert.equal(readdirSync(join(d, 'rejected')).length, 1);
  assert.ok(!existsSync(statePath));
});

test('full run: fact-check "not publishable" rejects', async () => {
  const d = tmp();
  const r = await run({ fetch: makeFetch({ factcheck: { publishable: false, problems: ['main claim unsupported'] } }), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [] });
  assert.equal(r.status, 'rejected');
  assert.ok(r.problems.includes('fact-check: main claim unsupported'));
});

test('full run: nothing suitable, or the article cannot be read → no post', async () => {
  const d = tmp();
  const a = await run({ fetch: makeFetch({ pick: { choices: [], none_reason: 'all patch notes' } }), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [] });
  assert.equal(a.status, 'none');
  const b = await run({ fetch: makeFetch({ articleStatus: 403 }), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [] });
  assert.equal(b.status, 'none');
  assert.match(b.reason, /could be read/);
});

test('full run: dry run writes nothing', async () => {
  const d = tmp();
  const r = await run({ fetch: makeFetch(), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [], dryRun: true });
  assert.equal(r.status, 'published');
  assert.ok(r.dryRun);
  assert.ok(!existsSync(join(d, 'p')));
  assert.ok(!existsSync(join(d, 's.json')));
});

test('existing slugs in the built-in blog are not reused', async () => {
  const d = tmp();
  const builtIn = join(d, 'builtin');
  mkdirSync(builtIn);
  writeFileSync(join(builtIn, 'cloned-bank-voices-whatsapp-scam.md'), '---\ntitle: Old\ndate: 2026-12-01\n---\nx');
  const r = await run({ fetch: makeFetch(), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [builtIn] });
  assert.equal(r.status, 'published', JSON.stringify(r.problems));
  assert.equal(r.post.slug, 'cloned-bank-voices-whatsapp-scam-2');
});

test('no API key is an error, not a silent skip', async () => {
  const d = tmp();
  await assert.rejects(run({ fetch: makeFetch(), env: { AVOW_BLOG_FEEDS: env.AVOW_BLOG_FEEDS }, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [] }), /ANTHROPIC_API_KEY/);
});


// ---- server dry-run fixes: thin pages, format repair, gentle Google News ----

const RSS2 = `<rss><channel>
<item><title>Zoho Confirms Hackers Stole Customer Data After Compromising Two Employee Accounts</title><link>https://thn.example/zoho-thin</link><pubDate>Tue, 29 Dec 2026 10:00:00 GMT</pubDate></item>
<item><title>Scammers clone bank voices in WhatsApp payment scam</title><link>https://news.example/whatsapp-voice-scam</link><pubDate>Tue, 29 Dec 2026 09:00:00 GMT</pubDate></item>
</channel></rss>`;

// Choose stories in the order given, by the start of their titles in the model's prompt.
const byTitle = (starts) => (prompt) => ({
  choices: starts.map((t) => ({ index: Number((prompt.match(new RegExp(`^(\\d+)\\. ${t}`, 'm')) || [])[1]), why: t })),
  none_reason: '',
});

test('extractText: a furniture-heavy news page keeps only the article paragraphs', () => {
  const t = extractText(THN_HTML);
  for (const p of THN_TEXT_SAMPLE) assert.ok(t.includes(p), p.slice(0, 40));
  for (const junk of ['cookies', 'Share this article', 'Related:', 'Popular this week', 'Subscribe to our newsletter', 'Copyright', 'Data Breaches and Cyber Attacks News Section']) {
    assert.ok(!t.includes(junk), junk);
  }
  assert.equal(unreadableReason(t, 'Zoho Confirms Hackers Stole Customer Data After Compromising Two Employee Accounts'), null);
});

test('a page that is mostly a headline and furniture is unreadable', async () => {
  const t = extractText(THIN_HTML);
  assert.match(unreadableReason(t, 'Zoho Confirms Hackers Stole Customer Data'), /too little article text/);
  await assert.rejects(fetchArticle('https://thn.example/zoho-thin', { fetch: makeFetch({ pages: { 'https://thn.example/zoho-thin': THIN_HTML } }), headline: 'Zoho Confirms Hackers Stole Customer Data' }), /too little/);
});

test('enough words but not about the headline is unreadable', () => {
  const text = Array.from({ length: 40 }, () => 'The weather in the hills was pleasant and many families went walking on the weekend trails.').join('\n');
  assert.match(unreadableReason(text, 'Zoho Confirms Hackers Stole Customer Data'), /does not talk about the headline/);
});

test('articles are fetched with browser-like headers', async () => {
  const requests = [];
  await fetchArticle('https://news.example/whatsapp-voice-scam', { fetch: makeFetch({ requests }), headline: 'Scammers clone bank voices in WhatsApp payment scam' });
  const h = requests[0].init.headers;
  assert.match(h['user-agent'], /Mozilla\/5\.0/);
  assert.equal(h['accept-language'], BROWSER_HEADERS['accept-language']);
});

test('full run: a thin first pick is skipped and the next story is used', async () => {
  const d = tmp();
  const logs = [];
  const f = makeFetch({ rss: RSS2, pages: { 'https://thn.example/zoho-thin': THIN_HTML }, pick: byTitle(['Zoho Confirms', 'Scammers clone']) });
  const r = await run({ fetch: f, env: { ...env, AVOW_BLOG_FEEDS: 'https://feed.example/rss' }, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [], log: (m) => logs.push(m) });
  assert.equal(r.status, 'published', JSON.stringify(r.problems));
  assert.ok(logs.some((l) => l.includes('could not read') && l.includes('too little article text')));
  assert.equal(r.post.sources[0].url, 'https://news.example/whatsapp-voice-scam');
});

test('full run: the writer saying "not enough facts" moves on, and with no more stories there is no post', async () => {
  const d = tmp();
  const r = await run({ fetch: makeFetch({ draft: { enough_facts: false } }), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [] });
  assert.equal(r.status, 'none');
  assert.match(r.reason, /enough facts/);
  assert.ok(!existsSync(join(d, 'p')));
});

test('checkPost rejects posts written from a headline', () => {
  for (const bad of ['We only have the headline for this story.', 'The headline says data was stolen.', 'The source text we have is short.', 'We were given little to go on.', 'The page was mostly page furniture.']) {
    assert.ok(checkPost(goodPost({ body: goodBody(bad) }), ctx).some((p) => p.includes('headline')), bad);
  }
});

test('full run: format-only problems get one repair call, then every check again', async () => {
  const d = tmp();
  const calls = [];
  const long = { title: 'Cloned bank voices hit shop owners on WhatsApp in a payment scam: what happened and what to do', description: 'Scammers used cloned voices of bank staff on WhatsApp calls to shop owners and asked them to move money. What happened, how signed verify codes help, where they do not, and what to do today.' };
  const r = await run({ fetch: makeFetch({ factcheck: long, calls }), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [] });
  assert.equal(r.status, 'published', JSON.stringify(r.problems));
  assert.ok(r.post.title.length <= 70);
  assert.equal(calls.filter((u) => u.startsWith('https://api.anthropic.com/')).length, 4);
});

test('full run: a repair that is still too long is rejected', async () => {
  const d = tmp();
  const long = { title: 'x'.repeat(90) };
  const r = await run({ fetch: makeFetch({ factcheck: long, repair: { title: 'y'.repeat(90), description: 'short', tags: ['a', 'b', 'c'], slug: 'y' } }), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [] });
  assert.equal(r.status, 'rejected');
  assert.ok(r.problems.some((p) => p.startsWith('title must be')));
});

test('full run: no repair call when there are also content problems', async () => {
  const d = tmp();
  const calls = [];
  const r = await run({ fetch: makeFetch({ factcheck: { title: 'x'.repeat(90) }, body: goodBody('Avow would have prevented it.'), calls }), env, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [] });
  assert.equal(r.status, 'rejected');
  assert.equal(calls.filter((u) => u.startsWith('https://api.anthropic.com/')).length, 3);
});

test('news searches are fetched one at a time, spaced out', async () => {
  const times = [];
  const fetch = async (url) => {
    times.push({ url: String(url), t: Date.now() });
    return { ok: true, status: 200, text: async () => '<rss></rss>', headers: { get: () => 'application/xml' } };
  };
  const feeds = [{ name: 'p', url: 'https://p.example/rss' }, ...['a', 'b', 'c'].map((q) => ({ name: q, url: bingNewsUrl(q), search: true }))];
  await fc2({ fetch, feeds, now: NOW, userAgent: 't', searchGapMs: 40 });
  const g = times.filter((x) => x.url.includes('bing.com')).map((x) => x.t);
  assert.equal(g.length, 3);
  assert.ok(g[1] - g[0] >= 35 && g[2] - g[1] >= 35, JSON.stringify(g));
});


// ---- second server dry run: refusing hosts, Bing, ranked fallback ----

const rssOf = (items) => `<rss><channel>${items.map(([t, u]) => `<item><title>${t}</title><link>${u}</link><pubDate>Tue, 29 Dec 2026 10:00:00 GMT</pubDate></item>`).join('')}</channel></rss>`;

test('stories from statically blocked hosts are never candidates', async () => {
  const logs = [];
  const f = makeFetch({ rss: rssOf([['Hackers steal API keys from shops', 'https://thehackernews.com/2026/12/x.html'], ['Scammers clone bank voices in WhatsApp payment scam', 'https://news.example/whatsapp-voice-scam']]) });
  const c = await fetchCandidates({ fetch: f, feeds: [{ name: 'f', url: 'https://feed.example/rss' }], now: NOW, userAgent: 't', searchGapMs: 0, blocked: new Set(['thehackernews.com']), log: (m) => logs.push(m) });
  assert.deepEqual(c.map((x) => x.url), ['https://news.example/whatsapp-voice-scam']);
  assert.ok(logs.some((l) => l.includes('does not allow automated reads')));
});

test('full run: after a 403 the host is dropped, and the next ranked story is used', async () => {
  const d = tmp();
  const calls = [];
  const logs = [];
  const f = makeFetch({
    calls,
    rss: rssOf([['Payment scam hits online stores', 'https://refuser.example/a'], ['Fake support agents phish shop owners', 'https://refuser.example/b'], ['Scammers clone bank voices in WhatsApp payment scam', 'https://news.example/whatsapp-voice-scam']]),
    pages: { 'https://refuser.example/a': 403, 'https://refuser.example/b': THIN_HTML },
    pick: byTitle(['Payment scam', 'Fake support', 'Scammers clone']),
  });
  const r = await run({ fetch: f, env: { ...env, AVOW_BLOG_FEEDS: 'https://feed.example/rss' }, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [], log: (m) => logs.push(m) });
  assert.equal(r.status, 'published', JSON.stringify(r.problems));
  assert.equal(r.post.sources[0].url, 'https://news.example/whatsapp-voice-scam');
  assert.ok(!calls.includes('https://refuser.example/b'), 'second story from the refusing host was not fetched');
  assert.ok(logs.some((l) => l.includes('refuser.example refused us (HTTP 403)')));
});

test('full run: ranked picks are tried in order up to --max-candidates', async () => {
  const d = tmp();
  const calls = [];
  const items = ['one', 'two', 'three', 'four'].map((w) => [`Scam wave ${w} hits shop owners`, `https://thin.example/${w}`]);
  const pages = Object.fromEntries(items.map(([, u]) => [u, THIN_HTML]));
  const f = makeFetch({ calls, rss: rssOf(items), pages, pick: byTitle(items.map(([t]) => t)) });
  const r = await run({ fetch: f, env: { ...env, AVOW_BLOG_FEEDS: 'https://feed.example/rss' }, out: join(d, 'p'), statePath: join(d, 's.json'), now: NOW, existingDirs: [], maxCandidates: 2 });
  assert.equal(r.status, 'none');
  assert.deepEqual(calls.filter((u) => u.startsWith('https://thin.example/')), ['https://thin.example/one', 'https://thin.example/two']);
});

test('fetchArticle follows a search click page to the publisher', async () => {
  const click = 'https://www.bing.com/news/apiclick.aspx?tid=x';
  const f = makeFetch({ pages: { [click]: '<html><head><meta http-equiv="refresh" content="0;url=https://news.example/whatsapp-voice-scam"></head></html>' } });
  const a = await fetchArticle(click, { fetch: f, headline: 'Scammers clone bank voices in WhatsApp payment scam' });
  assert.equal(a.url, 'https://news.example/whatsapp-voice-scam');
});
