// Shared fixtures: a fake feed, a fake article and a fake Anthropic API.
export const NOW = Date.parse('2026-12-31T04:00:00Z');

export const RSS = `<?xml version="1.0"?><rss><channel><title>Sec News</title>
<item><title><![CDATA[Scammers clone bank voices in WhatsApp payment scam]]></title><link>https://news.example/whatsapp-voice-scam</link><pubDate>Tue, 29 Dec 2026 10:00:00 GMT</pubDate><description>&lt;p&gt;A voice phishing wave hit shop owners.&lt;/p&gt;</description></item>
<item><title>Patch Tuesday fixes 40 bugs</title><link>https://news.example/patch</link><pubDate>Tue, 29 Dec 2026 09:00:00 GMT</pubDate></item>
<item><title>Old story</title><link>https://news.example/old</link><pubDate>Tue, 01 Dec 2026 09:00:00 GMT</pubDate></item>
</channel></rss>`;

export const ATOM = `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title type="html">Stolen API keys &amp;amp; MCP tools abused</title><link rel="alternate" href="https://atom.example/mcp-keys"/><updated>2026-12-30T08:00:00Z</updated><summary>Attackers used leaked keys.</summary></entry></feed>`;

export const SOURCE_PARAS = [
  'News Example reports that a group of scammers used cloned voices of bank staff to call shop owners over WhatsApp in December 2026.',
  'According to the report, the callers asked victims to move money to a new account, claiming the old account was frozen, and at least 120 shop owners received such calls.',
  'The publication says one victim lost ₹4,50,000 after transferring money to the account the caller gave, and police have opened an investigation into the calls.',
  'The bank said it never asks customers to move money over a phone call and urged people to call back on the number printed on their card.',
  'Security researchers quoted in the article said the voices were produced with widely available voice cloning tools and short audio clips found online.',
];
export const ARTICLE_HTML = `<html><head><title>Scammers clone bank voices</title><meta property="og:title" content="Scammers clone bank voices in WhatsApp payment scam"><script>var x=1</script><style>.a{}</style></head>
<body><nav>Home | News | About us and many other links that are long enough to pass</nav><article><h1>Scammers clone bank voices</h1>${SOURCE_PARAS.map((p) => `<p>${p}</p>`).join('')}${['first', 'second', 'third', 'fourth', 'fifth', 'sixth', 'seventh', 'eighth', 'ninth', 'tenth'].map((w) => `<p>In its ${w} background note, the report explains how voice phishing campaigns work and why they target busy shop owners at peak hours.</p>`).join('')}</article><footer>Copyright footer text that should be removed from the readable text entirely.</footer></body></html>`;

const filler = (topic, n) =>
  Array.from({ length: n }, (_, i) => `This paragraph about ${topic} explains the idea in plain words for readers who run a shop or simply use a phone every day, part ${['one', 'two', 'three', 'four', 'five', 'six'][i % 6]}.`).join(' ');

export function goodBody(extra = '') {
  return [
    'A cloned voice can now sound like your bank. Here is what happened, and what helps.',
    '## What happened',
    'News Example reports that scammers used cloned voices of bank staff to call shop owners over WhatsApp, and that at least 120 shop owners received such calls. The publication says one victim lost ₹4,50,000.',
    filler('the incident', 6),
    '## Who this affects',
    filler('who is at risk', 8),
    '## How Avow fits',
    'An organisation that uses Avow gives a 6-digit code you can [check](/v/). ' + filler('verify codes and grants', 10),
    '## Where Avow would not help',
    filler('the limits', 8),
    '## What you can do today',
    '- Call back on the number on your card.\n- Never move money because a caller says so.',
    filler('safety steps', 10),
    extra,
  ].join('\n\n');
}

// A furniture-heavy page in the style of a big security-news site: nav, cookie banner, share bar, related posts,
// sidebar and footer around a real article body.
const THN_PARAS = [
  'Zoho has confirmed that unknown attackers stole customer data after compromising two employee accounts used for internal support tools.',
  'The company said the intruders logged in with the stolen credentials and then used the support accounts to export records belonging to a number of business customers.',
  'According to the statement, the attackers did not break the encryption of stored passwords, but they were able to read contact details and support ticket contents.',
  'Zoho said it has reset the affected credentials, added stronger sign-in checks for staff accounts, and is notifying the customers whose records were accessed.',
  'The incident shows how access held by support staff can be turned against customers when an account is taken over, because the tools trust the employee session.',
  'Security teams are advised to review which staff accounts can export customer data, to require phishing-resistant sign-in for those accounts, and to alert on bulk exports.',
];
export const THN_HTML = `<!DOCTYPE html><html><head><title>Zoho Confirms Hackers Stole Customer Data After Compromising Two Employee Accounts</title>
<meta property="og:title" content="Zoho Confirms Hackers Stole Customer Data After Compromising Two Employee Accounts"></head><body>
<header><nav class="main-menu"><ul>${'<li><a href="/x">Data Breaches and Cyber Attacks News Section</a></li>'.repeat(12)}</ul></nav></header>
<div class="cookie-consent"><p>We use cookies to improve your experience on our website and to show you relevant advertising, read our policy.</p></div>
<div class="main-box"><article class="post">
<h1 class="story-title">Zoho Confirms Hackers Stole Customer Data After Compromising Two Employee Accounts</h1>
<div class="postmeta"><span class="author">Newsroom</span> <span>Dec 30, 2026</span></div>
<div class="share-box"><p>Share this article on Facebook, Twitter and LinkedIn with your friends and colleagues today.</p></div>
<div class="articlebody clear cf" id="articlebody">
${THN_PARAS.map((p) => `<p>${p}</p>`).join('\n')}
${['first', 'second', 'third', 'fourth', 'fifth', 'sixth'].map((w) => `<p>In a ${w} update, the company added that it continues to investigate how the employee accounts were first compromised and whether other internal systems were reached.</p>`).join('\n')}
<div class="related-posts"><p>Related: Critical flaw in popular router firmware lets attackers take over home networks remotely.</p></div>
</div></article>
<aside class="sidebar"><p>Popular this week: Ransomware gang leaks hospital files after failed negotiations with the hospital.</p></aside>
</div><div class="newsletter-signup"><p>Subscribe to our newsletter to get the latest cybersecurity news delivered to your inbox every week.</p></div>
<footer><p>Copyright The Example News, all rights reserved, privacy policy and terms of service apply.</p></footer></body></html>`;
export const THN_TEXT_SAMPLE = THN_PARAS;

// A page that is mostly a headline and page furniture (the server dry-run failure).
export const THIN_HTML = `<html><head><title>Zoho Confirms Hackers Stole Customer Data After Compromising Two Employee Accounts</title></head><body>
<nav>${'<a href="/x">Home News Data Breach Vulnerability Malware Expert Insights Webinars</a>'.repeat(10)}</nav>
<article><h1>Zoho Confirms Hackers Stole Customer Data After Compromising Two Employee Accounts</h1>
<p>Zoho confirms hackers stole customer data after compromising two employee accounts.</p>
<div class="related-stories">${'<p>Another story about something else entirely that happened earlier this week in the news.</p>'.repeat(15)}</div></article>
<footer>${'<p>Copyright notice, privacy policy, terms and conditions and contact details for the publication.</p>'.repeat(10)}</footer></body></html>`;

export function makeFetch({ pick = { choices: [{ index: 0, why: 'fits' }], none_reason: '' }, body = goodBody(), factcheck = {}, draft = {}, repair = null, articleStatus = 200, calls = [], requests = [], pages = {}, rss = RSS } = {}) {
  return async (url, init = {}) => {
    calls.push(String(url));
    requests.push({ url: String(url), init });
    const res = (status, text, type = 'text/html') => ({ ok: status < 400, status, url: String(url), headers: { get: () => type }, text: async () => text });
    if (String(url).startsWith('https://api.anthropic.com/')) {
      const req = JSON.parse(init.body);
      const props = Object.keys(req.output_config.format.schema.properties);
      let out;
      if (props.includes('choices')) out = typeof pick === 'function' ? pick(req.messages[0].content) : pick;
      else if (props.includes('claims')) out = { claims: [{ claim: 'calls happened', supported: true }], title: 'Cloned bank voices on WhatsApp: what shop owners can do', description: 'Scammers used cloned voices of bank staff on WhatsApp calls to shop owners. What happened, how signed verify codes help and their limits.', body, publishable: true, problems: [], ...factcheck };
      else if (props.includes('enough_facts')) out = { enough_facts: true, title: 'draft title', description: 'draft description', tags: ['scams', 'voice cloning', 'whatsapp', 'shops'], slug: 'cloned-bank-voices-whatsapp-scam', body, ...(typeof draft === 'function' ? draft(req) : draft) };
      else out = repair || { title: 'Cloned bank voices on WhatsApp: what shops can do', description: 'Scammers used cloned voices of bank staff in WhatsApp calls to shop owners. What happened, how verify codes help, and their limits.', tags: ['scams', 'voice cloning', 'whatsapp'], slug: 'cloned-bank-voices' };
      return res(200, JSON.stringify({ content: [{ type: 'text', text: JSON.stringify(out) }], stop_reason: 'end_turn', usage: { input_tokens: 10, output_tokens: 20 } }), 'application/json');
    }
    if (String(url).includes('bing.com/news/search')) return res(200, '<rss><channel></channel></rss>', 'application/xml');
    if (typeof pages[String(url)] === 'number') return res(pages[String(url)], 'refused');
    if (pages[String(url)]) return res(200, pages[String(url)]);
    if (String(url) === 'https://feed.example/rss') return res(200, rss, 'application/xml');
    if (String(url) === 'https://feed.example/atom') return res(200, ATOM, 'application/xml');
    if (String(url) === 'https://feed.example/broken') throw new Error('connection refused');
    if (String(url) === 'https://news.example/whatsapp-voice-scam') return res(articleStatus, ARTICLE_HTML);
    return res(404, 'not found');
  };
}
