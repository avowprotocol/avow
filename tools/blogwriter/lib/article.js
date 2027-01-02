// Fetch a story's page and keep only the article's own paragraphs. We never write from a headline alone:
// a page whose paragraphs are too few, or do not talk about the headline, counts as unreadable.

import { decodeEntities } from './feeds.js';
import { tokens } from './state.js';

/** Request headers for article pages: a normal browser, so publishers serve the full page. */
export const BROWSER_HEADERS = {
  'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'accept-language': 'en-GB,en;q=0.9',
};

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const JUNK_TAGS = /^(script|style|noscript|svg|nav|header|footer|aside|form|iframe|template|figure|button|select)$/i;
const JUNK_ATTR = /\b(?:class|id|role|aria-label)=["'][^"']*(?:related|share|sharing|social|cookie|consent|newsletter|subscribe|comment|sidebar|footer|navbar|nav-|menu|breadcrumb|promo|advert|\bads?\b|sponsor|popular|trending|recommend|author-bio|tags?-list|widget|banner|modal|signup|paywall)[^"']*["']/i;

const ARTICLE_ATTR = /itemprop=["']articleBody["']|class=["'][^"']*(?:articlebody|article-body|article__body|post-body|entry-content|story-body|article-content|post-content)[^"']*["']/i;

/** Remove an element and everything inside it, for each opening tag `isJunk` accepts (depth-counted, tolerant). */
function removeBlocks(html, isJunk) {
  const tagRe = /<\/?([a-zA-Z][a-zA-Z0-9-]*)\b[^>]*?>/g;
  let out = '';
  let last = 0;
  let m;
  while ((m = tagRe.exec(html))) {
    const [whole, name] = m;
    if (whole.startsWith('</') || VOID.has(name.toLowerCase()) || whole.endsWith('/>') || !isJunk(name, whole)) continue;
    // Find the matching close tag of the same name.
    const re = new RegExp(`<(/?)${name}\\b[^>]*?>`, 'gi');
    re.lastIndex = tagRe.lastIndex;
    let depth = 1;
    let end = html.length;
    let x;
    while ((x = re.exec(html))) {
      if (x[0].endsWith('/>')) continue;
      depth += x[1] ? -1 : 1;
      if (depth === 0) {
        end = re.lastIndex;
        break;
      }
    }
    out += html.slice(last, m.index);
    last = end;
    tagRe.lastIndex = end;
  }
  return out + html.slice(last);
}

/** The part of the page most likely to be the article: from the first matching container to the end. */
function articleRegion(html) {
  const markers = [
    /<[a-z]+[^>]*itemprop=["']articleBody["'][^>]*>/i,
    /<[a-z]+[^>]*class=["'][^"']*(?:articlebody|article-body|article__body|post-body|entry-content|story-body|article-content|post-content)[^"']*["'][^>]*>/i,
    /<article\b[^>]*>/i,
    /<main\b[^>]*>/i,
  ];
  for (const re of markers) {
    const m = re.exec(html);
    if (m) return html.slice(m.index);
  }
  return html;
}

const clean = (s) => decodeEntities(s.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
const words = (s) => s.split(/\s+/).filter(Boolean).length;

/** The article's paragraphs as plain text (one per line), capped. */
export function extractText(html, cap = 12000) {
  if (typeof html !== 'string') return '';
  let s = html.replace(/<!--[\s\S]*?-->/g, ' ');
  // Never remove the article container itself, even if its class also says "share-enabled" or similar.
  const isArticle = (name, tag) => /^(article|main|body|html)$/i.test(name) || ARTICLE_ATTR.test(tag);
  s = removeBlocks(s, (name, tag) => !isArticle(name, tag) && (JUNK_TAGS.test(name) || JUNK_ATTR.test(tag)));
  s = articleRegion(s);
  const paras = [...s.matchAll(/<(p|h2|h3|li|blockquote)\b[^>]*>([\s\S]*?)<\/\1>/gi)]
    .map((m) => ({ kind: m[1].toLowerCase(), text: clean(m[2]) }))
    // Headings stay for context; list items and paragraphs need to be real sentences.
    .filter((p) => (p.kind === 'h2' || p.kind === 'h3' ? words(p.text) >= 2 : words(p.text) >= 8))
    .map((p) => p.text);
  const seen = new Set();
  const text = paras.filter((p) => (seen.has(p) ? false : (seen.add(p), true))).join('\n');
  return text.length > cap ? text.slice(0, cap) : text;
}

/** Why the text is not enough to write from, or null. */
export function unreadableReason(text, headline, { minWords = 250 } = {}) {
  const n = words(text);
  if (n < minWords) return `too little article text (${n} words, need ${minWords})`;
  const head = [...tokens(headline)].filter((w) => w.length > 3);
  if (head.length) {
    const body = text.toLowerCase();
    const hits = head.filter((w) => body.includes(w)).length;
    if (hits < Math.min(2, head.length)) return `the text does not talk about the headline (${hits} of ${head.length} key words)`;
  }
  return null;
}

const metaTitle = (html) => {
  const m = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i) || html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  return m ? decodeEntities(m[1]).replace(/\s+/g, ' ').trim() : '';
};

/** A redirect page (a search engine's click page) that did not redirect: find the publisher's URL, or null. */
export function publisherUrlFrom(html) {
  const m =
    html.match(/data-n-au=["'](https?:\/\/[^"']+)["']/i) ||
    html.match(/<meta[^>]+http-equiv=["']refresh["'][^>]+url=([^"'>]+)/i) ||
    html.match(/<a[^>]+href=["'](https?:\/\/(?!(?:[a-z0-9-]+\.)*(?:google|bing|msn|microsoft)\.)[^"']+)["'][^>]*>/i);
  return m ? decodeEntities(m[1]).trim() : null;
}

/** An error that says which host refused us (401, 403, 429), so the run can stop trying that host. */
export class FetchRefused extends Error {
  constructor(status, url) {
    super(`HTTP ${status} for ${url}`);
    this.status = status;
    this.host = (() => {
      try {
        return new URL(url).hostname.toLowerCase().replace(/^www\./, '');
      } catch {
        return '';
      }
    })();
  }
}

const SEARCH_HOST = /(^|\.)(bing\.com|google\.com|msn\.com)$/i;

/**
 * Fetch an article: {url (final, publisher), title, text} or throw (the caller then tries another story).
 * A search engine's click link is followed to the publisher. 401, 403 and 429 throw FetchRefused.
 */
export async function fetchArticle(url, { fetch, headline = '', timeoutMs = 20000, minWords = 250 }) {
  const get = async (u) => {
    const r = await fetch(u, { headers: BROWSER_HEADERS, redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) });
    if ([401, 403, 429].includes(r.status)) throw new FetchRefused(r.status, r.url || u);
    if (!r.ok) throw new Error(`HTTP ${r.status} for ${u}`);
    const type = r.headers?.get?.('content-type') || 'text/html';
    if (!/html|xml|text/i.test(type)) throw new Error(`not a web page (${type})`);
    return { finalUrl: r.url || u, html: await r.text() };
  };
  let { finalUrl, html } = await get(url);
  if (SEARCH_HOST.test(new URL(finalUrl).hostname)) {
    const pub = publisherUrlFrom(html);
    if (!pub) throw new Error('could not resolve the news link to the publisher');
    ({ finalUrl, html } = await get(pub));
    if (SEARCH_HOST.test(new URL(finalUrl).hostname)) throw new Error('the news link did not lead to a publisher');
  }
  const text = extractText(html);
  const title = metaTitle(html);
  const why = unreadableReason(text, headline || title, { minWords });
  if (why) throw new Error(why);
  return { url: finalUrl.split('#')[0], title, text };
}
