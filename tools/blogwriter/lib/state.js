// What has been written already: used story URLs and titles, so a story is never reused within 60 days
// and the blog does not repeat the topic of its last 14 posts.
import { readFileSync, writeFileSync, renameSync, mkdirSync, existsSync } from 'node:fs';
import { dirname } from 'node:path';

const STOP = new Set('a an and are as at be by for from has have how in into is it its new of on or over says says that the their this to up was were what when with after about more than your you'.split(' '));

export const normTitle = (t) => String(t || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
export const tokens = (t) => new Set(normTitle(t).split(' ').filter((w) => w.length > 2 && !STOP.has(w)));
export function similarity(a, b) {
  const A = tokens(a), B = tokens(b);
  if (!A.size || !B.size) return 0;
  let n = 0;
  for (const w of A) if (B.has(w)) n++;
  return n / (A.size + B.size - n);
}
export const normUrl = (u) => {
  try {
    const x = new URL(u);
    x.hash = '';
    for (const k of [...x.searchParams.keys()]) if (/^utm_|^ref$|^fbclid$/.test(k)) x.searchParams.delete(k);
    return `${x.hostname.replace(/^www\./, '')}${x.pathname.replace(/\/$/, '')}${x.search}`;
  } catch {
    return String(u);
  }
};

export function loadState(path) {
  if (!existsSync(path)) return { version: 1, used: [] };
  const s = JSON.parse(readFileSync(path, 'utf8'));
  return { version: 1, used: Array.isArray(s.used) ? s.used : [] };
}

export function saveState(path, state) {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify({ version: 1, used: state.used.slice(-300) }, null, 2) + '\n');
  renameSync(tmp, path);
}

/**
 * Why a candidate must be skipped, or null. `recentTitles` are the titles of the newest posts on the blog
 * (both folders) and the stories used for them.
 */
export function skipReason(candidate, state, { now = Date.now(), recentTitles = [], windowDays = 60, recent = 14, threshold = 0.5 } = {}) {
  const cutoff = now - windowDays * 86400_000;
  const u = normUrl(candidate.url);
  const t = normTitle(candidate.title);
  for (const x of state.used) {
    if (Date.parse(x.at) < cutoff) continue;
    if (x.url && normUrl(x.url) === u) return 'story already used';
    if ((x.story_urls || []).some((s) => normUrl(s) === u)) return 'story already used';
    if (x.title_norm && x.title_norm === t) return 'story already used';
  }
  const last = [...state.used.slice(-recent).flatMap((x) => [x.story_title, x.post_title]), ...recentTitles.slice(0, recent)].filter(Boolean);
  for (const r of last) if (similarity(candidate.title, r) >= threshold) return `too close to a recent post ("${r}")`;
  return null;
}

export function recordUse(state, { at, storyUrls, storyTitle, postTitle, slug, tags }) {
  state.used.push({ at, url: storyUrls[0], story_urls: storyUrls, title_norm: normTitle(storyTitle), story_title: storyTitle, post_title: postTitle, slug, tags });
  return state;
}
