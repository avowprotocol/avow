// The post file the website build reads (apps/website/src/pages/blog.mjs parsePost).
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

export const wordCount = (md) => md.replace(/```[\s\S]*?```/g, ' ').split(/\s+/).filter(Boolean).length;

export function slugify(s) {
  return String(s || '')
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}
export function slugifyShort(s, max = 70) {
  let x = slugify(s);
  if (x.length > max) x = x.slice(0, max).replace(/-[^-]*$/, '');
  return x.replace(/-+$/g, '');
}

/** Date in India (IST, UTC+5:30), YYYY-MM-DD. */
export const istDate = (now = Date.now()) => new Date(now + 5.5 * 3600_000).toISOString().slice(0, 10);

const quote = (s) => JSON.stringify(String(s));

/** Front matter values are one line each; sources is a JSON list on one line. */
export function renderPost({ title, description, date, tags, sources, body }) {
  const one = (s) => String(s).replace(/\s*\n\s*/g, ' ').trim();
  return [
    '---',
    `title: ${quote(one(title))}`,
    `description: ${quote(one(description))}`,
    `date: ${date}`,
    `tags: ${tags.map((t) => one(t).replace(/,/g, ' ')).join(', ')}`,
    `sources: ${JSON.stringify(sources.map((s) => ({ title: one(s.title), url: s.url })))}`,
    'ai_assisted: true',
    '---',
    body.trim(),
    '',
  ].join('\n');
}

/** Slugs and titles (newest first) of the posts already in these folders. */
export function existingPosts(dirs) {
  const posts = [];
  for (const d of dirs) {
    if (!d || !existsSync(d)) continue;
    for (const f of readdirSync(d)) {
      if (!f.endsWith('.md')) continue;
      const src = readFileSync(join(d, f), 'utf8');
      const title = (src.match(/^title:\s*(.+)$/m) || [])[1]?.replace(/^["']|["']$/g, '') || '';
      const date = (src.match(/^date:\s*(\d{4}-\d{2}-\d{2})/m) || [])[1] || '';
      posts.push({ slug: f.slice(0, -3), title, date });
    }
  }
  return posts.sort((a, b) => b.date.localeCompare(a.date));
}

export function uniqueSlug(base, taken) {
  let s = base || 'security-news';
  for (let i = 2; taken.has(s); i++) s = `${base}-${i}`;
  return s;
}
