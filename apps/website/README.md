# avowprotocol.dev

Static site built by `scripts/build.mjs` from `src/pages/*.mjs`, `src/blog/*.md` and `public/`. No runtime dependencies, no external fonts or scripts.

```sh
npm run build -w @avowprotocol/website     # build to dist/
npm run check -w @avowprotocol/website     # build + check links, anchors, SEO tags, JSON-LD, sitemap
npm run dev -w @avowprotocol/website       # local preview with rebuild on change
```

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `AVOW_SITE_URL` | `https://avowprotocol.dev` | Origin used for canonical URLs, OG tags, sitemap, feed and llms.txt |
| `AVOW_API_BASE` | same origin | Registry API base for the verify page |
| `AVOW_NOINDEX` | unset | **Pre-launch switch.** `AVOW_NOINDEX=1` adds `<meta name="robots" content="noindex, nofollow">` to every page and writes a `robots.txt` that disallows all crawlers. Unset = indexable, with search and AI crawlers (GPTBot, ClaudeBot, PerplexityBot, Google-Extended, …) explicitly allowed and the sitemap listed. |

Until launch, deploy with `AVOW_NOINDEX=1 npm run build -w @avowprotocol/website`. On launch day rebuild without it.

## What the build generates

- Pages, `/faq/` (FAQPage JSON-LD), `/privacy/`, `/blog/` and `/blog/<slug>/` (BlogPosting JSON-LD, related posts)
- `sitemap.xml` (lastmod from git history of each page's source, or the post's `updated` date), `robots.txt`
- `/blog/feed.xml` (Atom, full content)
- `/llms.txt` and `/llms-full.txt` (FAQ + spec + blog posts as Markdown)
- Every page: canonical, Open Graph, Twitter card, BreadcrumbList JSON-LD and the anonymous page counter `/js/hit.js` (no cookies; skipped under Do Not Track / Global Privacy Control; posts to `/api/v1/hit`)

## Blog posts

Add `src/blog/<slug>.md`:

```md
---
title: Post title
description: 50-170 characters, a standalone summary
date: 2026-12-01
tags: comma, separated, tags
---
First paragraph answers the title in 2-3 sentences. Use ## and ### only.
```

Optional front matter: `updated: YYYY-MM-DD`, `image: /path.png`. Social cards: `node scripts/og/render-blog.mjs` (headless Chrome) writes `public/og/blog/<slug>.png`; posts without one use `/og.png`. `public/og.svg` is the vector source of the site card; `scripts/og/render.sh` re-renders `public/og.png`.
