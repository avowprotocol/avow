# Avow blog writer

Writes one post a day for [avowprotocol.dev/blog](https://avowprotocol.dev/blog/) about a real, recent cyber attack, scam or security incident: what happened, who it affects, how Avow fits, **where Avow would not help**, and what people and shop owners can do today. Posts are published automatically, but only after a model fact-check and strict checks in code. A post that fails any check is not published.

No npm dependencies (Node 20+, `fetch` and built-in modules).

## How a run works

1. **Candidates.** Reads RSS/Atom feeds of security news and official advisories (CISA, BleepingComputer, The Record, SecurityWeek, Krebs on Security, The Register, Dark Reading, Help Net Security, Infosecurity Magazine, Malwarebytes), in parallel. It also runs four Bing News RSS searches for Avow's themes (India topics with `setlang=en-IN&cc=IN`), a different four each day, one at a time and 1 second apart. A Bing item's click link carries the publisher URL in its `url` parameter, which is used directly. Feeds that fail are skipped. Only the last 7 days. Stories on hosts that refuse automated reads are dropped: a fixed list (`thehackernews.com`, which answers 403 even to browser headers) plus `AVOW_BLOG_BLOCKED_HOSTS`.
2. **Dedupe.** Skips stories already used in the last 60 days (state file), and stories too close to the topics of the last 14 posts.
3. **Pick.** Out of up to 25 stories, the model ranks up to 10 that fit, or says none fit (then no post today, exit 0).
4. **Read.** Fetches the article itself with browser-like headers; a search click link that still lands on a search site is resolved to the publisher, or the story is skipped. If a host answers 401, 403 or 429, every other story from that host is skipped for the rest of the run, and that does not count as a try. Picks are tried in rank order until `--max-candidates` (default 8) have been tried. Only the article's paragraphs are kept (`itemprop=articleBody`, `entry-content`, `post-body`, `articlebody`, `<article>` or `<main>`), with navigation, footers, sidebars, share bars, related posts, cookie banners and newsletter boxes removed. A page needs at least 250 words of paragraphs that mention the headline's key words; otherwise it is unreadable and the next pick is tried. It never writes from a headline. A second report of the same story is added when there is one.
5. **Write**, then **fact-check**. The model first says whether the sources hold enough facts; if not, the next pick is tried. It writes from the source text only, with the exact length limits in the prompt. A second call lists every claim, removes unsupported ones, and marks the post not publishable if facts are missing.
6. **Checks in code** (`lib/checks.js`). Every number in the post must appear in the sources. Links may only go to the sources read or a short list of our own pages. No "would have prevented", guarantees, "100%", "unhackable", regulator approval, claims that a company uses Avow, unnamed research, or names of people missing from the sources. Wording that admits it was written from a headline is rejected ("only the headline", "source text", "we were given"). The two required sections must be there, with word, title and description limits and a unique slug. If the only problems are format ones (title or description length, tag count, slug), one repair call shortens them, keeping the facts, and every check runs again.
7. **Publish.** Writes `<out>/<slug>.md` (front matter with `sources` and `ai_assisted: true`; the site shows a note and a Sources list) and records the story in the state file. A rejected post goes to `rejected/` next to the state file, with the reasons.

## Run

```
node tools/blogwriter/index.js run --out <postsDir> --state <stateFile> [--dry-run] [--max-candidates N] [--existing <dir>]...
```

- `--existing`: folders of posts already on the blog (for slugs and recent topics). Default: `apps/website/src/blog`. `--out` is always included.
- `--max-candidates N`: how many stories to try, best first (default 8; skipped refused hosts do not count).
- `--dry-run`: everything except writing the post and the state; prints the post.

Environment:

| Variable | Meaning |
|---|---|
| `ANTHROPIC_API_KEY` | required |
| `BLOG_MODEL` | default `claude-sonnet-5-5` |
| `AVOW_BLOG_FEEDS` | optional comma list of feed URLs that replaces the publisher feeds (the Bing News searches stay) |
| `AVOW_BLOG_BLOCKED_HOSTS` | optional comma list of extra hosts never to pick stories from |

Exit codes: `0` published, or nothing suitable today; `1` error (no key, API or network failure); `2` bad usage; `3` rejected by the checks (nothing published).

Then rebuild the site with the automatic posts:

```
tools/blogwriter/rebuild-site.sh <repo-dir> <postsDir> <site-dir>
```

It builds a copy of `apps/website` with `AVOW_BLOG_EXTRA_DIR=<postsDir>`, runs the site check, and only then swaps the result into `<site-dir>`. If the build or check fails, the live site is left unchanged. On a slug clash, the built-in post in `apps/website/src/blog` wins.

## On the server

- Posts folder and state: for example `/var/lib/avow-blog/posts` and `/var/lib/avow-blog/state.json`, owned by a service user.
- Env file (root-owned, readable by the service user): `ANTHROPIC_API_KEY=…`, optionally `BLOG_MODEL`.
- A daily systemd timer (about 09:30 IST) runs the writer and then `rebuild-site.sh` when the writer exits 0. Exit 3 shows in the journal as a failed run, with the draft in `rejected/`.
- A code deploy must also build the site with `AVOW_BLOG_EXTRA_DIR`, or use `rebuild-site.sh`. Otherwise the automatic posts disappear until the next run.

## Tests

```
cd tools/blogwriter && node --test test/
```
