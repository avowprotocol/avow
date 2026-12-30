# Avow registry

The open-source registry and verify service for [Avow](../../README.md). Anyone can run one, and avowprotocol.dev runs the public instance. Design and API: [DESIGN.md](DESIGN.md).

```sh
npm install && npm run build          # from the repository root
PORT=8787 node apps/registry/dist/main.js   # in-memory store; set DATABASE_URL for Postgres
npm test -w @avowprotocol/registry
```

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | Postgres URL; tables are created on start. Without it, an in-memory store is used. |
| `PUBLIC_URL` | Public base URL of the registry (and, by default, of the verify page) |
| `VERIFY_URL` | Base URL of the verify page for verify links, when it is not `PUBLIC_URL` (locally: `http://localhost:4321`) |
| `AVOW_SALT` | Secret (32+ characters) used to hash phone numbers and IPs. **Required in production.** |
| `CORS_ORIGINS` | Comma-separated origins allowed to call the API from browsers (default: `PUBLIC_URL` and `VERIFY_URL`) |
| `TRUST_PROXY` | Reverse-proxy hops in front of the registry, used to find the client IP for rate limits (default `1`: one nginx/Caddy that sets `X-Forwarded-For`). Use `0` when clients connect directly. Never `true` on a public port: clients could then fake their IP. |
| `REGISTRY_KEY_FILE` | The registry's private JWK (for level attestations); generated per start if absent |
| `ADMIN_TOKEN_SHA256` | Hex SHA-256 of the owner's admin token. Turns on the dashboard at `/admin` and `/api/v1/admin/*` (404 when unset). |

## Status lookup (anyone, any site)

`POST /api/v1/status` with exactly one of `number`, `sender`, `domain`, `url` or `id` (or the same as a `GET` query) always answers, even when nothing is known:

```json
{ "query": "number", "status": "unverified", "title": "Unverified",
  "meaning": "There is no Avow proof for this. That does not mean it is bad, only that nothing can be checked.",
  "advice": "Be careful. Do not share codes, money or private data.",
  "agents": [], "reports": { "count_30d": 0 }, "live_code": false }
```

- `status`: `verified` (the agent signs for itself, L1+), `wrapped` (a gateway holds its key; `wrapped_by` names the gateway's company), `unverified` (no card, or a self-asserted L0 card), `reported` (revoked, or reported by at least `reportThreshold` different people in 30 days, default 5).
- Card lookups, verify-code lookups and `POST /api/v1/verify` add the same `status` and `wrapped_by` to each agent.
- Privacy: the looked-up value is never stored; request logs drop query strings. Prefer `POST` so the value stays out of URLs and proxy access logs. Any origin may call it (CORS `*`); 60 lookups per IP per minute.

## Owner dashboard and analytics

```sh
TOKEN=$(openssl rand -base64 32)                       # keep this in your password manager
printf %s "$TOKEN" | shasum -a 256 | cut -d' ' -f1     # put the hex value in ADMIN_TOKEN_SHA256
```

Open `/admin`, paste the token once (kept in that tab's sessionStorage). The page shows visitors, page views, cards, intents, code lookups, reports, per-day charts, top pages and referrers, newest cards and reports, and links to GitHub, npm and the search consoles.

Websites count page views with one call, no cookies:

```js
navigator.sendBeacon('/api/v1/hit', JSON.stringify({ path: location.pathname, ref: document.referrer, lang: navigator.language }));
```

Only daily counts are stored (`avow_stats_daily`): no raw IPs, no phone numbers, nothing per person. `DNT: 1` and `Sec-GPC: 1` are respected. Details: [DESIGN.md](DESIGN.md#analytics-and-owner-dashboard).

Production: see [`deploy/`](../../deploy).
