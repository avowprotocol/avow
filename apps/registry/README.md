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
| `REGISTRY_KEY_JWK` | The registry's private Ed25519 JWK as a JSON string (preferred; inject at runtime via `infisical run`) |
| `REGISTRY_KEY_FILE` | Fallback path to the registry's private JWK file (used by production docker-compose and local dev if `REGISTRY_KEY_JWK` is unset). Required in production unless `REGISTRY_KEY_JWK` is set; an ephemeral key is generated per start only outside production. |
| `REGISTRY_PREVIOUS_JWKS` | Optional public-only JWK Set JSON (`{"keys":[...]}`) of previously active signing keys kept at `/.well-known/avow/jwks.json` during rotation overlap so old signatures still verify. Entries with private `"d"` fields are rejected. |
| `REGISTRY_REVOKED_KEYS` | Optional JSON array of revoked signing keys (`[{"kid":"...","at":1796049999,"reason":"..."}]`) published at `/.well-known/avow/revoked.json` under `revoked_keys` (keeping the standard `revoked` array intact). Revoked keys are automatically excluded from `jwks.json`, and startup fails closed if the active key is listed as revoked. |
| `REGISTRY_KEY_CREATED_AT` | Optional Unix timestamp (seconds) when the active signing key was created/rotated; used to report `next_rotation_at` and `rotation_due` on `/health` and warn when due. |
| `REGISTRY_KEY_ROTATION_SECONDS` | Optional positive integer rotation interval in seconds (default: `7776000` = 90 days; e.g. `60` for local testing). |
| `ADMIN_TOKEN_SHA256` | Hex SHA-256 of the owner's admin token. Turns on the dashboard at `/admin` and `/api/v1/admin/*` (404 when unset). |
| `AVOW_SMTP_HOST` | Optional SMTP server hostname for key-change alert emails (alerts are off when unset). |
| `AVOW_SMTP_PORT` | SMTP port (defaults: `587` for `starttls`, `465` for `ssl`, `25` for `none`). |
| `AVOW_SMTP_SECURITY` | `starttls` (default), `ssl`, or `none`. Credentials are refused with `none`; `starttls` never downgrades. |
| `AVOW_SMTP_USER` / `AVOW_SMTP_PASSWORD` | Optional SMTP authentication credentials (TLS required). |
| `AVOW_SMTP_FROM` | Sender address for alert emails (required when `AVOW_SMTP_HOST` is set). |
| `AVOW_SMTP_TO` | Comma-separated owner alert email addresses (required when `AVOW_SMTP_HOST` is set). |

## Key-change email alerts

Whenever an accepted `POST /api/v1/cards` update changes a card's **operator signing key** (including `L0` → `L1` takeover or same-`kid` rotation) or **agent public keys** (`payload.keys`), the registry queues a plain-text alert email in the background (so SMTP latency or outages never break card registration):

- `AVOW_SMTP_TO` receives an alert for every key change across all assurance levels (`L0`–`L3`).
- For domain-verified cards (`L1`–`L3`), the **previous** card's `contact.email` (if present and valid) also receives a separate envelope (so `AVOW_SMTP_TO` is never disclosed), rate-limited to prevent relay abuse. Unverified `L0` `contact.email` addresses are never emailed.

## Key rotation and revoked-key publishing

The registry serves active and overlapping previous public keys at `/.well-known/avow/jwks.json`, publishes revoked signing keys at `/.well-known/avow/revoked.json` (`{ "revoked": [], "revoked_keys": [...] }`), and exposes non-secret `key_rotation` status on `/health`. See [`deploy/README.md`](../../deploy/README.md#key-rotation-every-90-days-and-revoked-key-publishing) for the 90-day rotation procedure and `scripts/rotate-registry-key.mjs`.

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
