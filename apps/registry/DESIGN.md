# Avow Registry 0.1: design

An open-source service that anyone can run. avowprotocol.dev runs a public instance. A registry is **never required** to verify an Avow signature (keys live on the operator's own domain). It adds what people and businesses need on top:

1. **Lookup:** find an agent by Avow ID, domain or phone/WhatsApp number ("which AI uses this number?").
2. **Assurance levels:** L0 self-asserted, L1 domain verified (automatic), L2/L3 organisation or regulated (checked by the registry operator).
3. **Verify codes:** an agent registers an Intent before a call or message and gets a 6-digit code. Anyone can check it at `/v/<code>`.
4. **Revocations:** mirrored status lists, so verifiers have one place to ask.
5. **Log heads:** operators publish the latest hash of each receipt chain (accountability anchor).
6. **Reports:** people can report an agent ("this call was a scam", "they ignored STOP").

## API (v1)

| Method | Path | Auth | What |
|---|---|---|---|
| POST | `/api/v1/cards` | the card's own signature, plus a domain JWKS check | Register or update an Agent Card. It is L1 if the operator domain's `/.well-known/avow/jwks.json` holds the signing key, otherwise L0. |
| GET | `/api/v1/cards/:id` | public | Card, level and status |
| GET | `/api/v1/agents?domain=&number=` | public | Search |
| POST | `/api/v1/intents` | the intent's signature (the agent's key from its registered card) | Store the intent and return `{ code, verify_url, expires_at }` |
| GET | `/api/v1/verify/code/:code` | public, rate-limited | Plain-language result: who, for whom, why, what it may do, level, valid/expired/revoked |
| POST | `/api/v1/verify` | public | `{ jws }`: verify any Avow object and explain it |
| POST | `/api/v1/revocations` | signed by the original issuer | Revoke by `jti` |
| POST | `/api/v1/log-heads` | a receipt signed by the log owner | Record the latest receipt hash |
| POST | `/api/v1/reports` | public, rate-limited | Report an agent or a code |
| GET | `/.well-known/avow/jwks.json` | public | The registry's own keys (it signs level attestations) |
| GET | `/health` | public | Liveness |

## Rules
- **No accounts.** Writes are authenticated by Avow signatures only.
- **Privacy:**
  - the counterparty's phone or email is stored as a salted hash (never the raw value) and is never shown in full;
  - intents are deleted 90 days after they expire.
- **Abuse limits:** limits per IP and per issuer on writes and on lookups of codes; codes are random 6-digit numbers, unique while valid.
- **Storage:** an in-memory store for development and tests, and Postgres for production, behind one `Store` interface.
- **Stack:** Node 20+, Fastify, `@avowprotocol/sdk`, configured by environment variables, one Docker image.
