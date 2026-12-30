# Avow Gateway (hook mode)

The Avow Gateway brings Avow to AI agents that do not sign anything themselves. A call platform asks the gateway before each call and around each tool call. The gateway does four things:

- checks the agent's Grant;
- signs an Intent with the agent's key, which it holds on the operator's behalf;
- gets a 6-digit verify code from the Avow registry;
- writes a **witnessed receipt** for every decision and outcome.

Agents covered this way show as **Wrapped by &lt;gateway operator&gt;**, never as plain "Verified" (proposal [AP-0002](../../spec/proposals/AP-0002-witnessed-receipts.md)).

- Design: [docs/gateway/voice-gateway-design.md](../../docs/gateway/voice-gateway-design.md). This app implements hook mode, §3–§12.
- Status: **0.1, pre-release**. The platform adapter and the pilot are not done yet; see [What is not built yet](#what-is-not-built-yet).

The gateway adds no delay to the audio. It is only called before dialling and around tool calls, never in the media path. It never receives call content. Phone numbers are used once to sign the intent, then kept only as salted hashes.

## Quick start (operator)

```sh
# 0. Build (from the repository root)
npm ci && npm run build -w @avowprotocol/sdk -w @avowprotocol/gateway

# 1. Keys. One for the gateway, and one per agent. The passphrase comes from the environment.
export AVOW_GATEWAY_KEY_PASSPHRASE='a long passphrase'
npx avow-gateway keygen keys/gateway.key.json          # prints the public JWK
npx avow-gateway keygen keys/greenleaf-priya.key.json

# 2. Publish both public keys in https://<your domain>/.well-known/avow/jwks.json.
#    The registry checks the gateway's log heads with the gateway key.

# 3. With your operator (domain) key, which stays offline, sign:
#    - the Agent Card: "keys" lists the agent key; "custody": {"gateway": "<gateway id>"} (AP-0002);
#    - the Grant: scopes such as call.place, message.send:whatsapp; limits: purposes, channels, countries,
#      hours, max_contacts_per_day, max_contacts_per_person, max_amount; confirm.
#    Then register the card: POST https://avowprotocol.dev/api/v1/cards {"jws": "<card>"}

# 4. Config and platform token
cp apps/gateway/gateway.example.yaml gateway.yaml
npx avow-gateway token            # prints a token for the platform, and its sha256 for gateway.yaml

# 5. Run
export AVOW_GATEWAY_SALT="$(openssl rand -base64 33)"   # keep it: it hashes phone numbers
export DATABASE_URL=postgres://…                        # without it everything is in memory
npx avow-gateway run gateway.yaml
```

Docker: `docker build -f apps/gateway/Dockerfile -t avow-gateway .`, then mount the folder with `gateway.yaml` and the keys at `/config`. Set `listen.host: 0.0.0.0` in the config. Publish the port on a private address only.

When it starts, the gateway refuses to load an agent if:

- the card does not verify with the operator's domain keys;
- the card does not name this gateway in `custody`;
- the agent key is not in the card;
- the grant chain does not verify against the card (sub, max_scopes, delegation rules).

## API

All `/v1/*` requests need `Authorization: Bearer <platform token>`. The gateway stores only the token's SHA-256 and compares it in constant time. Requests and answers are JSON.

| Method and path | When | Answer |
|---|---|---|
| `POST /v1/calls` | Before dialling. Body: `agent`, `call_ref`, `to`, `from`, `direction`, `purpose`, `purpose_text`, `basis`, `basis_ref`, `on_behalf_of` | `allow` with `call`, `code`, `verify_url`, `expires_at`, `intent_hash`, `sip_headers`, `say`; or `deny` with `reason` and `display`. The same `call_ref` always gets the same answer. |
| `POST /v1/calls/:call/answered` | The person picked up | `{ok}` |
| `POST /v1/calls/:call/not-answered` | Busy, no answer or voicemail (`reason`) | `{ok}`, and a `call.end` receipt with outcome `cancelled` |
| `POST /v1/calls/:call/actions` | Before a tool runs. Body: `action` (one scope), optional `amount` `{value, currency}` | `allow` with an `action` id, or `deny` |
| `POST /v1/actions/:action/result` | After the tool. Body: `outcome` (`done` or `failed`), optional `evidence` (hashes only) | `{ok}` |
| `POST /v1/calls/:call/end` | Call over. Body: `end_reason`, `duration_ms`, `evidence` such as `[{type: "transcript", hash}]` | `{ok}`. Allowed actions with no reported result get a `failed` receipt. |
| `POST /v1/agents/:id/stop`, `/resume` | Stop button | `{ok, stopped}`. Every new call and action is denied at once. |
| `POST /v1/optouts` | A person asked not to be contacted. Body: `to` (number or email), `agent` (or `*` for all agents); optional `text` (an inbound reply: recorded only if it is a stop word such as STOP), `language`, `channel`, `source` | `{ok, optout}` |
| `GET /v1/receipts?from_seq=&limit=` | Export for audits and Avow Monitor | `{log, receipts: [jws…], next_seq}` |
| `GET /health` | Liveness (no token needed) | key loaded, agents, receipts, last log head |

**Deny reasons.** These reuse the SDK codes:

- `scope_denied`, `purpose_not_in_card`, `purpose_not_allowed`, `channel_not_allowed`, `outside_hours`, `country_not_allowed`, `counterparty_not_allowed`, `amount_exceeded`, `expired`, `revoked`;
- gateway-only codes: `stopped`, `opted_out`, `limit_exceeded`, `approval_required` (there is no approver on a live call yet, so these are denied), `revocation_unavailable`, `code_unavailable` (only with `require_code`), and `receipt_failed` (HTTP 503).

**Check order.** Stop always wins. Then come revocation of the card and every grant (if the list can't be read, the check fails closed), expiry, hours, scope, purposes, channels, countries, counterparties, then opt-outs and contact limits (outbound calls only).

**When something fails** (design §9):

- **Registry down:** the call is allowed with `code: null`, the agent says nothing about a code, and the receipt notes `code: "unavailable"`. With `require_code: true` the call is denied instead.
- **A receipt cannot be written:** the call or action is denied. There is no action without a record.

## Messages: SMS, WhatsApp, RCS and email

Same token, same checks, same counters and opt-outs as calls (one call and one WhatsApp to a number count as two contacts). Turn it on per agent with a `messages:` section. Design: [docs/gateway/messaging-design.md](../../docs/gateway/messaging-design.md).

| Method and path | When | Answer |
|---|---|---|
| `POST /v1/messages` | Before sending. Body: `agent`, `message_ref`, `channel`, `to`, `from`, `purpose`, `purpose_text`, `basis`, `basis_ref`, `on_behalf_of`, `language`, `template`, `body_hash` (or `body`: hashed, then dropped) | `allow` with `message`, `code`, `verify_url`, `verify_line` per language and, for email, `headers` (`Avow-Intent`, `Avow-Grant`, `Avow-Envelope`, `Avow-Verify`); or `deny` |
| `POST /v1/messages/:id/sign` | Email: once the final text (with the verify line) is known. Body: `to`, `body_hash` or `body` | `{headers: {Avow-Envelope}}` |
| `POST /v1/messages/:id/result` | After sending. Body: `outcome` (`sent`, `delivered`, `failed`), optional `body_hash` | `{ok}`, and a `message.send:<channel>` receipt |

## Proxy mode: APIs and MCP tool servers

For agents that call APIs and MCP servers (not phone calls). Change the agent's base URL to the gateway; its code
stays the same. Design: [docs/gateway/proxy-design.md](../../docs/gateway/proxy-design.md).

| Agent calls | Gateway forwards to |
|---|---|
| `ANY /proxy/<slug>/<upstream>/<path>` | `<base_url>/<path>` |
| `POST/GET/DELETE /mcp/<slug>/<server>` | the MCP server's `url` (Streamable HTTP) |

- **Auth:** the agent's own bearer token (`proxy_token_sha256`, made with `avow-gateway token`). Platform tokens do not work here.
- **Each call:** route → action (scope) → the same policy as hook mode (Stop, revocation, expiry, hours, scope, `max_amount`, purpose, channel, counterparties; `confirm` scopes are refused with `approval_required`). Refused: `403 {"error": "avow_denied", "reason": …}`, not forwarded.
- **Signed:** allowed calls carry `Avow-Envelope`, `Avow-Intent` and `Avow-Grant` signed with the agent key (spec §9.1). The API checks them with `verifyHttpRequest` from `@avowprotocol/sdk`, with `audience: {type: "url", value: <base_url>}`.
- **Secrets:** `inject_headers` adds headers such as the API key from environment variables, so the agent never holds them.
- **MCP:** `tools/call` is checked (tool → action from `tools`, else `tool.<name>`); a refused call gets a JSON-RPC result with `isError: true` and `Blocked by Avow: <code>: <reason>`. `tools/list` answers drop tools the grant does not allow. Other messages pass through. Batches are refused.
- **Receipts:** one witnessed receipt per call (`done`, `failed` or `denied`) with the route **template**, method, status and body hash; never bodies, real paths or tool arguments. Returned to the agent in `Avow-Receipt`.
- **Safety:** no redirects followed (same-API redirects are rewritten to the proxy path, others refused); no `..` or encoded slashes; body and response size limits; timeouts.

## Receipts

Every decision and outcome becomes one receipt in the gateway's log:

- `log` = `iss` = the gateway ID, and the receipts form one hash chain;
- each receipt is signed with the gateway key;
- `subject` is the agent the receipt is about (AP-0002);
- people appear only as `{type: "tel", hash}`, salted with the operator's salt;
- evidence is hashes only.

Actions recorded: `call.start`, `call.end`, each tool action, `agent.stop`, `agent.resume` and `optout.record`. The newest receipt is posted to the registry (`POST /api/v1/log-heads`) every `log_head_minutes` and at shutdown, so the log cannot be rewritten later without anyone noticing. Anyone holding the receipts can check them with `verifyReceiptChain` and `POST /api/v1/receipts/check` on the registry.

## Data kept (design §11)

| Table | Holds | Kept |
|---|---|---|
| `gw_calls` | call id, `call_ref`, agent, intent hash, code, status, the answer given (for idempotency), hashed person | `retention_days.calls` (default 90) |
| `gw_actions` | action id, call, scope, status | same as calls |
| `gw_contacts` | agent, hashed person, time (for contact limits) | calls retention, or the longest per-person window if that is longer |
| `gw_optouts` | hashed person, scope | until withdrawn |
| `gw_stopped` | agent, stopped flag | while configured |
| `gw_receipts` | log, seq, hash, JWS | `retention_days.receipts` (default 365). The newest receipt is always kept. |

## Tests

```sh
npm test -w @avowprotocol/gateway
# The Postgres store test also runs when a throwaway database is given:
GATEWAY_TEST_DATABASE_URL=postgres://… npm test -w @avowprotocol/gateway
```

The end-to-end test runs the real registry in the same process. It covers this flow:

1. register the card;
2. place a call and get a code;
3. look the code up;
4. one allowed tool, one refused tool, and one tool with no result;
5. end the call;
6. verify the chain;
7. publish the log head and check that it matches.

## What is not built yet

- **SharyX adapter** (design §8). It lives in the SharyX repository, behind a per-agent `avow.enabled` switch.
- **SIP mode** (design §10), and the inbound `avow_verify_code` tool.
- **KMS/HSM keys.** Keys are files encrypted with AES-256-GCM under a scrypt-derived key from a passphrase.
- **Approvals during a call.** `confirm` scopes are denied for now.
- **Inbound messages** (a person writes first). Only opt-out replies are handled.
- **Proxy approvals and MCP reads.** `confirm` scopes are refused, not queued; `resources/read` and `prompts/get` pass through unchecked.
- **Spoken code lines in Tamil and Hindi.** They need review by native speakers.
- **Several gateway nodes.** With Postgres, receipts are safe across nodes (advisory lock per log), but the per-agent rate limit and in-flight idempotency are per process.
