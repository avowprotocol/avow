# Avow Gateway: API and MCP proxy (draft 1)

- **Status:** built in `apps/gateway` (proxy mode), draft for review.
- **Date:** 30 December 2026
- **Related:** roadmap Phase 1 ("API and MCP proxy"), [voice design](voice-gateway-design.md) (shared core: config, keys, policy, receipts, log heads), spec `avow-core-0.2` §6, §7, §8, §9.1, [AP-0002](../../spec/proposals/AP-0002-witnessed-receipts.md).

## 1. Why

An agent that calls APIs and MCP tool servers can be given Avow without changing its code: point its base URL at the gateway. The gateway checks every call against the agent's Grant, signs it so the API can verify it, and writes a witnessed receipt. The agent is shown as **Wrapped** (its key is in the gateway's custody), never as Verified.

```
agent ──▶ https://gateway/proxy/<agent>/<upstream>/<path> ──▶ policy ──▶ https://api.example/<path>
            Authorization: Bearer <agent proxy token>          │         + Avow-Envelope / Avow-Intent / Avow-Grant
                                                               ▼
                                                   witnessed receipt (gateway log)
```

## 2. Configuration (per agent, in `gateway.yaml`)

```yaml
agents:
  - id: avow:clinic.example:agent:billing-bot
    card: ./billing-bot.card.jwt
    grant: ./billing-bot.grant.jwt
    key_file: ./keys/billing-bot.key
    proxy_token_sha256: "…"          # sha256 of the agent's own bearer token (avow-gateway token)
    upstreams:
      - name: payments
        base_url: https://api.payments.example/v1
        inject_headers: { Authorization: PAYMENTS_API_AUTH }   # header ← env var; the agent never sees the API key
        routes:
          - { method: POST, path: /payments, action: payment.initiate, amount_from: { pointer: /amount, currency: INR } }
          - { method: GET,  path: /payments/:id, action: data.read:payments }
        # default_action: data.read:payments   # without it, an unmatched route is denied (no_route)
    mcp_servers:
      - name: crm
        url: https://mcp.crm.example/mcp
        tools: { lookup_customer: data.read:crm, delete_customer: data.delete:crm }   # others → tool.<name>
```

- `base_url` and `url` must be `https://` (`allow_insecure_http: true` exists for local tests only).
- Route paths: `:name` and `*` match one segment, `**` the rest. First match wins. Method `*` matches any.
- `amount_from`: a JSON pointer into the JSON request body, plus the currency. The amount is checked against `limits.max_amount`; the body itself is never stored.

## 3. HTTP proxy: `ANY /proxy/<agent>/<upstream>/<path>`

1. **Auth:** the agent's bearer token (SHA-256 compared in constant time). Platform tokens do not work here, and agent tokens do not work on `/v1/*`.
2. **Route → action.** No route and no `default_action` → `403 no_route`.
3. **Policy** (same code as hook mode): Stop first, revocation of card and grants (fail closed), expiry, hours, scope, `max_amount`, `confirm` → `403 approval_required` (no approver yet), plus purpose (card and grant), channel and counterparties for the intent.
4. **Sign:** a fresh Intent (`to: {type: "url", value: base_url}`, `channel: "http"` when the grant limits channels, unique `ref`) and an Envelope (`action`, `body_hash` of the exact body bytes, 5-minute lifetime), both with the agent key. Sent as `Avow-Envelope`, `Avow-Intent`, `Avow-Grant` (§9.1). The upstream verifies with `verifyHttpRequest` from the SDK, with `audience: {type: "url", value: base_url}`.
5. **Forward** to `base_url + path` (query kept). No redirects are followed; a redirect to the same origin is rewritten to the proxy path, one to another host is refused (`502 redirect_blocked`) and recorded as `failed`. Hop-by-hop headers, `Host`, the agent's `Authorization`, `X-Forwarded-*` and any `Avow-*` headers the agent sent are removed; `inject_headers` (for example the API key) are added. Request body limit (default 1 MiB), response limit (default 10 MiB), timeout (default 30 s).
6. **Receipt** (witnessed, gateway log): `action`, `outcome` (`done` for HTTP < 400, `failed` otherwise or on network error, `denied` when refused), `intent`, `grant`, and `detail: {mode: "proxy", upstream, method, route, status, body_hash}`. The route **template** is recorded, never the real path (it may hold IDs), and never a body. The receipt is returned to the agent in `Avow-Receipt`.

## 4. MCP proxy: `/mcp/<agent>/<server>` (Streamable HTTP)

- `POST` JSON-RPC messages:
  - `tools/call`: tool name → action (`tools` map, else `tool.<name>`). Denied → JSON-RPC **result** `{"isError": true, "content": [{"type": "text", "text": "Blocked by Avow: <code>: <reason>"}]}`, the same text as the Python guards, so the model can explain or try something else. Allowed → forwarded with the Avow headers (as §3), receipt `detail: {mode: "mcp", server, tool, status}`; outcome `failed` when the HTTP status is ≥ 400 or a JSON answer is a JSON-RPC error or `isError` result.
  - `tools/list`: forwarded; tools the grant does not allow are removed from the answer (`filter_tools`, default on). Works for JSON and SSE answers.
  - Everything else (`initialize`, notifications, `resources/*`, `prompts/*`, …) is forwarded unchanged, without Avow headers.
  - JSON-RPC batches (arrays) are refused: MCP 2025-06-18 removed them, and a batch could hide a tool call.
- `GET` (server-to-client SSE stream) and `DELETE` (end session) are passed through.
- `Mcp-Session-Id`, `MCP-Protocol-Version`, `Accept` and `Last-Event-ID` are passed both ways.

## 5. Limits of draft 1

- Approvals (`confirm`) are refused, not queued.
- `resources/read` and `prompts/get` are not policy-checked (they are reads the MCP server controls); map them to scopes in a later draft if needed.
- A receipt that cannot be written after the upstream answered does not undo the call: the answer is returned with `Avow-Gateway-Warning: receipt_failed` and the error is logged. Denied receipts are best-effort too (the request is refused either way).
- One Intent and one Envelope per request (two Ed25519 signatures, well under a millisecond each).
- Streaming responses are passed through; the response size limit cuts them off.
