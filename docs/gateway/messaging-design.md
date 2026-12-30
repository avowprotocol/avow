# Avow Gateway: messaging and email (draft 1)

- **Status:** built in `apps/gateway` (hook mode, messages), draft for review.
- **Date:** 30 December 2026
- **Related:** roadmap Phase 1 ("Messaging and email"), [voice design](voice-gateway-design.md) (shared core: config, keys, policy, counters, receipts, log heads), [proxy design](proxy-design.md), spec `avow-core-0.2` §5, §7, §8, [AP-0002](../../spec/proposals/AP-0002-witnessed-receipts.md).

## 1. Why

An agent that sends SMS, WhatsApp, RCS or email through a provider can get Avow without signing anything itself. Before each message the platform asks the gateway. The gateway checks the agent's Grant, signs an Intent with the agent key it holds, gets a 6-digit verify code, and gives back a verify line to put in the message (`Check this message is genuine: https://avowprotocol.dev/v/482913`). Emails also get signed `Avow-*` headers. After sending, the platform reports the result and the gateway writes a witnessed receipt. The agent shows as **Wrapped** by the gateway, never as Verified.

```
platform ──▶ POST /v1/messages ──▶ policy ──▶ sign Intent ──▶ registry: code
   │            ◀── allow + code + verify_line (+ email headers)
   ├──▶ provider (SMS / WhatsApp / email) sends the message with the verify line
   └──▶ POST /v1/messages/:id/result {outcome} ──▶ witnessed receipt (gateway log)
```

The gateway never needs the message text. The platform sends `body_hash` (SHA-256 of the text). It may send `body` instead: the gateway hashes it and drops it at once. It is not stored or logged.

## 2. Configuration (per agent, optional)

Without a `messages:` section the agent cannot send messages through the gateway (every message is denied with `channel_not_allowed`). Old config files stay valid.

```yaml
agents:
  - id: avow:connect.sharyx.ai:agent:greenleaf-priya
    # … card, grant, key_file, say … as before
    messages:
      channels: [sms, whatsapp, email]        # any of sms, whatsapp, email, rcs
      verify_line:                            # {url} = verify link, {code} = the 6 digits; one per language
        en: "Check this message is genuine: {url}"
      email:
        from_domains: [greenleaf.example]     # required when email is on: From must be one of these domains
        sign_headers: true                    # add Avow-Intent / Avow-Grant / Avow-Envelope (default true)
      stop_words:                             # extra opt-out words per language, added by the operator
        # hi: ["…"]                           # only words reviewed by native speakers
```

The Grant and the Card still decide what is allowed. `messages.channels` is only the gateway-side switch.

## 3. Checks (same order and same counters as calls)

Stop, revocation, expiry, **hours**, gateway channel switch, scope `message.send:<channel>`, purpose in the card and in the grant, channel in the card's `channels` (when the card lists any) and in the grant's `limits.channels`, **countries** (phone numbers only; emails have no country), counterparties, **opt-outs**, **per-day and per-person limits**, then `confirm` (→ `approval_required`).

Counters are shared with calls. One call and one WhatsApp to the same number count as two contacts. WhatsApp, SMS and RCS to the same number are the same person. An opt-out for a number blocks calls and messages to that number. An email address is a different identifier: a phone opt-out does not cover it, and the other way round.

## 4. API (bearer platform token, like calls)

### `POST /v1/messages`

```json
{ "agent": "avow:…:agent:greenleaf-priya", "message_ref": "wa-123", "channel": "whatsapp",
  "to": "+919876543210", "from": "+918031904402", "purpose": "appointment",
  "purpose_text": "Appointment reminder", "basis": "contract", "basis_ref": "appt:GL-1",
  "language": "en", "template": "appt_reminder_v2", "body_hash": "sha256:…" }
```

- `to`: E.164 for sms, whatsapp, rcs; an email address for email.
- `from`: optional for phone channels; required for email, and its domain must be in `email.from_domains`.
- `body_hash` or `body`: optional here (see §5); when both are given they must match.
- `message_ref`: the platform's message id. The same `message_ref` with the same request gives the same answer, with no second code and no second count. The same `message_ref` with a different `to`, purpose or body gives `409 message_ref_conflict`.

Allowed:

```json
{ "result": "allow", "message": "gw_…", "code": "482913", "verify_url": "https://avowprotocol.dev/v/482913",
  "expires_at": 1767100000, "intent_hash": "sha256:…",
  "verify_line": { "en": "Check this message is genuine: https://avowprotocol.dev/v/482913" },
  "headers": { "Avow-Intent": "<intent JWS>", "Avow-Grant": "<grant JWS>", "Avow-Envelope": "<envelope JWS>", "Avow-Verify": "https://avowprotocol.dev/v/482913" } }
```

`headers` is only for email, and only when the body hash is known. Denied: `{ "result": "deny", "reason": "outside_hours", "display": "…", "message": "gw_…" }` plus a `denied` receipt. If the registry is down, the message is still allowed without a code and `verify_line` is `{}`, unless `require_code: true` (then `code_unavailable`). If the gateway cannot store the message, it answers 503 and the message must not be sent.

### `POST /v1/messages/:id/sign` (email)

`{ "to": "<the same address>", "body_hash": "sha256:…" }` (or `"body": "…"`) → `{ "headers": { "Avow-Envelope": "…" } }`. `to` is needed again because the gateway does not keep the address. Keep `Avow-Intent`, `Avow-Grant` and `Avow-Verify` from the first answer. This is for the usual case where the email text contains the verify line, so its hash is only known after the code is issued. You can call it again with a new body until the result is reported.

### `POST /v1/messages/:id/result`

`{ "outcome": "sent" | "delivered" | "failed", "body_hash"?: "sha256:…" }` → `{ "ok": true, "receipt_seq": 7 }`. The receipt is `message.send:<channel>`, outcome `done` (sent, delivered) or `failed`, with `evidence: [{type: "message", hash: body_hash}]`. `sent` can be followed by one more `delivered` or `failed`. After that the answer is `409 already_reported`. If no result is reported before the intent expires, the gateway writes a `failed` receipt ("no result was reported").

### `POST /v1/optouts` (extended, old requests unchanged)

`{ "to": "+91…" | "a@b.example", "agent"?: "<id>" | "*", "channel"?: "sms", "text"?: "STOP", "language"?: "en", "source"?: "sms-inbound" }`

- Without `text`: records the opt-out (as before).
- With `text` (an inbound reply): records the opt-out only when `isStopKeyword(text, language)` matches; otherwise it answers `{ok: true, optout: false}` and writes nothing.
- Email unsubscribe (List-Unsubscribe click, reply "unsubscribe"): send the email address as `to`.

An opt-out covers every channel of that agent (or every agent for `"*"`). The receipt is `optout.record` with only the salted hash of the number or address.

## 5. The body hash and the email signature

- **Canonical text:** UTF-8, line ends as `\n` (CRLF and CR become LF), trailing white space at the end removed. When the gateway gets `body`, it applies this before hashing. Senders and receivers must do the same.
- **SMS / WhatsApp / RCS:** the hash is only evidence in the receipt. The verify link is what the person checks.
- **Email:** with `sign_headers`, the gateway signs an Envelope with the agent key: `action: "message.send:email"`, `to` = the address, `body_hash` = hash of the canonical plain-text part, `intent` and `grant` hashes. It expires with the intent (not after 300 s), because email is read later. A receiver checks it with the SDK: `checkAction({card, intent, envelope, grants, body, resolveKey})`. The header names are the SDK's (`Avow-Envelope`, `Avow-Intent`, `Avow-Grant`), so `readAvowHeaders` works. The roadmap called the signature header `Avow-Signature`; we reuse `Avow-Envelope` so the existing tools read it. This does not replace DKIM: DKIM proves the domain sent the mail, Avow proves which agent sent it and under which permission.
- **Long headers:** JWS values are often longer than 998 characters. The mail library must fold them (CRLF + space). Receivers remove all white space from the value before verifying.

## 6. WhatsApp templates

Business-initiated WhatsApp messages must use a template approved by Meta. Put the verify line in the approved template as a variable, for example `… Check this message is genuine: {{3}}`, and fill `{{3}}` with the `verify_url`. A link that is fixed in the template text cannot carry the code. Send the template name as `template`. It is written in the receipt.

## 7. Stop words

`isStopKeyword(text, language)` matches the whole reply, ignoring case, spaces and punctuation around it: `STOP`, `STOPALL`, `STOP ALL`, `UNSUBSCRIBE`, `CANCEL`, `END`, `QUIT`, `OPTOUT`, `OPT OUT`, `OPT-OUT`, `REVOKE` (the usual carrier list). English words always count, whatever the language. We did not add Tamil or Hindi words, because we are not sure which words people use. Operators add them in `messages.stop_words` after review by native speakers.

## 8. Privacy

No message text is stored or logged. Numbers and addresses appear only as salted hashes in the store and in receipts. The Intent sent to the registry contains `to` (as for calls). For idempotent repeats the gateway keeps only the signing values (`iat`, `exp`, `jti`, nonce) and rebuilds the same signed Intent from the repeated request. It does not keep the Intent, because the Intent contains the number or address.

## 9. Open points

- `rcs` is not in AP-0002's `GATEWAY_CHANNELS` yet, so a gateway card cannot list it. Add it in the next AP-0002 revision.
- Inbound messages (a person writes first) are not covered yet. Only replies that are opt-outs are handled.
- A card that should send messages must list those channels in `channels` (for example `{type: "whatsapp", numbers: [...]}`). The current pilot card lists only voice, so it must be issued again before the pilot can send messages.
