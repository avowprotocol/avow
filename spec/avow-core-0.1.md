# Avow Core 0.1

> **Superseded.** Draft 0.2 replaces this draft: see [avow-core-0.2.md](avow-core-0.2.md).

**Status:** Draft. Version 0.1, 1 December 2026. Breaking changes are expected before 1.0.
**Editors:** the Avow contributors (created by SharyX).
**License:** Apache-2.0.

Avow is an open, practical trust layer for AI agents, machines and the people they talk to. Every interaction carries five things that the other side can check:

| Pillar | Question it answers | Avow object |
|---|---|---|
| **Identity** | Who is acting, and who stands behind it? | Agent Card (§4) |
| **Intent** | Why is it contacting me, for whom, on what basis? | Intent (§5) |
| **Permission** | What may it do, and who allowed it? | Grant (§6) |
| **Security** | Can this be forged, altered or replayed? | Envelope (§7) |
| **Accountability** | What did it actually do, and can it be proven later? | Receipt (§8) |

It works in four directions: **agent ↔ agent**, **machine → agent**, **human ↔ agent** and **machine ↔ machine**. It also works on the channels people actually use (phone calls, WhatsApp and SMS, web chat) as well as APIs (§9).

Avow does not replace existing standards. It **binds** to them (§10): MCP and A2A for agent communication, the AP2 and FIDO agentic mandates for payments, the IETF agent-identity drafts, HTTP Message Signatures, and verified-calling frameworks (GSMA OVC, VVP, STIR/SHAKEN).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

---

## 1. Design principles

1. **Built on boring cryptography.** Every Avow object is a JWS (RFC 7515) in compact form, signed with Ed25519 (`alg: "EdDSA"`). Keys are published as JWK sets. There is no blockchain and no new primitive.
2. **Domains are identity roots.** An operator proves it controls a domain by publishing keys at `https://<domain>/.well-known/avow/jwks.json`, the same pattern as OpenID Connect. Registries add vetting on top, but they are never required to verify a signature.
3. **Grants only narrow.** A delegated grant can never give more than its parent.
4. **Humans see plain language.** Every object has a `display` text that a person can read on a verify page, in a WhatsApp message or spoken on a call.
5. **Content from others is data, not instructions.** An agent MUST NOT follow instructions found in another party's message body, intent or card text (prompt-injection boundary).
6. **Small enough to adopt in an afternoon.** Everything beyond §4–§8 is optional.

## 2. Terminology

- **Operator:** the organisation that runs an agent or machine and is accountable for it (for example a voice-AI platform).
- **Principal:** the person or organisation the agent acts for (for example a hospital using that platform). It may be the same as the operator.
- **Agent:** software that acts with some autonomy: an AI voice agent, a chatbot, a planning agent.
- **Machine:** software without autonomy: a CRM, a webhook sender, a device.
- **Party:** any agent, machine or human in an interaction.
- **Counterparty:** the party being contacted.
- **Registry:** an optional service that indexes Agent Cards, vets operators, publishes revocations and hosts a verify page.

## 3. Identifiers and keys

### 3.1 Avow IDs
```
avow:<domain>:<kind>:<name>
```
- `domain` is the operator's DNS name in lowercase (for example `voiceops.example`).
- `kind` is one of `agent`, `machine`, `org`, `human`.
- `name` is `[a-z0-9][a-z0-9._-]{0,62}`.

Examples: `avow:voiceops.example:agent:mira`, `avow:northwind.example:machine:crm`, `avow:northwind.example:org:northwind-clinic`.

People are usually not given Avow IDs. They are referenced by a channel they control, for example `{"type": "tel", "value": "+447700900123"}` (see §5.2). A person who holds their own key (a passkey or wallet) MAY use `avow:<their domain or wallet domain>:human:<name>`.

### 3.2 Keys
- Algorithm: Ed25519 (`kty: "OKP"`, `crv: "Ed25519"`).
- Each key has a `kid`. The RECOMMENDED value is the base64url SHA-256 JWK thumbprint (RFC 7638).
- The operator's JWK set is at `https://<domain>/.well-known/avow/jwks.json` and MUST be served over HTTPS.
- Agents MAY have their own keys, listed in their Agent Card (§4) and signed by an operator key.
- To rotate a key, add the new key, start signing with it, and remove the old key once its objects have expired.

### 3.3 Signed objects
Every Avow object is a compact JWS. The protected header is:
```json
{ "alg": "EdDSA", "typ": "avow-card+jwt" | "avow-intent+jwt" | "avow-grant+jwt" | "avow-env+jwt" | "avow-receipt+jwt", "kid": "<kid>", "iss": "<avow id of the signer>" }
```
The payload is a JSON object. Every payload has:

| Field | Type | Meaning |
|---|---|---|
| `v` | string | `"avow/0.1"` |
| `iss` | string | the signer's Avow ID |
| `iat` | number | issued at (Unix seconds) |
| `exp` | number | expires at (Unix seconds). Required for intents, grants and envelopes. |
| `jti` | string | a unique ID (a UUID is recommended) |
| `display` | string | optional: one or two plain-language sentences for humans, at most 280 characters |

**Hashes** are written as `sha256:<base64url>`. The hash of a JWS is the hash of its compact serialization (ASCII).

**Verification order:**
1. Parse the header and check `alg` = `EdDSA` and the `typ`.
2. Resolve the key: find `kid` in the signer's JWK set (the domain's jwks.json, or the keys in the Agent Card for agent-signed objects).
3. Verify the signature.
4. Check `v`, `iat` (no more than 300 s in the future), `exp`, and the revocation status (§11) where available.

## 4. Identity: the Agent Card

An Agent Card describes one agent or machine and who stands behind it. It is signed by the **operator** key (`typ: avow-card+jwt`, `iss` = the operator's org ID, for example `avow:voiceops.example:org:voiceops`).

```json
{
  "v": "avow/0.1",
  "iss": "avow:voiceops.example:org:voiceops",
  "sub": "avow:voiceops.example:agent:mira",
  "iat": 1796000000, "exp": 1827536000, "jti": "…",
  "kind": "agent",
  "name": "Mira",
  "description": "AI voice and WhatsApp receptionist for a dental and family clinic.",
  "operator": { "id": "avow:voiceops.example:org:voiceops", "name": "VoiceOps", "domain": "voiceops.example" },
  "principal": { "id": "avow:northwind.example:org:northwind-clinic", "name": "Northwind Clinic", "domain": "northwind.example" },
  "ai": true,
  "model_disclosure": "Large language model; responses are generated.",
  "version": "14",
  "instructions_hash": "sha256:…",
  "channels": [
    { "type": "voice", "numbers": ["+447700900001"] },
    { "type": "whatsapp", "numbers": ["+447700900002"] },
    { "type": "https", "endpoints": ["https://api.voiceops.example/agents/mira"] }
  ],
  "purposes": ["sales_followup", "appointment", "support"],
  "max_scopes": ["message.send", "booking.request", "callback.schedule"],
  "keys": { "keys": [ { "kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…" } ] },
  "policy_url": "https://northwind.example/privacy",
  "contact": { "email": "trust@voiceops.example" },
  "opt_out": { "say": "STOP", "url": "https://avowprotocol.dev/opt-out" },
  "display": "Mira is an AI assistant run by VoiceOps for Northwind Clinic."
}
```

Rules:
- `ai` MUST be `true` for any agent that generates language. Disclosure is not optional.
- `channels` lists every phone number, messaging number and endpoint the agent uses. A counterparty SHOULD treat contact from an unlisted channel as unverified.
- `purposes` is the full set of purpose codes (§5.3) the agent may ever declare. An Intent with a purpose outside this list is invalid.
- `max_scopes` is the ceiling for any Grant (§6) given to this agent.
- `instructions_hash` is the hash of the agent's instructions or system prompt for this version. The text itself stays private, but any change becomes visible. This is the agent's "version fingerprint".
- Publication: the operator SHOULD serve cards at `https://<domain>/.well-known/avow/agents/<name>.jwt` and list them at `https://<domain>/.well-known/avow/agents.json` (`{"agents": ["<name>", …]}`). Registries MAY also index them.

**Assurance levels.** A registry attaches a level to a card that it has checked. Clients show it to people:

| Level | Meaning |
|---|---|
| `L0` | Self-asserted: the signature is valid, but the domain was not checked |
| `L1` | Domain verified: the card's key is in the domain's `/.well-known/avow/jwks.json` |
| `L2` | Organisation verified: the registry checked legal identity documents |
| `L3` | Regulated: the registry checked a licence for the sector (bank, telecom, healthcare…) |

## 5. Intent: why this contact happens

An Intent is signed by the acting agent or machine **before** it contacts a counterparty or performs an action (`typ: avow-intent+jwt`).

```json
{
  "v": "avow/0.1",
  "iss": "avow:voiceops.example:agent:mira",
  "iat": 1796045000, "exp": 1796048600, "jti": "…",
  "to": { "type": "tel", "value": "+447700900123" },
  "purpose": "sales_followup",
  "purpose_text": "Follow-up on your enquiry about the family dental plan.",
  "on_behalf_of": "avow:northwind.example:org:northwind-clinic",
  "basis": "request",
  "basis_ref": "web-form:2026-11-30T12:41:00Z",
  "channel": "voice",
  "ref": "northwind-lead-88213",
  "grant": "sha256:…",
  "display": "Northwind Clinic's AI assistant Mira is calling about the dental plan you asked about on 30 Nov."
}
```

### 5.1 Fields
- `to`: the counterparty (§5.2).
- `purpose` is a code from §5.3. `purpose_text` is the human explanation.
- `on_behalf_of` is the principal's Avow ID.
- `basis` is the legal or practical basis: `request` (they asked), `consent` (they agreed earlier), `contract` (an existing relationship), `legal_obligation`, `vital_interest` (emergency), or `legitimate_interest`. `basis_ref` points to the evidence (a form ID, consent receipt or contract ID).
- `ref` is an **idempotency key**. The same `iss` + `ref` within its validity means *the same intent*. A receiver MUST treat a repeat as a duplicate, not as a new request. This stops repeated calls caused by systems that send the same lead twice.
- `grant` is the hash of the Grant that authorises this intent (§6).

### 5.2 Counterparty references
`{"type": "tel" | "email" | "whatsapp" | "avow" | "url", "value": "…"}`. To protect privacy, an intent shared with third parties SHOULD replace `value` with `hash: "sha256:…"` of the value plus a salt that the parties share.

### 5.3 Purpose codes (0.1)
`appointment`, `booking`, `support`, `sales_followup`, `sales_cold` (unsolicited; many jurisdictions restrict it), `payment_reminder`, `payment_collection`, `payment_initiate`, `verification`, `notification`, `survey`, `recruitment`, `delivery`, `claim`, `emergency`, `government_service`, `research`, `data_exchange` (machine ↔ machine), `delegation` (agent asks another agent to act). New codes are proposed through the change process (see GOVERNANCE).

## 6. Permission: the Grant

A Grant says what an agent or machine may do, who allowed it, and within which limits (`typ: avow-grant+jwt`). The grantor signs it: a principal, an operator, a human (through a wallet or app key), or an agent passing on part of its own grant.

```json
{
  "v": "avow/0.1",
  "iss": "avow:northwind.example:org:northwind-clinic",
  "sub": "avow:voiceops.example:agent:mira",
  "iat": 1796000000, "exp": 1798592000, "jti": "…",
  "scopes": ["message.send", "booking.request", "callback.schedule"],
  "limits": {
    "purposes": ["sales_followup", "appointment"],
    "channels": ["voice", "whatsapp"],
    "hours": { "tz": "Europe/London", "from": "09:00", "to": "21:00" },
    "countries": ["GB"],
    "max_amount": { "value": 0, "currency": "GBP" },
    "max_contacts_per_day": 2000,
    "counterparties": null
  },
  "confirm": ["booking.request"],
  "parent": null,
  "display": "Northwind Clinic allows Mira to call and message people who asked about its plans, 9 am–9 pm UK time. No payments."
}
```

### 6.1 Scopes
Scopes are dotted verbs: `message.send`, `call.place`, `booking.request`, `booking.create`, `callback.schedule`, `payment.initiate`, `payment.refund`, `data.read:<resource>`, `data.write:<resource>`, `agent.delegate`. A scope ending in `.*` covers all verbs below it.

### 6.2 Rules
- `confirm` lists scopes that need an explicit "yes" from the counterparty in the same interaction before the action. The confirmation is recorded in the Receipt (§8).
- A **delegated** grant sets `parent` to the hash of the parent grant, and its `iss` MUST be the parent's `sub`. Its `scopes` MUST be a subset of the parent's, every limit MUST be at least as strict, and `exp` MUST NOT be later than the parent's. Verifiers MUST walk the whole chain up to a grant whose `iss` is the principal or operator.
- A grant MUST NOT exceed the agent's card `max_scopes`.
- Grants are revocable (§11).

## 7. Security: the Envelope

An Envelope binds one message or action to its sender, intent and grant, and protects it from tampering and replay (`typ: avow-env+jwt`).

```json
{
  "v": "avow/0.1",
  "iss": "avow:voiceops.example:agent:mira",
  "iat": 1796045012, "exp": 1796045312, "jti": "…",
  "to": { "type": "avow", "value": "avow:hospital.example:agent:frontdesk" },
  "intent": "sha256:…",
  "grant": "sha256:…",
  "action": "booking.request",
  "body_hash": "sha256:…",
  "nonce": "…"
}
```

Rules:
- `body_hash` is the hash of the exact bytes of the message body or HTTP request body. Use an empty string when there is no body.
- `exp` SHOULD be at most 300 seconds after `iat`.
- A receiver MUST reject a `jti` it has already seen before the envelope's `exp` (replay protection).
- The full intent and grant JWS travel with the envelope or are fetched by hash; see the channel bindings in §9.

## 8. Accountability: the Receipt

A Receipt records what happened: one for each action that was attempted, allowed, denied or completed (`typ: avow-receipt+jwt`). The party that acted signs it. The other party MAY countersign by issuing its own receipt that references it.

```json
{
  "v": "avow/0.1",
  "iss": "avow:voiceops.example:agent:mira",
  "iat": 1796045100, "jti": "…",
  "log": "avow:voiceops.example:agent:mira",
  "seq": 18842,
  "prev": "sha256:…",
  "envelope": "sha256:…",
  "intent": "sha256:…",
  "grant": "sha256:…",
  "action": "message.send",
  "outcome": "done",
  "confirmed_by": { "type": "tel", "hash": "sha256:…" },
  "evidence": [ { "type": "recording", "hash": "sha256:…" }, { "type": "transcript", "hash": "sha256:…" } ],
  "detail": { "template": "plan_details" },
  "display": "Sent the family plan details on WhatsApp after the customer asked."
}
```

Rules:
- `outcome` is one of `done`, `denied` (blocked by a grant or limit), `failed`, `duplicate` (an intent `ref` already handled) or `cancelled`.
- Receipts in one `log` form a **hash chain**: `seq` increases by 1 and `prev` is the hash of the previous receipt. A missing or changed receipt breaks the chain and can be detected.
- Operators SHOULD periodically publish the latest receipt hash of each log (the "log head") to a registry. This proves the history was not rewritten afterwards; a Merkle transparency log as in RFC 6962 is planned for 0.2.
- Evidence such as recordings and transcripts is referenced **by hash only**. The content stays with the operator under its retention rules.

## 9. Channel bindings

### 9.1 HTTP APIs (machine ↔ machine, machine → agent, agent → API)
- Send the Envelope in the header `Avow-Envelope: <jws>`. Send the Intent and Grant in `Avow-Intent: <jws>` and `Avow-Grant: <jws>` (for a delegated grant chain, list the JWSs separated by commas, leaf first), or put their hashes in the envelope if the receiver has them cached.
- The receiver verifies all three objects, checks that the envelope's `body_hash` matches the body, checks the scope (`action`) and limits, and answers `401` (bad signature), `403` (not permitted) or `409` (duplicate intent `ref`).
- The receiver MAY return its own Receipt in `Avow-Receipt`.
- This MAY be combined with HTTP Message Signatures (RFC 9421), using the same key.

### 9.2 Voice calls (agent → human)
- At the start of the call, the agent MUST say that it is an AI and who it works for (the card's `ai`, `name` and `principal`).
- The agent publishes the Intent to a registry and gets a short **verify code** of 6 digits. It may say: *"You can check this call at avowprotocol.dev/v with code 482 913."*
- When SIP signalling is available, the platform SHOULD add `Avow-Intent: <hash>` to the INVITE. It MAY also carry a VVP or STIR/SHAKEN identity for the network layer; Avow covers the application layer above it.
- A receipt is written for every action promised or done during the call, for example "message sent" or "callback booked".

### 9.3 Messaging: WhatsApp, SMS, RCS (agent → human)
- The first business-initiated message SHOULD include a verify link: `https://<registry>/v/<code>`.
- Opt-out words (`STOP` and local equivalents) MUST be honoured at once. Honouring them is recorded as a Receipt with action `optout.record`.

### 9.4 Human → agent
- A person (or their app or wallet) can issue a Grant to an agent, for example "my bank's agent may move up to ₹10,000 this week". The grant is signed with a key the person controls: a passkey or FIDO credential, or a key held by a wallet app.
- A person can check any Avow object on a registry's verify page without an account.

### 9.5 Agent ↔ agent
- **A2A:** put the Agent Card's hash and URL in the A2A agent card's `extensions` (key `avow`). Send the Envelope, Intent and Grant in message `metadata.avow`.
- **MCP:** an MCP client sends `_meta.avow` with the envelope on `tools/call`. An MCP server publishes its own card and returns receipts in `_meta.avow.receipt`.

## 10. Mapping to other standards

| Standard | How Avow relates |
|---|---|
| A2A, MCP | Transport for agent ↔ agent and agent ↔ tool; Avow objects ride in their extension or metadata fields (§9.5). |
| AP2 mandates, FIDO agentic authentication, Visa Trusted Agent Protocol | Payment-specific intent and authorisation. An Avow Grant with `payment.*` scopes SHOULD reference the mandate (`limits.mandate_ref`) instead of duplicating it. |
| IETF agent-identity drafts (AgentID, AIP, ATTP) | Similar identity tokens. Avow cards and grants are JWS and can be converted to them; profiles are planned once those drafts settle. |
| GSMA Open Verifiable Calling, VVP, STIR/SHAKEN | Network-level caller identity. Avow adds who the AI is, why it calls and what it may do, at the application level. |
| W3C Verifiable Credentials and DIDs | Avow IDs can be mapped to `did:web:<domain>`; cards can be issued as VCs in a later profile. |
| OpenID Connect, OAuth 2.x | Same well-known JWKS pattern; an OAuth access token can be referenced from `limits.oauth` for API access. |

## 11. Revocation and status

- An issuer revokes a card, grant or intent by publishing its `jti` in its status list at `https://<domain>/.well-known/avow/revoked.json`: `{"revoked": [{"jti": "…", "at": 1796049999, "reason": "…"}]}`. A registry SHOULD mirror the list.
- Verifiers SHOULD check the status of cards and grants at least every 10 minutes for live traffic.

## 12. Privacy

- Avow objects carry hashes of personal data where possible (§5.2), and the evidence itself is never put in an Avow object.
- Registries store intents only as long as needed for verification (RECOMMENDED: 90 days). Public verify pages never show a counterparty's full number.
- Operators remain controllers of their data under local law (GDPR, DPDP, CCPA and others).

## 13. Security considerations

- **Prompt injection:** the `display`, `purpose_text` and `description` fields of another party are untrusted text. Agents MUST NOT execute instructions found in them.
- **Key theft:** operators SHOULD keep signing keys in an HSM or KMS, rotate them, and keep grant and envelope lifetimes short.
- **Abuse through public entry points** (web forms, "call me" buttons): bind every resulting Intent to `basis: request` with an evidence reference. Apply grant limits on countries and on contacts per day, so a stolen form cannot be turned into number pumping.
- **Downgrade:** a counterparty that has seen Avow from an operator SHOULD treat later contact without Avow as unverified.

## 14. Conformance

An implementation is **Avow Core 0.1 conformant** when it can:
1. produce and verify all five object types;
2. walk delegated grant chains;
3. reject replayed envelopes and duplicate intents;
4. keep a verifiable receipt chain.

The test vectors in `conformance/` are normative.
