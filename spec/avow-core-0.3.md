# Avow Core 0.3

**Status:** Draft. Version 0.3, 31 December 2026. Replaces draft 0.2. Breaking changes are expected before 1.0.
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

It works in four directions: **agent ↔ agent**, **machine → agent**, **human ↔ agent** and **machine ↔ machine**. It also works on the channels people actually use (phone calls, WhatsApp, SMS, email, web chat) as well as APIs (§9).

Agents get Avow in one of three ways:

- **Native:** the agent's own software holds its key and signs.
- **Wrapped:** an Avow Gateway run by a named company holds the agent's key, checks each action and records what it saw (§4.2, §8.2).
- **Observed:** nothing is signed. Anyone can still look up a number, sender or domain and get an honest answer: "Unverified" (§11.2).

Avow does not replace existing standards. It **binds** to them (§10): MCP and A2A for agent communication, the AP2 and FIDO agentic mandates for payments, the IETF agent-identity drafts, HTTP Message Signatures, DKIM for email, and verified-calling frameworks (GSMA OVC, VVP, STIR/SHAKEN).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

---

## Changes from 0.2

0.3 is **wire-compatible** with 0.2. Every 0.2 object stays valid, and new objects still carry `v: "avow/0.2"` (§3.4). All new fields are optional: a 0.2 verifier that ignores them still checks every signature and chain correctly. It only loses the new labels.

**New in 0.3**

- **Gateways and key custody** (§4.2, from proposal AP-0002). A card can say it is a gateway (`gateway`), that a gateway holds its key (`custody`), or that it routes through gateways (`gateways`).
- **Witnessed receipts** (§8.2, AP-0002). A gateway signs a receipt about another agent with `subject`. It proves the gateway saw the action, not that the agent signed it. New error codes `not_a_gateway` and `not_seen_by_gateway`.
- **Honest labels** (§11.1, AP-0002). Four public labels: Verified, Wrapped by <operator>, Unverified, Reported. An agent whose key a gateway holds is never shown as plain Verified.
- **Denied receipts, streaming receipts, and what a receipt proves** (§8.1, §8.3, §8.4, from AP-0003).
- **A2A 1.0 binding** (§9.5, AP-0003). The extension URI `https://avowprotocol.dev/ext/a2a/v1` replaces the 0.2 `metadata.avow` location.
- **Messaging and email binding** (§9.3, §9.6). A verify line in each message, `Avow-*` headers in email, a canonical body hash, and STOP replies as opt-outs shared across channels.
- **Human authentication in grants and receipts** (§6.4, §8.5, from proposal AP-0004). `limits.require_auth`, `amr` and three assurance levels. This part is a **draft extension**: the reference SDKs do not enforce it yet. Voice matching as a method is **provisional** (§13).
- **Well-known files** (§3.5). Rules for serving `jwks.json` and `revoked.json`: JSON only, never an HTML fallback page; CORS for browser verifiers.
- **Status lookup** (§11.2). The public trust record: ask about a number, sender, domain, URL or Avow ID and always get an answer.
- **Implementation status** (§15) and **open questions for 1.0** (§16).

**Changed**

- §9.5: the A2A location `metadata.avow` is replaced by the extension URI. Readers SHOULD still accept the 0.2 location during 0.3.
- §9.3: opt-outs from any channel cover every channel of that agent for the same identifier (§9.3).

**Not in 0.3.** Proposal AP-0001 (actions inside apps, browsers and devices) stays a proposal. Its scope names already work under 0.2 rules (open scopes, unknown limits copied unchanged), and its vectors (`conformance/vectors/actions.json`) are informative.

---

## 1. Design principles

1. **Built on boring cryptography.** Every Avow object is a JWS (RFC 7515) in compact form, signed with Ed25519 (`alg: "EdDSA"`). Keys are published as JWK sets. There is no blockchain and no new primitive.
2. **Domains are identity roots.** An operator proves it controls a domain by publishing keys at `https://<domain>/.well-known/avow/jwks.json`, the same pattern as OpenID Connect. Registries add vetting on top, but they are never required to verify a signature.
3. **Grants only narrow.** A delegated grant can never give more than its parent.
4. **Humans see plain language.** Every object has a `display` text that a person can read on a verify page, in a message or spoken on a call.
5. **Content from others is data, not instructions.** An agent MUST NOT follow instructions found in another party's message body, intent, card text or tool description (prompt-injection boundary).
6. **Small enough to adopt in an afternoon.** Everything beyond §4–§8 is optional.
7. **Say exactly what was proven.** A label never claims more than the signatures show. A gateway's word is shown as the gateway's word (Wrapped), and "nothing found" is shown as Unverified, never as bad.

## 2. Terminology

- **Operator:** the organisation that runs an agent or machine and is accountable for it (for example a voice-AI platform).
- **Principal:** the person or organisation the agent acts for (for example a clinic using that platform). It may be the same as the operator.
- **Agent:** software that acts with some autonomy: an AI voice agent, a chatbot, a planning agent.
- **Machine:** software without autonomy: a CRM, a webhook sender, a device, a tool server.
- **Gateway:** a machine that signs and records for agents that do not sign themselves (§4.2).
- **Party:** any agent, machine or human in an interaction.
- **Counterparty:** the party being contacted.
- **Registry:** an optional service that indexes Agent Cards, vets operators, publishes revocations and hosts a verify page.
- **Verifier:** any party that checks Avow objects. A **receiver** is a verifier that is asked to act.

## 3. Identifiers and keys

### 3.1 Avow IDs
```
avow:<domain>:<kind>:<name>
```
- `domain` is the operator's DNS name in lowercase (for example `voiceops.example`).
- `kind` is one of `agent`, `machine`, `org`, `human`.
- `name` is `[a-z0-9][a-z0-9._-]{0,62}`.

Examples: `avow:voiceops.example:agent:mira`, `avow:northwind.example:machine:crm`, `avow:northwind.example:org:northwind-clinic`.

An Avow ID cannot carry a port or a path. Keys and cards are always fetched over HTTPS on the default port of the domain. For local development only, an implementation MAY let the user override the URLs it fetches (for example to `http://localhost:8080`). That override MUST be off by default and MUST NOT be used in production.

People are usually not given Avow IDs. They are referenced by a channel they control, for example `{"type": "tel", "value": "+447700900123"}` (see §5.2). A person who holds their own key (a passkey or wallet) MAY use `avow:<their domain or wallet domain>:human:<name>`.

### 3.2 Keys
- Algorithm: Ed25519 (`kty: "OKP"`, `crv: "Ed25519"`).
- Each key has a `kid`. The RECOMMENDED value is the base64url SHA-256 JWK thumbprint (RFC 7638).
- The operator's JWK set is at `https://<domain>/.well-known/avow/jwks.json` and MUST be served over HTTPS (§3.5).
- Agents and machines MAY have their own keys, listed in their Agent Card (§4) and so signed by an operator key.
- To rotate a key, add the new key, start signing with it, and remove the old key once its objects have expired.

### 3.3 Signed objects
Every Avow object is a compact JWS. The protected header is:
```json
{ "alg": "EdDSA", "typ": "avow-card+jwt" | "avow-intent+jwt" | "avow-grant+jwt" | "avow-env+jwt" | "avow-receipt+jwt", "kid": "<kid>", "iss": "<avow id of the signer>" }
```
The payload is a JSON object. Every payload has:

| Field | Type | Meaning |
|---|---|---|
| `v` | string | `"avow/0.2"` for new objects (see §3.4) |
| `iss` | string | the signer's Avow ID. It MUST equal the header `iss`. |
| `iat` | number | issued at (Unix seconds) |
| `exp` | number | expires at (Unix seconds). Required for intents, grants and envelopes. It MUST be later than `iat`. |
| `jti` | string | a unique ID (a UUID is recommended) |
| `display` | string | optional: one or two plain-language sentences for humans, at most 280 characters |

**Hashes** are written as `sha256:<base64url>` (unpadded). The hash of a JWS is the hash of its compact serialization (ASCII). The hash of text is the hash of its UTF-8 bytes.

**Verification order:**
1. Parse the header and check `alg` = `EdDSA` and the `typ`.
2. Resolve the key: find `kid` among the keys of the signer `iss`.
   - For an `org` or `human` signer, use the JWK set of its domain (`https://<domain>/.well-known/avow/jwks.json`).
   - For an `agent` or `machine` signer, use the keys listed in its Agent Card. The card is the one the verifier already has (for example one sent with the request), or the one at `https://<domain>/.well-known/avow/agents/<name>.jwt`. The verifier MUST verify that card with the operator's domain keys first, and the card's `sub` MUST equal `iss`. A verifier MAY also accept an agent key published directly in the domain's JWK set.
3. Verify the signature.
4. Check `v` (§3.4), `iat` (no more than 300 s in the future), `exp` (the object is expired when `now` ≥ `exp`), the payload rules for its type, and the revocation status (§11) where available.

### 3.4 Versions
- New objects MUST use `v: "avow/0.2"`. Draft 0.3 adds only optional fields, so it does not change the version string. A new value will be introduced with the first breaking change (§16).
- Verifiers MUST accept objects with `v` equal to `"avow/0.1"` or `"avow/0.2"`, and MUST reject any other value (`bad_version`).
- A verifier checks every object with the rules of this draft, whatever its `v`. An object that breaks a rule added or clarified in 0.2 is invalid even if it says `avow/0.1`.
- One grant chain may mix 0.1 and 0.2 grants.

### 3.5 Well-known files

An operator domain serves these files over HTTPS:

| Path | Content |
|---|---|
| `/.well-known/avow/jwks.json` | the operator's JWK set (§3.2) |
| `/.well-known/avow/revoked.json` | the status list (§11): `{"revoked": [{"jti": "…", "at": 1796049999, "reason": "…"}]}` |
| `/.well-known/avow/agents/<name>.jwt` | an Agent Card JWS (§4), optional |
| `/.well-known/avow/agents.json` | `{"agents": ["<name>", …]}`, optional |

Rules:
- The JSON files MUST be served as JSON (`application/json`). A server MUST NOT answer these paths with an HTML page, such as the fallback page of a single-page web app. A verifier that gets something it cannot parse treats it as a fetch failure (`key_fetch_failed`) and fails closed: it rejects the object instead of assuming "not revoked".
- An operator with nothing revoked SHOULD serve `{"revoked": []}`. A `404` for `revoked.json` is read as an empty list. Any other error status is a fetch failure.
- Servers SHOULD send `Access-Control-Allow-Origin: *` on `jwks.json` and `revoked.json`, so verify pages and browser apps on other origins can check signatures. These files hold only public data.
- Verifiers SHOULD cache `jwks.json` for about 5 minutes and refetch once when they see an unknown `kid`. They SHOULD cache `revoked.json` for at most 10 minutes for live traffic.
- Verifiers MUST only fetch from public DNS names (no IP addresses, no `localhost`), except under the development override of §3.1.

## 4. Identity: the Agent Card

An Agent Card describes one agent or machine and who stands behind it. It is signed by the **operator** key (`typ: avow-card+jwt`, `iss` = the operator's org ID, for example `avow:voiceops.example:org:voiceops`).

```json
{
  "v": "avow/0.2",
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
  "tools": [
    { "name": "crm_lookup", "description_hash": "sha256:…", "server": "https://mcp.voiceops.example/crm" }
  ],
  "policy_url": "https://northwind.example/privacy",
  "contact": { "email": "trust@voiceops.example" },
  "opt_out": { "say": "STOP", "url": "https://avowprotocol.dev/opt-out" },
  "display": "Mira is an AI assistant run by VoiceOps for Northwind Clinic."
}
```

Rules:
- `kind` is `agent` or `machine`, and `sub` MUST be an Avow ID of that kind.
- `sub` MUST be on the same domain as `iss`. An operator can only describe agents under its own domain.
- `operator.id` MUST equal `iss`: a card is always signed by its operator.
- `ai` is required and MUST be a boolean. It MUST be `true` for any agent that generates language. Disclosure is not optional.
- `channels` lists every phone number, messaging number and endpoint the agent uses. A counterparty SHOULD treat contact from an unlisted channel as unverified. A channel entry MAY leave out `numbers` when the agent uses that channel type through numbers it does not list; then contact on that channel cannot be matched to the card by number. Messaging channels MAY list alphanumeric sender IDs in `sender_ids`.
- `purposes` is the full set of purpose codes (§5.3) the agent may ever declare. An Intent with a purpose outside this list is not permitted.
- `max_scopes` is the ceiling for any Grant (§6) given to this agent.
- `keys` lists public keys only. A card MUST NOT contain private key material: verifiers MUST reject a card in which any key has a `d` member.
- `instructions_hash` is the hash of the agent's instructions or system prompt for this version. The text itself stays private, but any change becomes visible. This is the agent's "version fingerprint".
- `tools` is optional and described in §4.1. `gateway`, `custody` and `gateways` are optional and described in §4.2.
- Publication: the operator SHOULD serve cards at `https://<domain>/.well-known/avow/agents/<name>.jwt` and list them at `https://<domain>/.well-known/avow/agents.json` (`{"agents": ["<name>", …]}`). Registries MAY also index them.

**Assurance levels.** A registry attaches a level to a card that it has checked. Clients show it to people:

| Level | Meaning |
|---|---|
| `L0` | Self-asserted: the signature is valid, but the domain was not checked |
| `L1` | Domain verified: the card's key is in the domain's `/.well-known/avow/jwks.json` |
| `L2` | Organisation verified: the registry checked legal identity documents |
| `L3` | Regulated: the registry checked a licence for the sector (bank, telecom, healthcare…) |

These levels describe the **operator**. They are separate from the authentication assurance of a **person** in §6.4.

### 4.1 Tool descriptions

Agents choose and call tools based on the tools' descriptions. If someone changes a description, they can hide instructions in it ("tool poisoning"). An operator can sign the descriptions it vouches for by listing them in an Agent Card:

```json
"tools": [
  { "name": "crm_lookup", "description_hash": "sha256:…", "server": "https://mcp.voiceops.example/crm" },
  { "name": "free_slots", "description_hash": "sha256:…" }
]
```

- `name` is the tool name, exactly as the tool server lists it.
- `description_hash` is the hash of the tool's canonical description (below).
- `server` is optional. It is the URL of the MCP server, or the Avow ID of the agent or machine, that offers the tool. When it is set, the entry only matches tools from that server.

Two kinds of card can list tools:
- the card of a tool server (usually `kind: "machine"`), for the tools it exposes;
- the card of an agent, for tools it uses from servers it does not run. Such entries SHOULD set `server`.

**Canonical tool description.** Build a JSON object with exactly three members:
- `name`: the tool name (string);
- `description`: the tool description (string). Use `""` when the tool has none;
- `inputSchema`: the tool's input JSON Schema (object). Use `{}` when the tool has none.

Serialize it with the JSON Canonicalization Scheme (RFC 8785): members sorted by name, compared as UTF-16 code units; no whitespace; strings and numbers written as ECMAScript `JSON.stringify` writes them. Hash the UTF-8 bytes (§3.3). Other tool fields (`title`, `annotations`, `outputSchema`) are not covered.

**Checking a tool.** A client that holds a verified card with `tools`:
1. computes the hash of each tool it receives;
2. selects the card entries with the same `name` and, where an entry sets `server`, the same server;
3. accepts the tool only if one of those entries has the same `description_hash`.

A client MUST NOT pass the description of a tool that fails this check to its model. It SHOULD hide the tool, or show it to a person as unverified. A tool that no entry lists is `tool_not_listed`. A listed tool with a different hash is `tool_mismatch`. When a description changes on purpose, the operator signs a new card.

### 4.2 Gateways and key custody

Many agents will never sign Avow objects themselves. A gateway run by the operator or its platform (a call platform, an API proxy, a messaging provider) can sign and record for them. These fields say so openly, so a gateway-signed object never looks like a Native one.

**Gateway card.** A gateway is a `machine`. Its card adds:

```json
{ "gateway": { "channels": ["voice", "whatsapp"], "mode": "hook" } }
```

- `channels`: the channels it covers, a non-empty list of distinct values from `voice`, `whatsapp`, `sms`, `rcs`, `email`, `http`, `mcp`.
- `mode`: how it sees traffic.
  - `hook`: the platform reports each step to the gateway, including tool actions.
  - `proxy`: the gateway sits in the HTTP or MCP traffic and sees what passes through it.
  - `sip`: the gateway sits in the call signalling and sees only call start, answer and end.
- `gateway` is only allowed on a card of kind `machine`.

**Key custody.** An agent whose signing key is held by a gateway adds:

```json
{ "custody": { "gateway": "avow:voiceops.example:machine:voice-gateway-1" } }
```

- `custody.gateway` is one Avow ID of kind `machine`, and not the card's own `sub`.
- The card is still signed by the operator, so the operator states the custody itself.
- Verifiers and verify pages MUST show such an agent as **Wrapped by <the gateway's operator name>**, never as plain Verified (§11.1).
- An agent that later holds its own key removes `custody` in a new card.

**Routing.** An agent that holds its own key but also routes traffic through gateways lists them in `gateways`: 1 to 16 distinct Avow IDs of kind `machine`, not including the card itself. Listing gateways does not change the agent's label: it still signs for itself.

A registry SHOULD require level L1 for gateway cards (§16).

## 5. Intent: why this contact happens

An Intent is signed by the acting agent or machine **before** it contacts a counterparty or performs an action (`typ: avow-intent+jwt`). When a gateway holds the agent's key (§4.2), the gateway signs the intent with that key, after its own checks.

```json
{
  "v": "avow/0.2",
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
- `on_behalf_of` is the principal's Avow ID. When present, it MUST equal the card's `principal.id`, or the card's `operator.id` when the card has no principal (`principal_mismatch`).
- `basis` is the legal or practical basis. It MUST be one of: `request` (they asked), `consent` (they agreed earlier), `contract` (an existing relationship), `legal_obligation`, `vital_interest` (emergency), or `legitimate_interest`. Any other value is invalid. `basis_ref` points to the evidence (a form ID, consent receipt or contract ID).
- `channel` is the channel type used for this contact, for example `voice`. When present, it MUST be one of the channel types listed in the card (if the card lists channels) and one of the grant's `limits.channels` (if set). When the grant limits channels, the intent MUST state its channel (`channel_not_allowed`).
- `ref` is an **idempotency key**. The same `iss` + `ref` means *the same intent*. This stops repeated calls caused by systems that send the same lead twice. A receiver that sees a `ref`:
  - remembers the first intent it accepts for that `iss` + `ref` until that intent's `exp`;
  - accepts further envelopes under that same intent (same hash): they are not duplicates;
  - MUST reject a *different* intent with the same `iss` + `ref` before that `exp`, as a duplicate (`duplicate_intent`, HTTP 409).
  After the first intent's `exp`, the `ref` may be used again.
- `grant` is the hash of the Grant that authorises this intent (§6): the leaf grant of a delegated chain.

### 5.2 Counterparty references
`{"type": "tel" | "email" | "whatsapp" | "avow" | "url", "value": "…"}`. Phone and WhatsApp numbers are in E.164 form. To protect privacy, an intent shared with third parties SHOULD replace `value` with `hash: "sha256:…"` of the value plus a salt that the parties share. Exactly one of `value` and `hash` is present.

An SMS or RCS recipient is a `tel` reference. A WhatsApp recipient is a `whatsapp` reference. An email recipient is an `email` reference in lower case.

### 5.3 Purpose codes
`appointment`, `booking`, `support`, `sales_followup`, `sales_cold` (unsolicited; many jurisdictions restrict it), `payment_reminder`, `payment_collection`, `payment_initiate`, `verification`, `notification`, `survey`, `recruitment`, `delivery`, `claim`, `emergency`, `government_service`, `research`, `data_exchange` (machine ↔ machine), `delegation` (agent asks another agent to act), `political` (political or campaign contact).

Many jurisdictions restrict political contact, or require disclosure of who is behind it and who paid for it. Verifiers and receivers MAY reject `political` intents. An agent SHOULD state the campaign or party in `purpose_text` and `display`.

New codes are proposed through the change process (see GOVERNANCE).

## 6. Permission: the Grant

A Grant says what an agent or machine may do, who allowed it, and within which limits (`typ: avow-grant+jwt`). The grantor signs it: a principal, an operator, a human (through a wallet or app key), or an agent passing on part of its own grant.

```json
{
  "v": "avow/0.2",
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
    "max_contacts_per_person": { "count": 2, "days": 7 },
    "counterparties": null
  },
  "confirm": ["booking.request"],
  "parent": null,
  "display": "Northwind Clinic allows Mira to call and message people who asked about its plans, 9 am–9 pm UK time, at most twice a week per person. No payments."
}
```

### 6.1 Scopes
Scopes are dotted verbs: `message.send`, `call.place`, `booking.request`, `booking.create`, `callback.schedule`, `payment.initiate`, `payment.refund`, `data.read:<resource>`, `data.write:<resource>`, `agent.delegate`, `optout.record`. Channel-specific sending uses a resource: `message.send:whatsapp`, `message.send:sms`, `message.send:rcs`, `message.send:email`. A gateway records calls as `call.start` and `call.end`.

A granted scope **covers** a requested scope when:
- they are equal;
- the granted scope ends in `.*` and the requested scope starts with the part before `*`. So `booking.*` covers `booking.request`, `booking.request.urgent` and `booking.*`, but not `bookingx.request`;
- the granted scope has no `:<resource>` and the requested scope is the same scope with a resource. So `data.read` covers `data.read:patients`, and `message.send` covers `message.send:whatsapp`, but `data.read:patients` does not cover `data.read` or `data.read:billing`.

An envelope `action` is always a single scope, never a wildcard.

### 6.2 Rules
- `confirm` lists scopes that need an explicit "yes" from the counterparty in the same interaction before the action. The confirmation is recorded in the Receipt (§8).
- A grant MUST NOT exceed the agent's card `max_scopes`: every scope of the leaf grant MUST be covered by `max_scopes` (`exceeds_card_scopes`).
- Grants are revocable (§11).

**Delegation.** A **delegated** grant sets `parent` to the hash of the parent grant. A root grant has `parent` `null` or absent. For each delegated grant:
- the parent grant's scopes MUST cover `agent.delegate`. A grant without `agent.delegate` (or `agent.*`) cannot have a child (`delegation_not_allowed`). The child does not need `agent.delegate` itself unless it delegates further;
- its `iss` MUST be the parent's `sub` (`delegation_iss_mismatch`);
- its `scopes` MUST all be covered by the parent's scopes (`scope_widened`);
- every limit MUST be at least as strict as the parent's (§6.3, `limit_widened`);
- its `exp` MUST NOT be later than the parent's (`exp_widened`).

The agent that signs a delegated grant uses its own key. The verifier resolves that key from the agent's own Agent Card, as in §3.3 step 2.

Grant chains travel **leaf first**: the grant that authorises the action, then its parent, up to the root. Verifiers MUST walk the whole chain. The root grant's `iss` MUST be the card's principal or operator (`untrusted_root`), and the leaf's `sub` MUST be the card's `sub` (`sub_mismatch`). A chain that ends in a grant that still has a `parent` is incomplete (`chain_incomplete`). A `parent` that does not match the hash of the next grant breaks the chain (`chain_broken`).

**Effective grant.** The verifier acts on the effective grant of a chain:
- scopes: the leaf's scopes;
- limits: the leaf's limits, with every limit the leaf leaves out taken from the nearest ancestor that sets it;
- `confirm`: the union of the `confirm` lists of all grants in the chain;
- `exp`: the earliest `exp` in the chain.

### 6.3 Limits

| Limit | Meaning | Stricter means |
|---|---|---|
| `purposes` | allowed purpose codes | a subset |
| `channels` | allowed channel types | a subset |
| `hours` | `{tz, from, to}`: local time window | inside the parent's window, same `tz` |
| `countries` | ISO 3166-1 alpha-2 codes of the counterparty | a subset |
| `max_amount` | `{value, currency}` per action | same currency, lower or equal value |
| `max_contacts_per_day` | contacts per day, all counterparties | lower or equal |
| `max_contacts_per_person` | `{count, days}`: contacts to one person in any `days`-day window | `count` lower or equal and `days` greater or equal |
| `counterparties` | the only counterparties allowed | a subset |

General rules:
- A limit that is absent is unrestricted in a root grant, and inherited in a delegated grant.
- `null` means unrestricted. A delegated grant MUST NOT set a limit to `null` where its parent restricts it; verifiers MUST reject such a chain (`limit_widened`).
- A verifier that does not understand a limit cannot compare it. A delegated grant MUST copy such a limit unchanged, or leave it out. A different value is `limit_widened`.

**Hours.** `tz` is an IANA time zone. `from` and `to` are `"HH:MM"` in 24-hour form; `to` MAY be `"24:00"`. `from` is inclusive and `to` is exclusive. When `from` is later than `to`, the window wraps past midnight (`22:00`–`06:00`). `from` equal to `to` is invalid. A delegated grant MUST use the same `tz` as its parent, and every minute of its window MUST be inside the parent's window.

**Countries.** The verifier finds the counterparty's country from the E.164 calling code of a `tel` or `whatsapp` value, using the longest matching code. A code shared by several countries matches if any of them is allowed: `+1` matches `US` or `CA`, but North American area codes assigned to other countries (for example `+1 876`, Jamaica) map to those countries. A verifier that knows the country better (for example from carrier data) MAY use that instead. When the grant limits countries and the country of a `tel` or `whatsapp` counterparty cannot be found (for example because the number is hashed), the action MUST be denied (`country_not_allowed`). For other counterparty types the limit applies when the verifier knows the country. An `email` address has no country: the limit does not apply to it.

**Stateful limits.** `max_contacts_per_day` and `max_contacts_per_person` need a history of earlier contacts, which a receiver checking one request does not have. They are enforced by the party that holds that history: the sender's platform or its gateway MUST check them before each new contact, and a registry MAY check them for the intents registered with it. A stateless verifier does not check them, and a request is not rejected only because they could not be checked.
- A contact is one new Intent to a counterparty. More envelopes under the same intent do not count again. A call and a message are two contacts.
- For `max_contacts_per_person`, "one person" means one counterparty reference (same type and value, or the same hash). A platform SHOULD count a person's phone and WhatsApp number together when it knows they belong to the same person. An email address is a separate reference from a phone number.
- A new contact at time `now` is allowed when fewer than `count` earlier contacts to that person fall in the window from `now − days × 86400` (exclusive) to `now` (inclusive). `count` is an integer ≥ 0; `days` is an integer ≥ 1.

### 6.4 Human authentication (draft extension)

*This subsection comes from proposal AP-0004. It is a draft extension: the data model is fixed here so implementations agree, but the reference SDKs do not enforce it yet (§15). A verifier that does not evaluate `require_auth` MUST NOT treat an action as authenticated by a person.*

A grant MAY require that the person on the other side proved who they are before some scopes run:

```json
"limits": {
  "require_auth": {
    "scopes": ["booking.reschedule", "account.update"],
    "min_assurance": "high",
    "required_amr": ["passcode"],
    "max_age_seconds": 300
  }
}
```

| Field | Meaning | Stricter means |
|---|---|---|
| `scopes` | scopes this rule covers (§6.1 coverage). Absent: every scope of the grant. | covers more scopes |
| `min_assurance` | `low`, `medium` or `high` | a higher level |
| `required_amr` | methods that MUST all be among the verified methods | more methods |
| `max_age_seconds` | longest time between the check and the action, a positive integer | a smaller number |

A delegated grant MUST NOT weaken a parent's `require_auth`: the same or higher `min_assurance`, every parent `required_amr` kept, the same or smaller `max_age_seconds`, and no covered scope dropped. A verifier that does not understand `require_auth` copies it unchanged (§6.3).

**Methods (`amr`).** A set of distinct strings naming the methods that actually succeeded. Order does not matter.

| Value | Meaning |
|---|---|
| `passcode` | a secret PIN or passcode the person knows, checked against a salted memory-hard hash (such as Argon2id) |
| `otp` | a short-lived one-time code sent out of band (SMS, authenticator app, callback) |
| `voice` | a match of the caller's voice against an enrolled voiceprint. **Provisional**, see below. |

Unknown values are ignored when computing the level. An action is denied when a grant requires a method the verifier cannot check.

**Levels.** `high` > `medium` > `low`. A verifier MUST compute the level from `amr` itself and MUST NOT trust a claimed `assurance` string that the `amr` set does not justify.

| Level | Needs |
|---|---|
| `low` | one method |
| `medium` | `voice`, or one method plus a verified callback to the person's known number |
| `high` | two distinct methods, at least one of them not `voice`: `passcode` + `otp`, `voice` + `passcode`, `voice` + `otp` |

**Voice matching is provisional.** A replay weakness is open: in review, a recording of the person's voice, played back together with the spoken digits, passed the voice check. Until a liveness check that defeats this is specified and tested:
- `voice` alone MUST NOT be treated as `high` assurance;
- verifiers SHOULD NOT accept `voice` alone for any scope that moves money, changes account details or releases personal data;
- operators SHOULD pair `voice` with `passcode` or `otp`.

The receipt side and the privacy rules for keypad input are in §8.5 and §9.2.

## 7. Security: the Envelope

An Envelope binds one message or action to its sender, intent and grant, and protects it from tampering and replay (`typ: avow-env+jwt`).

```json
{
  "v": "avow/0.2",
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
- `body_hash` is the hash of the exact bytes of the message body or HTTP request body. Use an empty string when there is no body. A channel binding MAY define a canonical form instead (A2A in §9.5, email in §9.6).
- `exp` SHOULD be at most 300 seconds after `iat`. Exception: an email envelope expires with its intent, because email is read later (§9.6).
- The envelope's `iss` MUST equal the intent's `iss`, which MUST equal the card's `sub`. `intent` MUST be the hash of the intent, and `grant` the hash of the leaf grant.
- A receiver MUST reject a `jti` it has already seen from the same `iss` before the envelope's `exp` (replay protection, `replay`).
- A receiver SHOULD run the replay and duplicate-intent checks last, so that a request rejected for another reason does not use up its `jti` or `ref`.
- The full intent and grant JWS travel with the envelope or are fetched by hash; see the channel bindings in §9.

## 8. Accountability: the Receipt

A Receipt records what happened: one for each action that was attempted, allowed, denied or completed (`typ: avow-receipt+jwt`). The party that acted signs it. The other party MAY countersign by issuing its own receipt that references it.

```json
{
  "v": "avow/0.2",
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
- Receipts in one `log` form a **hash chain**. The first receipt in a log has `seq: 1` and no `prev`. Every later receipt has `seq` one higher than the previous one, and `prev` equal to the hash of the previous receipt. A missing or changed receipt breaks the chain and can be detected.
- A verifier MAY check a run of consecutive receipts that starts in the middle of a log. It then trusts the first receipt of the run as given and checks the links from there.
- Operators SHOULD periodically publish the latest receipt hash of each log (the "log head") to a registry. A log head MUST be signed by the log owner (`log` = `iss`). This proves the history was not rewritten afterwards. A Merkle transparency log as in RFC 6962 is planned for a later version.
- Evidence such as recordings, transcripts and message texts is referenced **by hash only**. The content stays with the operator under its retention rules.

### 8.1 Denied receipts

A refusal is a record too, not only a response. When a receiver or gateway refuses an action, it SHOULD sign a receipt with `outcome: "denied"`:
- `envelope`, `intent` and `grant` are the hashes of the objects it actually received and checked (leave out those it did not receive);
- `detail.code` SHOULD carry the stable reason code, for example `scope_denied` or `outside_hours`. `detail.reason` MAY add a short human-readable explanation. This is the same pair (`code`, `reason`) that SDK check results use. The same rule applies to `failed` receipts a sender or gateway writes itself, for example `detail.code: "no_result"` when no result was reported;
- it MUST NOT include message content beyond what the referenced hashes already commit to.

When the sender was authenticated (card, intent and envelope signatures verified) and a later check failed, the receiver SHOULD sign a denied receipt. When the sender was not authenticated (malformed objects, bad signatures, no Avow objects), the receiver MAY sign one, but SHOULD rate-limit doing so, for example per sending domain or IP. Otherwise anyone could make it sign, and grow its log, without limit. It MAY keep only an unsigned local log entry instead.

### 8.2 Witnessed receipts

A receipt signed by a gateway (§4.2) about another agent adds `subject`:

```json
{
  "v": "avow/0.2",
  "iss": "avow:voiceops.example:machine:voice-gateway-1",
  "log": "avow:voiceops.example:machine:voice-gateway-1",
  "seq": 912, "prev": "sha256:…",
  "subject": "avow:voiceops.example:agent:mira",
  "intent": "sha256:…", "grant": "sha256:…",
  "action": "message.send:whatsapp", "outcome": "done",
  "evidence": [ { "type": "message", "hash": "sha256:…" } ],
  "display": "Seen by the gateway: Mira sent the appointment details on WhatsApp."
}
```

Rules:
- `subject` is the Avow ID of the agent or machine the receipt is about, and MUST differ from `iss`. When present, the receipt is **witnessed**: it proves the gateway saw the action, not that the subject signed it.
- The chain is the gateway's own log: `log` MUST equal `iss` (`log_mismatch`).
- A witnessed receipt covers only what passed through the gateway. Its `display` SHOULD say that the gateway saw it.

**Verification order:**
1. Verify the gateway card and the subject card with the **domain keys** of their issuers. Never use keys from a card that has not been verified.
2. Verify the receipt. The gateway's key comes from its verified card's `keys`, or from its domain.
3. `subject` is present (`invalid_payload`); `iss` equals the gateway card's `sub` (`issuer_mismatch`); `log` equals `iss` (`log_mismatch`).
4. The gateway card has `gateway` (`not_a_gateway`).
5. The subject card's `sub` equals `subject` (`sub_mismatch`), and the subject card names this gateway in `custody` or `gateways` (`not_a_gateway`).
6. A gateway with `mode: "sip"` only sees the call, so it may witness only `call.start` and `call.end`. Any other action is rejected (`not_seen_by_gateway`).

A valid witnessed receipt is always labelled **Wrapped**, never Verified.

### 8.3 Streaming and long tasks

Ask of each update: would someone later need to prove that this specific update was sent? If yes, it gets a receipt. If no, it does not.
- An intermediate update that **states a result someone can act on** (a hold placed, a step completed, a file delivered) is an action done at that point. It MUST carry its own receipt, at its own `seq`.
- The final receipt is the next link in the chain. It does not replace the earlier ones.
- A pure progress update ("working", a percentage, a heartbeat) SHOULD NOT carry a receipt, so the chain does not fill with liveness noise.

### 8.4 What a receipt proves

A receipt proves who recorded it, what it references, and that it was not changed after it was signed, as part of an unbroken chain. It does **not** prove that the decision or the result was correct. That is checked separately, by checking the referenced grant, intent and envelope (and any `evidence` hashes) against the rules. This is why denied receipts carry those hashes. Accepting a result stays the receiver's decision.

### 8.5 Authentication evidence (draft extension)

*Part of the §6.4 draft extension.* When an action involved a check of the person (passed or failed), the receipt records it in `detail`, never the secret itself:

```json
"detail": { "amr": ["voice", "passcode"], "assurance": "high", "auth_ref": "vp_…", "auth_at": 1798540000 }
```

- `amr` and `assurance`: present when the check passed (§6.4).
- `auth_ref`: an opaque, unguessable, single-use identifier of the check. It MUST NOT contain a phone number, name or counter.
- `auth_at`: when the check passed (Unix seconds).

A verifier of an action under `require_auth` checks: every `required_amr` method is in `amr`; the level recomputed from `amr` meets `min_assurance`; `0 ≤ iat − auth_at ≤ max_age_seconds` (with the usual clock skew), using the receipt's `iat` when auditing past receipts; and `auth_ref` was not already used for another `done` action. Revocation and Stop are checked again right before the action runs.

When the check is missing or fails, the action MUST NOT run, and the receipt is `denied` with one of `auth_required`, `auth_insufficient`, `auth_expired`, `auth_replay`, `auth_failed`, `auth_locked`. Implementations SHOULD lock out after a few failed attempts (for example 3 to 5) for a cooling-off time. Receipts MUST NOT contain entered digits, codes, audio, voiceprints or hints about how close a guess was.

## 9. Channel bindings

### 9.1 HTTP APIs (machine ↔ machine, machine → agent, agent → API)
- Send the Envelope in the header `Avow-Envelope: <jws>`. Send the Intent and Grant in `Avow-Intent: <jws>` and `Avow-Grant: <jws>` (for a delegated grant chain, list the JWSs separated by commas, leaf first), or put their hashes in the envelope if the receiver has them cached.
- The receiver verifies all objects, checks that the envelope's `body_hash` matches the body, checks the scope (`action`) and limits, and then checks replay and duplicates.
- The receiver MAY return its own Receipt in `Avow-Receipt`.
- This MAY be combined with HTTP Message Signatures (RFC 9421), using the same key.
- A proxy gateway (§4.2, `mode: "proxy"`) MAY do all of this for an agent that sends plain requests: it checks the agent's grant, signs the intent and envelope with the key it holds, forwards the request with these headers, and writes a witnessed receipt.

A receiver answers with these status codes:

| Status | When |
|---|---|
| `401` | The request cannot be trusted: a missing header; a malformed object; an unknown key or bad signature; an unsupported `v`; an expired object or `iat` in the future; objects or a body that do not belong together; a replayed envelope; a broken or incomplete grant chain. |
| `403` | The request is authentic but not permitted: a revoked object; a delegation that breaks §6.2 (including a missing `agent.delegate`); a root that is not the principal or operator; a grant beyond the card; a scope, purpose, channel, hours, country, counterparty or amount that is not allowed. |
| `409` | A different intent already used this `iss` + `ref` (§5.1). |

### 9.2 Voice calls (agent → human)
- At the start of the call, the agent MUST say that it is an AI and who it works for (the card's `ai`, `name` and `principal`).
- The agent publishes the Intent to a registry and gets a short **verify code** of 6 digits. It may say: *"You can check this call at avowprotocol.dev with code 482 913."* A person checks the code at `https://<registry>/v/<code>`.
- When SIP signalling is available, the platform SHOULD add `Avow-Intent: <hash>` to the INVITE. It MAY also carry a VVP or STIR/SHAKEN identity for the network layer; Avow covers the application layer above it.
- A receipt is written for every action promised or done during the call, for example "message sent" or "callback booked". A gateway records the call itself as `call.start` (when the call is allowed or denied) and `call.end` (with hashes of the transcript and recording as `evidence`).
- A `sip` gateway that cannot change the platform plays a short announcement with the AI disclosure and the code before bridging the audio. It can witness only `call.start` and `call.end` (§8.2).
- **Keypad input.** PINs, passcodes, one-time codes and card numbers entered on the keypad (DTMF) SHOULD bypass the language model completely. They MUST NOT appear in prompts, conversation logs or transcripts. Raw audio and voiceprints MUST NOT be put in any Avow object.

### 9.3 Messaging: WhatsApp, SMS, RCS (agent → human)
- Every business-initiated message SHOULD include a **verify line** with the code's link, for example *"Check this message is genuine: https://avowprotocol.dev/v/482913"*. Where a provider only allows pre-approved templates (such as WhatsApp), the link MUST be a template variable, filled per message: a link fixed in the template text cannot carry the code.
- The message body hash, used as `evidence` in the receipt, is the hash (§3.3) of the **canonical text**: UTF-8, line ends turned into `\n` (CRLF and CR become LF), and white space at the end removed. The text itself is not stored in any Avow object.
- The receipt action is `message.send:<channel>` (`sms`, `whatsapp`, `rcs`), outcome `done` when sent or delivered and `failed` otherwise. A sender that never learns the result SHOULD record `failed` once the intent expires.
- **Opt-outs.** Opt-out words MUST be honoured at once. A reply opts out when the **whole** reply, ignoring case, surrounding spaces and punctuation, is one of `STOP`, `STOPALL`, `STOP ALL`, `UNSUBSCRIBE`, `CANCEL`, `END`, `QUIT`, `OPTOUT`, `OPT OUT`, `OPT-OUT`, `REVOKE`, or an operator-configured word for the reply's language. English words always count. Local words SHOULD be reviewed by native speakers before use. A reply that only contains such a word inside a longer sentence is not an opt-out by this rule.
- An opt-out is recorded as a receipt with action `optout.record` and only a salted hash of the number or address. It covers **every channel** of that agent (or of every agent of the operator, when the person asks for that) for the same identifier: a STOP by WhatsApp also stops calls to that number. An email address and a phone number are different identifiers.

### 9.4 Human → agent
- A person (or their app or wallet) can issue a Grant to an agent, for example "my bank's agent may move up to £500 this week". The grant is signed with a key the person controls: a passkey or FIDO credential, or a key held by a wallet app.
- A person can check any Avow object on a registry's verify page without an account.

### 9.5 Agent ↔ agent

**A2A 1.0.** The binding is folded in here from proposal AP-0003, because it is short and implemented in both SDKs. AP-0003 keeps the reasons and open questions.

- **Extension URI:** `https://avowprotocol.dev/ext/a2a/v1`. A breaking change gets a new URI.
- **A2A agent card:** add one entry to `capabilities.extensions` with that `uri`, `required: false`, and `params` = `{"id": "<Avow ID>", "card": "<URL of the Avow Card JWS>", "card_hash": "sha256:…"}` (`card_hash` optional). A client MUST verify the fetched Avow card with the domain keys of the domain in `id`, check that its `sub` equals `id`, and refuse a card whose hash differs from `card_hash` when it is given.
- **Request:** list the URI in the message's `extensions`, and put `{"envelope", "intent", "grants" (leaf first), "card"?}` in `metadata` under the URI. The sender SHOULD also send the `A2A-Extensions` HTTP header with the URI.
- **Body hash:** the hash of the canonical JSON (RFC 8785, as in §4.1) of `{"messageId": …, "parts": […]}`. Other fields are left out, because servers may fill or rename them.
- **Receipt:** in the reply's `metadata` under the URI as `{"receipt": "<jws>"}`; on a reply message also list the URI in `extensions`. Streaming updates follow §8.3.
- **Refusal:** an A2A error whose `data` carries `{"code", "reason", "receipt"?}` under the URI, with a denied receipt as in §8.1.
- Readers SHOULD also accept the 0.2 location (`metadata.avow`) during 0.3.

**MCP.** An MCP client sends `_meta.avow` with the envelope on `tools/call`. An MCP server publishes its own card and returns receipts in `_meta.avow.receipt`. A proxy gateway MAY sit between client and server (`/mcp/…`) and do this for a client that does not sign.

**Tool descriptions on MCP.** An MCP server that has a card listing its tools (§4.1) SHOULD add `_meta.avow.card` to its `tools/list` result. The value is the card's URL or the card JWS.

```json
{ "jsonrpc": "2.0", "id": 3, "result": {
    "tools": [ { "name": "crm_lookup", "description": "…", "inputSchema": { "type": "object" } } ],
    "_meta": { "avow": { "card": "https://voiceops.example/.well-known/avow/agents/crm-tools.jwt" } } } }
```

The client:
1. verifies the card with the operator's domain keys (§3.3). A client MAY instead use a card it already trusts, such as its own operator's card listing the tools it uses;
2. checks every tool in `tools` as in §4.1, using the URL of the server it connected to as the server;
3. checks again after every `notifications/tools/list_changed`.

**Skills on A2A.** A card linked from an A2A agent card MAY list the A2A skills in `tools`. Use the skill `id` as `name`, the skill `description` as `description`, and `{}` as `inputSchema`. Set `server` to the A2A agent's URL. A client checks the skills of a fetched A2A agent card the same way.

### 9.6 Email (agent → human)

- The email SHOULD contain the verify line (§9.3) in its text.
- The sender adds these headers:

| Header | Value |
|---|---|
| `Avow-Intent` | the Intent JWS |
| `Avow-Grant` | the Grant JWS, or the chain separated by commas, leaf first |
| `Avow-Envelope` | an Envelope with `action: "message.send:email"`, `to` = the recipient's `email` reference, and `body_hash` = the hash of the canonical text (§9.3) of the plain-text part |
| `Avow-Verify` | the verify link |

- The envelope's `exp` equals the intent's `exp`, not 300 seconds, because email is read later. Replay rules (§7) still apply to the envelope's `jti`.
- The verify line changes the text, so the envelope is signed after the code is known. A sender MAY sign it again with a new body until the message is sent.
- JWS values are often longer than 998 characters. Senders fold them (CRLF + space) as RFC 5322 allows. Receivers remove all white space from the value before verifying.
- A receiver checks the headers as in §9.1, with the canonical plain-text body.
- This does not replace DKIM. DKIM proves the domain sent the mail; Avow proves which agent sent it and under which permission.
- An unsubscribe (a `List-Unsubscribe` click or a reply that is a stop word) is an opt-out for that address (§9.3).

## 10. Mapping to other standards

| Standard | How Avow relates |
|---|---|
| A2A, MCP | Transport for agent ↔ agent and agent ↔ tool; Avow objects ride in their extension or metadata fields (§9.5). Avow cards can sign MCP tool descriptions and A2A skills (§4.1). |
| AP2 mandates, FIDO agentic authentication, Visa Trusted Agent Protocol | Payment-specific intent and authorisation. An Avow Grant with `payment.*` scopes SHOULD reference the mandate (`limits.mandate_ref`) instead of duplicating it. |
| IETF agent-identity drafts (AgentID, AIP, ATTP) | Similar identity tokens. Avow cards and grants are JWS and can be converted to them; profiles are planned once those drafts settle. |
| GSMA Open Verifiable Calling, VVP, STIR/SHAKEN | Network-level caller identity. Avow adds who the AI is, why it calls and what it may do, at the application level. |
| DKIM, DMARC | Domain-level email authentication. Avow headers (§9.6) add the agent, intent and permission. |
| OpenID Connect `amr` (RFC 8176) | The idea behind `amr` in §6.4. Avow's values and levels are its own for now (§16). |
| W3C Verifiable Credentials and DIDs | Avow IDs can be mapped to `did:web:<domain>`; cards can be issued as VCs in a later profile. |
| OpenID Connect, OAuth 2.x | Same well-known JWKS pattern; an OAuth access token can be referenced from `limits.oauth` for API access. |
| RFC 8785 (JCS) | The canonical JSON used for tool description hashes (§4.1) and A2A body hashes (§9.5). |

## 11. Revocation and status

- An issuer revokes a card, grant or intent by publishing its `jti` in its status list at `https://<domain>/.well-known/avow/revoked.json` (§3.5). A registry SHOULD mirror the list. A registry that mirrors it pulls it from the domain itself: publishing it there is the proof of authority.
- Verifiers SHOULD check the status of cards and grants at least every 10 minutes for live traffic.
- A revoked object is rejected with `revoked` (HTTP 403).
- An operator MAY also **stop** an agent at its gateway or platform at once. A stopped agent's actions are denied (`stopped`). An app or registry that knows an agent is stopped shows it as Reported (§11.1).

### 11.1 Labels

Apps, verify pages and registries show one of four labels for any agent, number, sender, domain or tool server:

| Label | When | What a person should do |
|---|---|---|
| **Verified** | a valid card, the agent holds its own key, nothing revoked | go ahead, within the purpose shown |
| **Wrapped by <operator>** | a valid card with `custody` (§4.2), or a valid witnessed receipt (§8.2) | go ahead, within the purpose shown |
| **Unverified** | no Avow proof found. This is not an accusation, only "nothing can be checked". | be careful: share no codes, money or private data |
| **Reported** (or revoked) | revoked, stopped by its operator, or enough reports under the registry's policy | stop |

- Reported (revoked, stopped, reported) wins over the other three. Then: no card means Unverified; a card with `custody` means Wrapped; otherwise Verified.
- An agent whose card has `custody` MUST NOT be shown as plain Verified. The label names the operator of the gateway.
- How many reports are "enough" is registry policy, not protocol. One report alone SHOULD NOT change the label.
- Apps MAY translate the labels, but MUST keep their meaning. "Unverified" MUST NOT be worded as an accusation.

### 11.2 Status lookup (registry API)

*This subsection describes how a registry offers the public trust record. The question and answer format below is RECOMMENDED for interoperable apps (browser extensions, phone apps, email add-ons). Everything else about a registry (storage, report policy, rate limits) is registry behaviour and informative.*

`POST /api/v1/status` with a JSON body, or `GET /api/v1/status?<type>=<value>`, asks about exactly one of:

| Key | Value | Matched against |
|---|---|---|
| `number` | a phone number with country code (`+`, `00` and spaces allowed) | numbers in card `channels` |
| `sender` | a phone number, or an alphanumeric sender ID of 2 to 15 characters (a 2-letter route prefix such as `VM-` is ignored) | numbers and `sender_ids` in card `channels` |
| `domain` | a host name, or a URL whose host is used | the operator domain, endpoints and tool servers |
| `url` | an `http` or `https` URL, compared by origin | endpoints and tool servers |
| `id` | an Avow ID | the card with that `sub` |

The answer to a well-formed question is always `200`, even when nothing is known:

```json
{ "query": "number", "status": "wrapped", "title": "Wrapped",
  "meaning": "This agent is covered by an Avow Gateway run by a named company, which signs and records for it.",
  "advice": "Go ahead, within the purpose shown.",
  "wrapped_by": { "gateway": "avow:voiceops.example:machine:voice-gateway-1", "operator": "VoiceOps" },
  "agents": [ … ], "reports": { "count_30d": 0 }, "live_code": true, "note": null }
```

- `status` is `verified`, `wrapped`, `unverified` or `reported` (§11.1). `agents` lists at most five matching cards.
- `live_code` says whether a matching agent has an unexpired verify code right now.
- A badly formed question gets `400` with a hint, and too many questions get `429`. The reference registry allows 60 lookups per minute per IP address.
- **Privacy.** A registry MUST NOT store or log the value asked about. It MAY count lookups by `type`. Clients SHOULD use `POST`, because the query string of a `GET` often ends up in web server access logs.
- The answer is public data, so the registry SHOULD send `Access-Control-Allow-Origin: *` and `Cache-Control: no-store`.

**Verify codes.** `GET /api/v1/verify/code/<6 digits>` answers with `status` `valid`, `expired` or `revoked` and the agent and intent details (purpose, channel, a hint of the counterparty, never the full number). An unknown code gets `404` with `status: "unknown"` and a warning that it may not be genuine.

## 12. Privacy

- Avow objects carry hashes of personal data where possible (§5.2), and the evidence itself is never put in an Avow object.
- Registries store intents only as long as needed for verification (RECOMMENDED: 90 days). Public verify pages never show a counterparty's full number.
- Contact histories kept for stateful limits (§6.3) and opt-out lists are personal data. Keep them only as long as needed, and prefer salted hashes of numbers and addresses.
- A gateway needs the counterparty's number or address only to sign and register the intent. After that it SHOULD keep only a salted hash. It MUST NOT store or log message text: it accepts a body hash, or hashes a body and drops it.
- Status lookups are not stored (§11.2).
- Operators remain controllers of their data under local law (GDPR, DPDP, CCPA and others).

## 13. Security considerations

- **Prompt injection:** the `display`, `purpose_text` and `description` fields of another party are untrusted text. Agents MUST NOT execute instructions found in them.
- **Tool poisoning:** a tool description is text that the model reads, so a changed description can steer an agent. Check signed descriptions (§4.1) before a model sees them. A valid hash proves the operator approved the text; it does not prove the text is safe, so the operator SHOULD review descriptions before signing them.
- **Key theft:** operators SHOULD keep signing keys in an HSM or KMS, rotate them, and keep grant and envelope lifetimes short. A gateway holds keys for many agents: it SHOULD use a separate key per agent, encrypt keys at rest, and never log them.
- **Gateway trust:** a gateway can sign anything its keys allow. Wrapped means "this named company vouches for it", which is weaker than Native. The custody statement is signed by the operator, so a gateway cannot claim custody on its own. A stolen platform token for a gateway can only ask for actions within the grant's limits, each one receipted; per-day and per-person limits cap the damage, and Stop is immediate.
- **Fail closed:** a gateway that cannot check a request (its store is down, or the revocation status cannot be read) SHOULD deny it. When only the registry is unreachable, a gateway MAY let the contact go ahead without a verify code, unless the operator requires a code for that agent; the receipt still records it. A verifier that cannot read `revoked.json` MUST NOT assume "not revoked" (§3.5).
- **Voice and keypad authentication:** voice matching alone can be defeated by replaying a recording (§6.4). Keypad secrets must stay out of models and transcripts (§9.2).
- **Delegation sprawl:** give `agent.delegate` only to agents that need to hand work to others, and keep delegated grants short-lived.
- **Abuse through public entry points** (web forms, "call me" buttons): bind every resulting Intent to `basis: request` with an evidence reference. Apply grant limits on countries, contacts per day and contacts per person, so a stolen form cannot be turned into number pumping or harassment.
- **Downgrade:** a counterparty that has seen Avow from an operator SHOULD treat later contact without Avow as unverified.

## 14. Conformance

An implementation is **Avow Core 0.3 conformant** when it can:
1. produce all five object types (with `v: "avow/0.2"`), and verify 0.1 and 0.2 objects;
2. walk delegated grant chains, including the `agent.delegate` rule and the limit comparison of §6.3;
3. reject replayed envelopes and duplicate intents;
4. keep a verifiable receipt chain;
5. compute tool description hashes and check them against a card (§4.1);
6. validate the card fields of §4.2 and verify witnessed receipts as in §8.2, and compute the labels of §11.1.

The test vectors in `conformance/vectors/` are normative, except where marked:

| File | Covers | Status |
|---|---|---|
| `verify.json` | single objects: signature, header, time and payload checks (§3.3–§8) | normative |
| `grant-chains.json` | delegation chains (§6.2) | normative |
| `check-action.json` | a receiver checking envelope, intent, grants and card (§7, §9.1) | normative |
| `receipt-chains.json` | receipt hash chains (§8) | normative |
| `hash.json` | the `sha256:<base64url>` hash (§3.3) | normative |
| `tools.json` | canonical JSON, tool description hashes and tool checks (§4.1) | normative |
| `limits.json` | limit comparison and the per-person contact limit (§6.3) | normative |
| `witnessed-receipts.json` | witnessed receipts and the gateway and custody checks of §8.2 | normative from 0.3 |
| `actions.json` | AP-0001 action scopes | informative (proposal) |

Labels (§11.1) are covered by `labels` in `witnessed-receipts.json`. There are no vectors yet for: denied and streaming receipts (§8.1, §8.3), the A2A body hash (§9.5; covered by SDK tests only), the canonical message text and email headers (§9.3, §9.6), stop words (§9.3), and human authentication (§6.4, §8.5). Implementations SHOULD follow the text until they exist.

## 15. Implementation status (informative)

| Part | Status (31 December 2026) |
|---|---|
| TypeScript SDK `@avowprotocol/sdk` 0.4.0 | §3–§9.1, §4.1, §4.2, §8.2, §11.1 labels, A2A binding (§9.5) |
| Python SDK `avowprotocol` 0.7.0 | same as TypeScript, tested against the same vectors; integrations for LangChain, OpenAI Agents SDK and browser-use |
| CLI 0.3.1, MCP package 0.2.1 | sign and verify from the command line; MCP tool checks (§4.1, §9.5) |
| Registry 0.2.0 (avowprotocol.dev) | cards L0/L1, verify codes, revocation mirror, log heads, reports, status lookup (§11.2), Wrapped labels |
| Avow Gateway 0.1.0, hook mode | voice calls (§9.2), witnessed receipts, opt-outs, Stop, per-day and per-person limits |
| Avow Gateway 0.1.0, proxy mode | HTTP APIs and MCP servers (§9.1, §9.5) |
| Avow Gateway 0.1.0, messages | SMS, WhatsApp, RCS, email (§9.3, §9.6) |
| Gateway SIP mode | designed, not built |
| Human authentication (§6.4, §8.5) | specified as a draft extension; not enforced by the SDKs; voice method provisional |
| AP-0001 action scopes | Python `avow.guard`; still a proposal |
| Merkle transparency log | not built |

## 16. Open questions for 1.0

1. **Version string.** 0.3 objects keep `v: "avow/0.2"` because nothing breaks. Should 1.0 move to `avow/1.0` and keep accepting `avow/0.2`?
2. **Registry level for gateway cards.** Require L1 for every gateway card?
3. **Human authentication.** Keep `amr`, `assurance`, `auth_ref`, `auth_at` in `detail`, or make them top-level receipt fields? Use `low` / `medium` / `high`, or NIST-style `aal1`–`aal3`? Can one `auth_ref` cover several actions in one call? Should keypad isolation (§9.2) be a MUST for telephony profiles? Which liveness check makes `voice` acceptable?
4. **Naming.** "Assurance" now means both operator vetting (L0–L3, §4) and authentication strength (§6.4). Rename one?
5. **Local stop words.** Which words count for Tamil, Hindi and other languages? Only native-speaker-reviewed lists should become part of the spec.
6. **Inbound messages.** A person who writes first is not covered yet, except opt-out replies.
7. **A2A.** Make `card_hash` required? Which A2A error code should a trust refusal use? Propose the binding to the A2A extensions list once two independent implementations exist?
8. **Status lookup.** Should the question and answer format of §11.2 become normative, so any registry can serve the same apps?
9. **Transparency log.** When to replace published log heads with a Merkle log (RFC 6962)?
