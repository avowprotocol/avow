# AP-0002: Gateways, key custody and witnessed receipts

- **Status:** Draft (not normative). Open for comment for at least 14 days once posted as an Avow Proposal issue (GOVERNANCE.md).
- **Folded into:** [Avow Core 0.3](../avow-core-0.3.md) §4.2, §8.2 and §11.1 (draft). This proposal keeps the reasons and open questions.
- **Targets:** Avow Core 0.3
- **Compatibility:** additive. Adds optional fields to the Agent Card and the Receipt. Verifiers that ignore them still verify every signature correctly; they only lose the "Wrapped" label.
- **Design:** [docs/gateway/voice-gateway-design.md](../../docs/gateway/voice-gateway-design.md)

## Problem

Many agents will never sign Avow objects themselves. A gateway run by the operator or its platform (call platform, API proxy, messaging provider) can do it for them. Today the spec has no way to say:

1. that an agent's key is held by a gateway, not by the agent's own software;
2. that a receipt was written by a gateway that **saw** the action, about an agent that did not sign it.

Without this, a gateway-signed object looks exactly like a Native one, and people would trust it more than they should.

## Proposal

### 1. Gateway card

A gateway is an Avow `machine`. Its Agent Card (§4) adds:

```json
{ "gateway": { "channels": ["voice"], "mode": "hook" } }
```

- `channels`: the channels it covers (`voice`, `whatsapp`, `sms`, `email`, `http`, `mcp`).
- `mode`: `hook` (the platform reports each step to the gateway, including tool actions) or `sip` / `proxy` (the gateway sits in the traffic and sees only what passes through it).
- `gateway` is only allowed on a card of kind `machine`. `channels` lists 1 to 6 distinct values from the list above.

### 2. Key custody

An agent whose signing key is held by a gateway adds to its card:

```json
{ "custody": { "gateway": "avow:connect.sharyx.ai:machine:voice-gateway-che1" } }
```

- The card is still signed by the operator, so the operator states this itself.
- Verifiers and verify pages MUST show such an agent as **Wrapped by <gateway's operator name>**, not as Verified.
- An agent that later holds its own key removes `custody` in a new card.

### 3. Witnessed receipts

Until Core 0.3, these fields travel in `avow/0.2` objects: they are additive, so older verifiers still check the signature and chain.

A receipt signed by a gateway about another party adds `subject`:

```json
{
  "v": "avow/0.2",
  "iss": "avow:connect.sharyx.ai:machine:voice-gateway-che1",
  "log": "avow:connect.sharyx.ai:machine:voice-gateway-che1",
  "seq": 912, "prev": "sha256:…",
  "subject": "avow:connect.sharyx.ai:agent:greenleaf-priya",
  "intent": "sha256:…",
  "grant": "sha256:…",
  "action": "message.send:whatsapp",
  "outcome": "done",
  "confirmed_by": { "type": "tel", "hash": "sha256:…" },
  "display": "The gateway saw Priya send the appointment details on WhatsApp."
}
```

Rules:
- `subject` is the Avow ID of the agent or machine the receipt is about. When present, the receipt is **witnessed**: it proves the gateway saw the action, not that the subject signed it.
- `iss` MUST be a card with `gateway` (§1), and `subject`'s card MUST name that gateway in `custody`, or list it in a new card field `gateways` (an agent that holds its own key but also routes through a gateway). Otherwise the receipt is rejected (`not_a_gateway`).
- Hash chains work as in §8; the chain is the gateway's log.
- A witnessed receipt covers only what passed through the gateway. Its `display` SHOULD say "seen by the gateway".
- The chain is the gateway's log, so `log` MUST equal `iss` (`log_mismatch` otherwise), and `subject` MUST differ from `iss`.
- A gateway with `mode: "sip"` only sees the call itself, so it may witness only `call.start` and `call.end`. Any other action is rejected (`not_seen_by_gateway`).
- `gateways` holds 1 to 16 distinct gateway IDs (kind `machine`), and `custody.gateway` is one gateway ID (kind `machine`). Neither may name the card itself.

### 3a. Verification order

1. Verify the gateway card and the subject card with the **domain keys** of their issuers. Never use keys from a card that has not been verified.
2. Verify the receipt. The gateway's key comes from its verified card's `keys`, or from its domain.
3. `subject` present (`invalid_payload`); `iss` = gateway card `sub` (`issuer_mismatch`); `log` = `iss` (`log_mismatch`).
4. Gateway card has `gateway` (`not_a_gateway`).
5. Subject card `sub` = `subject` (`sub_mismatch`), and it names the gateway in `custody` or `gateways` (`not_a_gateway`).
6. `sip` gateways: only `call.start` / `call.end` (`not_seen_by_gateway`).

The result is always labelled **Wrapped**, never Verified.

### 4. Labels

| Signer of the Intent | Card | Label |
|---|---|---|
| agent key held by the agent | no `custody` | **Verified** |
| agent key held by a gateway | `custody.gateway` | **Wrapped by <operator of the gateway>** |
| nothing found | — | **Unverified** (roadmap Phase 2) |

## Public status labels

Registries and apps show one of four labels for any agent, number, domain or tool server (roadmap Phase 2):

| Label | When | What a person should do |
|---|---|---|
| **Verified** | a valid card, the agent holds its own key, not revoked | go ahead, within the purpose shown |
| **Wrapped** | a valid card with `custody` (or a witnessed receipt) | go ahead, within the purpose shown |
| **Unverified** | no Avow proof found. This is not an accusation, only "nothing can be checked". | be careful: share no codes, money or private data |
| **Reported / Revoked** | revoked, stopped by its operator, or enough reports under the registry's policy | stop |

Revoked, stopped and reported win over the other three. How many reports are "enough" is registry policy, not protocol: one report alone should not change the label.

## Reference implementation

In `@avowprotocol/sdk` (TypeScript) and `avowprotocol` (Python, snake_case names). Both produce byte-identical receipts for the same input, and test each other.

| Function | Job |
|---|---|
| `createWitnessedReceipt(payload, gatewaySigner, prev?)` | Signs a receipt with `subject`, in the gateway's own log. |
| `verifyWitnessedReceipt(jws, {resolveKey, gatewayCard, subjectCard, now?, isRevoked?})` | The checks in §3a. Returns `{ok: true, label: "wrapped", gateway, gatewayOperator, subject, receipt}` or `{ok: false, code, reason}`. |
| `trustLabel(card)` | `{label: "verified"}` or `{label: "wrapped", gateway}` (§4). |
| `statusLabel({card, revoked, stopped, reported})` and `STATUS_TEXT` | The four public labels and their plain wording. |
| Card validation | `gateway`, `custody` and `gateways` as in §1–§3. |

Test vectors: `conformance/vectors/witnessed-receipts.json` (draft, not normative).

## Open questions

1. ~~Should `mode: sip` gateways be allowed to write receipts for actions other than `call.start` / `call.end`?~~ **Proposed resolution (as implemented): no.** They cannot see them; such receipts fail with `not_seen_by_gateway`.
2. Should a registry require L1 (domain-verified) for gateway cards? (Proposed: yes.)
3. ~~Field names: `subject` vs `about`.~~ **Proposed resolution (as implemented): `subject`**, because `sub` already means "the agent" in cards and grants.
