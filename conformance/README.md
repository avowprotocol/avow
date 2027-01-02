# Avow Core 0.3 conformance vectors

These test vectors are **normative** (spec §14). An implementation is Avow Core 0.3 conformant when it produces the expected result for every vector here, and can also produce objects that this suite's reference implementation accepts.

All files are plain JSON, so any language can use them.

```
conformance/
  keys/                    TEST ONLY keys (see keys/README.md)
    jwks/<domain>.json     what https://<domain>/.well-known/avow/jwks.json serves
  vectors/
    verify.json            single objects: signature, header, time and payload checks (§3.3-§8)
    grant-chains.json      delegation chains (§6.2)
    check-action.json      a receiver checking envelope + intent + grants + card (§7, §9.1)
    receipt-chains.json    receipt hash chains (§8)
    hash.json              the sha256:<base64url> hash (§3.3)
    tools.json             canonical JSON, tool description hashes and tool checks (§4.1)
    limits.json            limit comparison for delegation, and the per-person contact limit (§6.3)
    actions.json           action scope matching and deny rules (AP-0001)
    voice-passkey.json     Voice Passkey assurance levels, signed receipts and failure cases (AP-0004)
    witnessed-receipts.json  gateways, witnessed receipts and labels (Core 0.3 §4.2, §8.2, §11.1)
    banking.json           transaction-bound approvals and maker-checker rules (AP-0005, draft, not normative)
  tools/generate.mjs       regenerates the vectors with the reference SDK
```

## Common rules

Every vector file has:

- `now`: the Unix time to verify at. Some vectors and steps override it with their own `now`. Never use the wall clock.
- `avow` and `accepts`: the version the vectors are written in (`avow/0.2`) and the versions a verifier must accept (`avow/0.1`, `avow/0.2`). Some vectors are 0.1 objects on purpose.
- `cards`: Agent Card JWSs. Agent keys are published only in their cards.
- `vectors`: the test cases. Each has an `id`, a `description` and an `expect`.

**Key resolution.** To find the key for a JWS header's `iss` and `kid`:

1. Verify every card in `cards` with its operator's keys (step 2). If `iss` equals a card's `sub`, use the key with that `kid` from the card's `keys`.
2. Otherwise use `keys/jwks/<domain>.json`, where `<domain>` is the domain part of `iss` (`avow:<domain>:<kind>:<name>`).
3. If no key has that `kid`, the result is `unknown_key`.

**Expected results.** Valid cases expect `valid: true` or `ok: true`. Invalid cases give an `error` code. An implementation MUST reject exactly the invalid cases. It SHOULD report the same error code. The codes are listed below.

## verify.json

Each vector has `jws` and, optionally, `expect_typ`: the verifier was asked for that `typ`. Verify in the order of §3.3, then check the payload against the rules for its type. Expect `{ "valid": true }` or `{ "valid": false, "error": "<code>" }`.

## grant-chains.json

Each vector has `chain` (grant JWSs, **leaf first**) and `card` (the Agent Card of the leaf grant's `sub`). Verify `card`, then the chain:

1. Verify every grant (`typ` `avow-grant+jwt`).
2. For each delegated grant (with a `parent`): the next grant in the chain must hash to `parent`. Its `iss` must equal the parent's `sub`. The parent's scopes must cover `agent.delegate` (`delegation_not_allowed`). Its `scopes` must be covered by the parent's. Each stated limit must be at least as strict as the parent's (§6.3; a `null` where the parent restricts, or a changed unknown limit, is `limit_widened`), and `exp` must not be later than the parent's. A limit the child leaves out is inherited.
3. The last grant must have no parent, and its `iss` must be the card's `principal.id` or `operator.id`.
4. The leaf `sub` must equal `card.sub`, and the leaf `scopes` must be covered by `card.max_scopes`.

`expect` may include `effective_scopes`, `effective_exp` and `effective_limits`. The effective limits are the leaf's limits, with any limit the leaf leaves unset inherited from the parent chain. Null limits are dropped.

## check-action.json

Each vector is a sequence of `steps` that share **one** replay store, created fresh for each vector. Each step has `envelope`, `intent`, `grants` (leaf first), `card`, `body` (absent means an empty body) and `now`. Expect `status` (200, 401, 403 or 409), an `error` code when not 200, and sometimes `needs_confirmation`.

The receiver checks, in this order:

1. **Card**: verified with the operator's keys.
2. **Intent and envelope**: verified, with agent keys taken from the card.
3. **Binding**:
   - `intent.iss` must equal `card.sub`, and `envelope.iss` must equal `intent.iss`.
   - `envelope.intent` must be the hash of the intent.
   - The hash of the body must equal `body_hash`.
   - `envelope.grant` must be the hash of `grants[0]`, and so must `intent.grant` when present.
4. **Grant chain**: as in grant-chains.json.
5. **Permission**:
   - `envelope.action` must be covered by the effective scopes.
   - `intent.purpose` must be in `card.purposes` and in `limits.purposes`.
   - `intent.on_behalf_of` must be the card's principal.
   - `intent.channel` must be in the card's channel types and in `limits.channels`.
   - `now` must be inside `limits.hours`, in the grant's time zone. `from` is inclusive and `to` is exclusive.
   - The counterparty's country, from its E.164 calling code, must be in `limits.countries`. A hashed phone number under a `countries` limit is denied.
   - Stateful limits (`max_contacts_per_day`, `max_contacts_per_person`) are not checked here.
6. **Replay**: an envelope `jti` already seen from the same `iss` before its `exp` is rejected as `replay` (401).
7. **Duplicate intent**: the first intent seen for an `iss` + `ref` is remembered until its `exp`. A *different* intent with the same `iss` + `ref` is rejected as `duplicate_intent` (409). Another envelope under the *same* intent is not a duplicate. Steps 6 and 7 only run once everything else has passed, so a rejected request does not use up its `jti` or `ref`.

If the action is covered by the effective grant's `confirm` list, the result is 200 with `needs_confirmation: true`.

## receipt-chains.json

Each vector has `receipts`: consecutive receipts from one log, oldest first. Verify each receipt. From the second receipt on, check that:

- `log` is the same as the previous receipt's;
- `seq` is the previous `seq` plus 1;
- `prev` is the hash of the previous receipt's JWS.

The first receipt of a run may be from the middle of a log. A receipt with `seq` 1 has no `prev`. Expect `ok`, plus `broken_at` (a 0-based index) and `error` for broken chains, and `head` (the hash of the last receipt) when given.

## hash.json

Hash `input` as UTF-8, or the bytes of `input_hex`, with SHA-256, and write the result as `sha256:<unpadded base64url>`.

## tools.json

- `card`: a card (kind `machine`) signed by the operator, whose `tools` list signs two tool descriptions. Verify it with `keys/jwks/voiceops.example.json`.
- `canonical_json`: serialize `input` as RFC 8785 canonical JSON; the result must equal `expect` exactly.
- `tool_hashes`: build `{"name", "description" ("" if absent), "inputSchema" ({} if absent)}` from `tool`, serialize it canonically (that string is in `canonical`), and hash it. The result must equal `expect`.
- `vectors`: check `tool`, received from `server`, against the card (§4.1). Expect `{ "ok": true }` or `{ "ok": false, "error": "tool_not_listed" | "tool_mismatch" }`.

## limits.json

- `limits_widening`: is `child` looser than `parent` under §6.3? Expect `widened`.
- `vectors`: with `history` (Unix times of earlier contacts with one person) and `limit` (`max_contacts_per_person`), may one more contact happen at the file's `now`? Expect `allowed`.

## witnessed-receipts.json (Core 0.3 §4.2, §8.2, §11.1)

**Normative from Core 0.3** (§4.2, §8.2; background in [AP-0002](../spec/proposals/AP-0002-witnessed-receipts.md)). A gateway is an Avow `machine` whose card has `gateway: {channels, mode}`; it signs receipts *about* an agent (`subject`), in its own log.

- `vectors`: each has `receipt`, `gateway_card` and `subject_card`. Check, in order:
  1. Verify both cards with the domain keys (`keys/jwks/<domain>.json`). Never take keys from a card you have not verified.
  2. Verify `receipt` (typ `avow-receipt+jwt`). The gateway's key is in the verified `gateway_card`'s `keys`, or in its domain's keys.
  3. The receipt must have `subject` (`invalid_payload`), `iss` equal to `gateway_card.sub` (`issuer_mismatch`), and `log` equal to `iss` (`log_mismatch`).
  4. `gateway_card` must have `gateway` (`not_a_gateway`).
  5. `subject_card.sub` must equal `subject` (`sub_mismatch`), and `subject_card` must name the gateway in `custody.gateway` or in `gateways` (`not_a_gateway`).
  6. A gateway with `mode: "sip"` sees only `call.start` and `call.end`; any other `action` is `not_seen_by_gateway`.

  Expect `{ "ok": true, "label": "wrapped", "gateway", "subject" }` or `{ "ok": false, "error" }`.
- `chains`: witnessed receipts in the gateway's log, checked as in receipt-chains.json with the gateway card's keys. Expect `ok` and `head`.
- `labels`: the public label (§11.1). `card` is a card from this file (verify it first) or `null` when nothing was found; `revoked`, `stopped` and `reported` are flags. Revoked, stopped or reported gives `reported`; no card gives `unverified`; a card with `custody` gives `wrapped`; otherwise `verified`.

## banking.json (AP-0005, draft)

**Not normative.** Core 0.3 conformance does not need it. Background and full check order: [AP-0005](../spec/proposals/AP-0005-transaction-approvals.md) §6. Keys for every signer here are in `keys/jwks/northstar.example.json`.

- `vectors`: each has `txn`, the maker's `submission`, `approvals`, and optionally `grants` (else use the file's `grants`), `now` (else the file's), `used_nonces` and `revoked` (`{iss, jti}` pairs). Call your `checkTransaction` with `trusted_roots` from the file and a replay store that already holds `avow:txn:<nonce>` for each used nonce. Expect `{ "ok": true, "approvers": [<ids in order>] }` or `{ "ok": false, "error", "fields"? }`.
- `txn_hashes`: `txn` → `expect` (the `txn_hash`), or `expect_error` (`invalid_payload`) for a transaction that is not well-formed (e.g. amount `"200000.00"`).
- `party_hashes`: `type`, `value`, `nonce` → `expect`.

## Error codes

| Code | Status | Meaning |
|---|---|---|
| `malformed` | 401 | not a compact JWS, or the header or payload is not JSON |
| `bad_alg` | 401 | `alg` is not `EdDSA` |
| `bad_typ` | 401 | `typ` is not an Avow type, or not the expected one |
| `missing_kid` | 401 | no `kid` in the header |
| `iss_mismatch` | 401 | header `iss` ≠ payload `iss` |
| `unknown_key` | 401 | no key with that `kid` for that signer |
| `bad_signature` | 401 | the signature does not verify |
| `bad_version` | 401 | `v` is not `avow/0.1` or `avow/0.2` |
| `iat_in_future` | 401 | `iat` is more than 300 s after `now` |
| `expired` | 401 | `now` ≥ `exp` |
| `missing_exp` | 401 | `exp` is missing on an intent, grant or envelope |
| `invalid_payload` | 401 | a field is missing or invalid (purpose code, Avow ID, hash format, `display` > 280 chars, private key in a card, …) |
| `issuer_mismatch`, `intent_mismatch`, `grant_mismatch`, `body_mismatch`, `audience_mismatch` | 401 | the objects or the body do not belong together |
| `chain_empty`, `chain_broken`, `chain_incomplete` | 401 | the grant chain is missing a grant or its links are wrong |
| `replay` | 401 | the envelope `jti` was already used |
| `delegation_iss_mismatch`, `delegation_not_allowed`, `scope_widened`, `limit_widened`, `exp_widened` | 403 | the delegation breaks §6.2 or §6.3 |
| `untrusted_root`, `sub_mismatch`, `exceeds_card_scopes` | 403 | the grant is not rooted in the card's principal or operator, or goes beyond the card |
| `scope_denied`, `purpose_not_in_card`, `purpose_not_allowed`, `principal_mismatch`, `channel_not_allowed`, `outside_hours`, `country_not_allowed`, `counterparty_not_allowed`, `amount_exceeded` | 403 | not permitted |
| `revoked` | 403 | listed in the issuer's `revoked.json` |
| `duplicate_intent` | 409 | another intent already used this `iss` + `ref` |
| `log_mismatch`, `seq_gap`, `prev_mismatch` | n/a | the receipt chain is broken |
| `tool_not_listed`, `tool_mismatch` | n/a | the tool is not in the card, or its description differs from the signed one |
| `not_a_gateway`, `not_seen_by_gateway` | n/a | (AP-0002 draft) the signer is not a gateway the agent named, or a `sip` gateway claims an action it cannot see |
| `txn_expired`, `approval_missing`, `approval_mismatch`, `approval_rejected`, `approval_expired`, `approver_not_authorised`, `approver_limit_exceeded`, `self_approval`, `duplicate_approver`, `no_approval_rule` | n/a | (AP-0005 draft) the transaction is not approved as its rules require, or an approval does not match it |

## Regenerating

```sh
npm run build                      # builds packages/sdk
node conformance/tools/generate.mjs
```

The output is deterministic: Ed25519 signatures are deterministic, and every `iat`, `jti` and `nonce` is fixed. A change to the vectors is a change to the spec, and goes through the change process in GOVERNANCE.md.
