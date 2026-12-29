# AP-0004: Voice Passkey assurance in Grants and Receipts

- **Status:** Draft (not normative). Open for comment for at least 14 days once posted as an Avow Proposal issue (`GOVERNANCE.md`).
- **Targets:** Avow Core 1.0 (additive draft over Core 0.2 / 0.3)
- **Compatibility:** additive. Adds optional fields to the Grant (§6) and the Receipt (§8). Verifiers that ignore them still verify every signature and receipt chain correctly, but MUST NOT treat an action as Voice Passkey-verified unless they evaluate these fields.
- **Related:** Discussion #36 (Avow Core 1.0 draft changes and community feedback on DTMF security and voice authentication).

## Problem

Avow Core 0.2 proves which **agent** acted and what **Grant** allowed it. When a human caller authorizes a sensitive action over voice or telephony (for example rescheduling an appointment, approving a refund, or changing account details), verifiers also need a standard way to express and verify **how the human was authenticated**:

1. There is no normative list of authentication method references (`amr`) such as `voice`, `passcode`, or `otp`.
2. A Grant (§6) cannot require a minimum authentication assurance level or specific methods before a scope may execute.
3. A Receipt (§8) cannot consistently record which verification methods succeeded (or failed) without risking accidental storage of raw PINs, OTPs, or voice audio.
4. There are no shared verifier rules for single-use challenge references (`ref`), replay prevention, lockouts, or DTMF privacy across telephony providers.

## Proposal

### 1. Authentication method references (`amr`)

This proposal defines the following initial `amr` values:

| Value | Meaning |
|---|---|
| `voice` | Biometric voiceprint match against the caller's enrolled profile. |
| `passcode` | Caller-supplied secret PIN or passcode (e.g. 4–6 digits, verified against a salted slow hash such as Argon2id). |
| `otp` | Short-lived one-time passcode delivered out-of-band (e.g. SMS, authenticator, or callback confirmation). |

- `amr` is an array of unique strings describing the methods that **actually succeeded** for the current verification event.
- Order is not significant; verifiers MUST treat `amr` as a set.
- Future specifications or proposals MAY register additional values (for example `hwk` or `webauthn`). Verifiers SHOULD ignore unknown values when computing known assurance rules, while rejecting an action if a Grant explicitly requires an unknown method the verifier cannot validate.
- `amr` MUST NOT contain raw credentials, passcodes, OTP digits, voiceprints, or audio bytes.

### 2. Assurance levels

This proposal defines three assurance levels derived from verified `amr` evidence:

| Level | Requirement | Typical example |
|---|---|---|
| `low` | Any single knowledge or possession factor | `["passcode"]` or `["otp"]` |
| `medium` | Voiceprint match with liveness/anti-spoofing check (when supported by the provider), or verified callback plus one factor | `["voice"]` |
| `high` | At least two distinct methods combining different factors | `["voice", "passcode"]`, `["voice", "otp"]`, or `["passcode", "otp"]` |

- Ordering is strict: `high > medium > low`.
- A single method listed twice MUST NOT satisfy `high`.
- Verifiers MUST compute or cross-check the assurance level from `amr` rather than blindly trusting a claimed `assurance` string alone.

### 3. Grant requirements (§6)

A Grant MAY require human Voice Passkey verification for sensitive actions by adding an optional `limits.require_auth` object (or narrowing an existing one):

```json
{
  "scopes": ["booking.reschedule", "account.update"],
  "limits": {
    "require_auth": {
      "scopes": ["booking.reschedule", "account.update"],
      "min_assurance": "high",
      "required_amr": ["voice"],
      "max_age_seconds": 300
    }
  }
}
```

| Field | Meaning | Stricter means (delegation narrowing) |
|---|---|---|
| `scopes` | Action scopes covered by this requirement (dotted prefixes/wildcards per §6.1). If omitted, applies to all scopes in the Grant. | Adding more scopes |
| `min_assurance` | Minimum required level (`low`, `medium`, or `high`). | Higher level (`high` > `medium` > `low`) |
| `required_amr` | Every listed `amr` value MUST be present in the verified set. | Adding more required methods |
| `max_age_seconds` | Maximum age of the verification event when the action executes (positive integer). | Smaller duration |

**Delegation narrowing:** A delegated child Grant MUST NOT weaken its parent's `require_auth` rules:
- `min_assurance` MUST be equal to or higher than the parent's.
- Every method in the parent's `required_amr` MUST remain in the child's `required_amr`.
- `max_age_seconds` MUST be equal to or smaller than the parent's.
- No scope covered by the parent's `require_auth.scopes` may be dropped from the child's coverage.

### 4. Receipt evidence (§8)

When an action involves a Voice Passkey check (whether it succeeds or is refused), the Receipt records verification evidence **without storing any raw secrets**.

This draft proposes recording structured evidence inside `detail` (additive for Core 0.2/0.3 readers; see Open Question 1 regarding promotion to a top-level field in Core 1.0):

```json
{
  "v": "avow/0.3",
  "iss": "avow:clinic.example:agent:reception",
  "log": "avow:clinic.example:agent:reception",
  "seq": 42,
  "prev": "sha256:…",
  "intent": "sha256:…",
  "grant": "sha256:…",
  "action": "booking.reschedule",
  "outcome": "done",
  "confirmed_by": { "type": "tel", "hash": "sha256:…" },
  "detail": {
    "amr": ["voice", "passcode"],
    "assurance": "high",
    "auth_ref": "vp_01J9X7K2Q8M4N6P3R5S7T9V1",
    "auth_at": 1798540000
  },
  "display": "Rescheduled the appointment after verifying voice and passcode."
}
```

| Field | Required when | Meaning |
|---|---|---|
| `amr` | Auth check succeeded | Unique array of verified method names (e.g. `["voice", "passcode"]`). |
| `assurance` | Auth check succeeded | Resulting level (`low`, `medium`, or `high`). |
| `auth_ref` | Auth challenge used | Opaque, **time-bound, single-use** identifier for the verification event/challenge. Used to detect replay. |
| `auth_at` | Auth check completed | Unix timestamp (seconds) when verification succeeded. |

### 5. Failed, expired, and repeated attempts

When Voice Passkey verification fails or is missing for a protected action, the agent or gateway MUST NOT execute the action and SHOULD emit a denied Receipt (`outcome: "denied"`) with a stable reason code in `detail.code`:

- `auth_required` — action requires Voice Passkey verification, but none was supplied.
- `auth_insufficient` — verified `amr` or `assurance` does not meet the Grant's `require_auth` policy.
- `auth_expired` — `auth_at` is older than `max_age_seconds` (or outside allowed clock skew).
- `auth_replay` — `auth_ref` has already been consumed for a previous action or receipt.
- `auth_failed` — caller failed verification (wrong passcode, invalid OTP, or voice mismatch).
- `auth_locked` — caller is temporarily locked out after repeated failed attempts (implementations SHOULD enforce rate limits and temporary lockouts, e.g. 3–5 attempts followed by a cooldown window).

Denied receipts MUST NOT include guessed PIN digits, entered OTP codes, raw audio, or password-similarity hints.

### 6. Telephony and DTMF privacy

For voice and telephony agents (aligned with community feedback on Discussion #36):

1. **DTMF isolation:** Sensitive keypad inputs (PINs, passcodes, OTPs, payment numbers) SHOULD bypass the LLM processing pipeline completely and MUST NOT appear in AI conversation logs, prompts, or call transcripts.
2. **No raw audio retention:** Voice Passkey receipts record only verification metadata (`amr`, `assurance`, `auth_ref`, `auth_at`) and optional salted hashes (`confirmed_by`). Raw audio recordings or biometric templates MUST NOT be embedded in Grants or Receipts.
3. **Scoped secrets:** Caller passcodes MUST be stored using a memory-hard password hash (such as Argon2id) scoped to the principal/account, never shared across unrelated companies.

### 7. What a verifier MUST check

When verifying a Receipt for an action covered by a Grant with `limits.require_auth`, a verifier MUST check all of the following:

1. **Valid signatures & chain:** Standard Card, Grant chain, and Receipt chain verification succeed (§4, §6, §8).
2. **Historical timestamp:** When auditing past receipts, verify Grant expiry and `auth_at` freshness against the Receipt's `iat` timestamp (not the verifier's current wall-clock time).
3. **Revocation & Stop:** At execution time, verify the Grant and Agent Card were not revoked (§11) and the agent was not stopped—including **after** human confirmation and immediately before executing the action.
4. **Method coverage:** Every method in `require_auth.required_amr` appears in the Receipt's `amr` array (comparing unique known values).
5. **Assurance level:** Recompute the assurance level from `amr` and confirm it meets or exceeds `require_auth.min_assurance`. Fail if a claimed `assurance` string is higher than the `amr` set justifies.
6. **Freshness & clock skew:** Confirm `0 <= (receipt.iat - auth_at) <= max_age_seconds` (allowing only the protocol's bounded clock-skew tolerance for `auth_at` slightly ahead of `iat`).
7. **Replay protection:** Within its replay cache/log window, verify that `auth_ref` has not already been used for another executed action (`outcome: "done"`).
8. **Secret hygiene:** Verify no raw PIN, OTP, voiceprint, or audio blob appears in `detail`, `display`, or `confirmed_by`.

## Compatibility

- **Additive over Core 0.2 / 0.3:** Existing signatures, JWS formats, and receipt hash chains (`prev` using `sha256:<base64url>`) do not change.
- **Older verifiers:** Ignore unknown fields inside `limits` and `detail`, so existing receipts remain cryptographically valid.
- **New verifiers:** Enforce §7 whenever `limits.require_auth` is present on the governing Grant.

## Security and privacy impact

- **Positive:** Prevents an agent or caller from bypassing multi-factor verification for high-risk actions; stops replay of old authentication challenges; standardizes lockout/failure audit trails; keeps sensitive DTMF digits out of LLM logs and transcripts.
- **Risks & mitigations:**
  - *Cross-provider spoofing:* If a gateway/adapter attests `amr`, verifiers must still trust the signing key (and show wrapped custody per AP-0002 when applicable).
  - *Biometric replay / deepfakes:* Providers claiming `voice` SHOULD perform anti-spoofing/liveness checks and pair `voice` with `passcode` or `otp` (`high`) for sensitive operations.
  - *Metadata leakage:* `auth_ref` MUST be opaque and unguessable (no phone number, caller name, or sequential counter inside `auth_ref`).

## Conformance vectors (follow-up)

Once this proposal reaches rough consensus, add test vectors under `conformance/vectors/` covering:

- Valid `low`, `medium`, and `high` receipts with `["passcode"]`, `["otp"]`, `["voice"]`, `["voice", "passcode"]`, and `["voice", "otp"]`.
- Grant narrowing: valid child strengthening `require_auth`, and invalid child weakening `min_assurance`, dropping a `required_amr` method, or increasing `max_age_seconds`.
- Failure cases: `auth_required`, `auth_insufficient`, spoofed `assurance` mismatch (e.g. `amr: ["passcode"]` claiming `"high"`), `auth_expired`, `auth_replay` (reused `auth_ref`), and `auth_locked`.
- Clock skew boundaries around `auth_at` and `receipt.iat`.

## Open questions

1. **Placement of `amr` and `assurance`:** Should `amr`, `assurance`, `auth_ref`, and `auth_at` stay inside `Receipt.detail` (additive) or move to top-level Receipt fields (e.g. `amr` or `auth`) in Avow Core 1.0?
2. **Assurance level naming:** Should levels use `low` / `medium` / `high`, or align with NIST/OIDC-style names (`aal1` / `aal2`)?
3. **Lockout defaults:** Should the spec recommend specific lockout thresholds (e.g. 3–5 failed attempts, 15-minute cooldown), or leave numeric policy to deployments?
4. **Cross-call reuse:** Can a single `auth_ref` cover multiple sequential actions within one verified turn/call, or MUST every protected action consume a distinct single-use `auth_ref`?
5. **DTMF mandate level:** Should DTMF bypassing the LLM and transcripts be a normative `MUST` requirement for Avow 1.0 telephony profiles, or a `SHOULD` recommendation?
