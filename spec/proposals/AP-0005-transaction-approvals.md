# AP-0005: Transaction-bound approvals and maker-checker rules

- **Status:** Draft (not normative). Banking step 1. Open for comment for at least 14 days once posted as an Avow Proposal issue (GOVERNANCE.md).
- **Targets:** Avow Core 0.3 (adds one object type, `avow-approval+jwt`, and one limit, `approvals`). Nothing in Core 0.3 changes meaning.
- **Compatibility:** additive. A Core-only verifier rejects an approval with `bad_typ` and ignores `limits.approvals` (§9.4 says how to stay safe).
- **Implemented in:** `@avowprotocol/sdk` (`banking.ts`) and `avowprotocol` for Python (`avow/banking.py`). The behaviour and the codes are the same in both. Vectors: `conformance/vectors/banking.json`.

## 1. Problem

Most payment fraud does not break the bank's cryptography. It gets a valid approval for the wrong payment:

1. **Payment redirection / business email compromise.** The approver is shown "₹2,00,000 to ABC Technologies". What actually goes out is ₹20,00,000 to another account, because the beneficiary was changed after approval (in the maker's browser, in middleware, or by an insider).
2. **Approval that is not bound to anything.** Many systems record "approved by X" against a request ID. If the request is edited after approval, the old approval still counts.
3. **Weak or unclear second check.** The maker approves their own payment under a second login. The same approver clicks twice. A checker who may approve ₹1 lakh approves ₹15 lakh. A voice call or SMS code that can be cloned or forwarded counts as "approval".
4. **AI agents preparing payments.** An agent with `payment.initiate` can be talked (prompt-injected) into a new beneficiary. Core 0.3 can say what the agent may do. It cannot say "and two people must sign this exact payment".

Avow already has signed identity (Cards, domain keys), signed authority (Grants with limits) and signed results (Receipts). This proposal adds the missing piece: **a signature over the exact transaction, by each person who must agree to it, checked against rules the bank or company signed.**

## 2. Transaction

### 2.1 Object

A transaction is a plain JSON object. It is not signed by itself; the maker and every approver sign it inside their approval (§3).

```json
{
  "action": "payment.initiate",
  "amount": { "value": "200000", "currency": "INR" },
  "beneficiary": {
    "type": "account",
    "hash": "sha256:-IyWFBXOsAVzzwAZ5rNqAdyXug9cmpVIGJzBnNOSrPc",
    "name_hint": "ABC Technologies",
    "mask": "XXXX6789"
  },
  "debit": {
    "type": "account",
    "hash": "sha256:Q8nIYxWL-7oECdpKjrXCk3GG7uSw1g7Tv2ULtAjuLhc",
    "name_hint": "Northstar Pvt Ltd (current account)",
    "mask": "XXXX0001"
  },
  "purpose": "invoice_payment",
  "reference": "INV-1002",
  "exp": 1796137200,
  "nonce": "txn-1002-nonce-0001"
}
```

| Field | Required | Rule |
|---|---|---|
| `action` | yes | One Core scope (`payment.initiate`, `payment.initiate:neft`…), no wildcard. The maker's grant must cover it. |
| `amount.value` | yes | A **decimal string**: `0` or no leading zero, at most 18 integer digits, at most 6 decimals, no trailing zero after the point (`"200000"`, `"1250.5"`; not `"200000.00"`, `"0200000"` or a JSON number). One amount has exactly one spelling, so one hash. |
| `amount.currency` | yes | ISO 4217, three capital letters. |
| `beneficiary` | yes | A party (§2.2). |
| `debit` | no | A party: the account money leaves. |
| `purpose` | yes | The bank's own code, `[a-z][a-z0-9_-]{0,39}` (e.g. `invoice_payment`, `salary`). Not a Core purpose. |
| `reference` | no | Free text up to 140 characters (invoice number…). |
| `exp` | yes | Unix seconds. After this the transaction cannot run. |
| `nonce` | yes | 16–128 characters of `[A-Za-z0-9_-]`, unique per transaction. Also the salt of the party hashes, and the replay key. |

Other fields are allowed and are covered by the hash like the rest (a bank may add `value_date`, `rail`, `ifsc_hint`…).

### 2.2 Parties

```json
{ "type": "account", "hash": "sha256:…", "name_hint": "ABC Technologies", "mask": "XXXX6789" }
```

- `hash` = `sha256` over the canonical JSON of `{"n": <txn nonce>, "t": <type>, "v": <value>}`, where `value` is the identifier exactly as the bank stores it (normalise first, e.g. `"ICIC0000123:000123456789"`). Written `sha256:<base64url>` like every Avow hash.
- `type` is the bank's word for the kind of identifier: `account`, `upi`, `iban`, `card_token`…
- `name_hint` (≤140) and `mask` (≤34) are **for people**: what the approver's screen shows. They are covered by the signature, so a changed name or mask is a mismatch too, but the bank MUST check `hash` against the account it will actually pay.

The nonce salt means the same account has a different hash in every transaction, so hashes cannot be linked across receipts. It does **not** stop someone who already holds the transaction from testing a guessed account number (account numbers are short). So transactions and approvals are confidential data; receipts carry only `txn_hash` (§7).

### 2.3 txn_hash

`txn_hash` = `sha256` over the canonical JSON (Core §11, the same JCS form as tool hashes) of the whole transaction, after validation. Key order does not matter. Any change to any field — including `name_hint`, `exp` or an extra field — gives a different hash.

## 3. Approval object (`avow-approval+jwt`)

A compact JWS (EdDSA, Core §3), signed by a person. Header `typ` is `avow-approval+jwt`; `iss` is the person (`avow:<domain>:human:<name>`) or an org, and the key comes from the domain JWKS (Core §3.3 step 2).

```json
{
  "v": "avow/0.2",
  "iss": "avow:northstar.example:human:director-1",
  "iat": 1796133006,
  "exp": 1796137200,
  "jti": "approval-06",
  "decision": "approve",
  "txn": { "…": "the whole transaction of §2.1" },
  "txn_hash": "sha256:r16EUWzm-2AT51dgjhgpVLKdcOBm31kQ3wGF6o9YOyo",
  "grant": "sha256:Vo3CEKeYX1NIErq5NUmdBcj6apHpV5uB8-2AOiGBl_8",
  "role": "director",
  "auth": { "amr": ["passkey"], "auth_at": 1796132976, "auth_ref": "wa_1796133006" }
}
```

| Field | Required | Rule |
|---|---|---|
| `exp` | yes | Default: the transaction's `exp`. |
| `decision` | yes | `submit` (the maker), `approve` or `reject` (a checker). |
| `txn` | yes | The whole transaction. Carried, not just hashed, so the verifier can say **which field** changed. |
| `txn_hash` | yes | §2.3 over `txn`. Must match `txn` (else `invalid_payload`). |
| `grant` | yes | Hash of the signer's leaf grant. |
| `role` | no | The role the signer approves in. Needs scope `payment.approve:<role>`. |
| `auth` | no* | How the person proved it was them, just before signing. `amr` (list, no duplicates), `auth_at` (unix), optional `assurance`, `auth_ref` (the bank's log reference), `webauthn` (the assertion, for audit). *Required by every rule unless the rule says otherwise (§5). |
| `note` | no | ≤280 characters, e.g. a reason for rejecting. |

**Why the maker signs too.** The maker's `submit` approval proves who the maker is. Without it the self-approval check (§6, step 5.5) would trust a claimed name.

**What the person sees is what they sign.** The approving app MUST render the screen from the `txn` it is about to sign (amount, currency, `name_hint`, `mask`, purpose, reference), not from a separate copy.

## 4. Approver authority

An approver needs an ordinary Core grant, from a trusted root, with scope:

- `payment.approve:<role>` — may approve in that role; or
- `payment.approve` — may approve in **any** role (Core: a plain scope covers all its `:resource` scopes). Issue the plain scope only to people who really hold every role.

The grant's `limits.max_amount` (if any) is the most that person may approve. A different currency, or a higher amount, gives `approver_limit_exceeded`.

```json
{ "iss": "avow:northstar.example:org:northstar", "sub": "avow:northstar.example:human:manager-1",
  "scopes": ["payment.approve:manager"], "limits": { "max_amount": { "value": 100000, "currency": "INR" } },
  "exp": 1827669600, "jti": "grant-manager-1" }
```

## 5. Rules: `limits.approvals` in the maker's grant

The bank or company signs the rules into the **maker's** grant, so a maker cannot pick easier rules.

```json
{
  "iss": "avow:northstar.example:org:northstar",
  "sub": "avow:northstar.example:human:finance-exec",
  "scopes": ["payment.initiate"],
  "limits": {
    "max_amount": { "value": 5000000, "currency": "INR" },
    "approvals": [
      { "currency": "INR", "up_to": "100000", "count": 1, "roles": ["manager", "director"] },
      { "currency": "INR", "over": "100000", "count": 1, "roles": ["director"] },
      { "currency": "INR", "over": "1000000", "count": 2, "roles": ["signatory"] }
    ]
  }
}
```

| Rule field | Required | Meaning |
|---|---|---|
| `currency` | yes | The rule applies only to this currency. |
| `over` | no | Applies when amount **>** `over`. Decimal string. |
| `up_to` | no | Applies when amount **≤** `up_to`. Decimal string. |
| `count` | yes | Integer ≥ 1: distinct approvers needed. |
| `roles` | no | Only approvals in these roles count. Missing = any valid approval counts. |
| `min_assurance` | no | `low`, `medium` or `high`. **Default `high`.** |
| `max_auth_age_seconds` | no | Most seconds from `auth.auth_at` to the approval's `iat`. Default 300. |

Semantics:

1. **Every** rule whose currency and range match applies, and every one must be met. In the example, ₹15 lakh needs a director **and** two signatories.
2. If `approvals` is present but **no** rule matches (another currency, or an amount in a gap) the transaction is denied with `no_approval_rule`. Rules fail closed.
3. If `approvals` is absent, no approvals are needed (Core behaviour).
4. One approver can count towards several rules (a person with both roles), but only once per rule.

**Assurance.** For approvals the level comes from `amr` only (a claimed `assurance` is not trusted):

- `passkey` (a WebAuthn assertion with user verification) → `high`;
- two distinct methods out of `passcode`, `otp` → `high`;
- one of those → `low`;
- `voice` and unknown values → **ignored**. Voice can be cloned, so it never counts for money. A voice-only approval is `auth_insufficient`.

`passkey` is a new `amr` value next to Core 0.3 §6.4's `passcode`, `otp`, `voice`. There is no rule today that yields `medium`; it is reserved for banks that add methods.

**Delegation.** Core says an unknown limit must be identical in a child grant and its parent. So `approvals` can be passed down a chain (e.g. bank → company → employee) only unchanged; a company cannot loosen the bank's rules.

## 6. Checking a transaction

`checkTransaction(txn, {submission, approvals, grants, trustedRoots, resolveKey, now, isRevoked, replay})` (Python: `check_transaction`). `grants` holds the grant chains (leaf first) of the maker and every approver, matched by the hash in each object's `grant`. `trustedRoots` is **required** — normally only the bank or company itself.

Checks, in this order. The first failure is the answer.

| # | Check | Code on failure |
|---|---|---|
| 1 | `trustedRoots` given and not empty | `untrusted_root` |
| 2 | Transaction well-formed (§2) | `invalid_payload` |
| 2 | Transaction not expired (`now ≥ exp`) | `txn_expired` |
| 3 | Submission verifies (Core §3.3, revocation included) | its Core code; `expired` becomes `approval_expired` |
| 3 | Submission's `txn_hash` matches its `txn`; `decision` is `submit` | `invalid_payload` |
| 3 | Submission's `txn` = the transaction to run | `approval_mismatch` + `fields` |
| 4 | Maker's chain given | `chain_empty` |
| 4 | Maker's chain verifies from a trusted root (Core §6.2) | its Core code (`untrusted_root`, `revoked`…) |
| 4 | Leaf grant's `sub` = submission's `iss` | `sub_mismatch` |
| 4 | Maker's scopes cover `txn.action` | `scope_denied` |
| 4 | Maker's `max_amount`: same currency, amount not above it | `amount_exceeded` |
| 5.1 | Each approval verifies | its Core code; `expired` → `approval_expired` |
| 5.2 | Its decision is not `submit` | `invalid_payload` |
| 5.3 | Its `txn` = the transaction to run | `approval_mismatch` + `fields` |
| 5.4 | It is not a rejection | `approval_rejected` |
| 5.5 | Its signer is not the maker | `self_approval` |
| 5.6 | Its signer has not already approved | `duplicate_approver` |
| 5.7 | Its signer's chain is given, verifies from a trusted root, is for the signer, and covers `payment.approve[:role]` | `approver_not_authorised` |
| 5.8 | Its signer's `max_amount`: same currency, amount not above it | `approver_limit_exceeded` |
| 6 | Rules valid | `invalid_payload` |
| 6 | At least one rule matches | `no_approval_rule` |
| 6 | Each counted approval has `auth` | `auth_required` |
| 6 | …strong enough | `auth_insufficient` |
| 6 | …fresh: `auth_at ≤ iat + 300` and `iat − auth_at ≤ max_auth_age_seconds` | `auth_expired` |
| 6 | Each matching rule has `count` approvals in its roles | `approval_missing` |
| 7 | `avow:txn:<nonce>` not used before (stored only now, when all else passed) | `replay` |

`fields` lists the changed top-level fields in a fixed order (`action, beneficiary, amount, debit, purpose, reference, exp, nonce`, then others sorted), so the bank can show "beneficiary and amount were changed after approval".

**Strict mode.** Every approval presented must pass. A bad, expired, rejected or unauthorised approval is a denial, even if enough good ones are also present. Silently skipping would let an attacker hide a rejection or probe which approvals count.

New codes (added to the stable list): `txn_expired`, `approval_missing`, `approval_mismatch`, `approval_rejected`, `approval_expired`, `approver_not_authorised`, `approver_limit_exceeded`, `self_approval`, `duplicate_approver`, `no_approval_rule`. `auth_required`, `auth_insufficient`, `auth_expired` are the Core 0.3 §8.5 codes.

## 7. Receipts

`createTransactionReceipt(result, {signer, outcome, prev, evidence, execution_ref})` signs an ordinary Core Receipt:

- `action` = `txn.action`; `grant` = the maker's grant hash;
- `outcome` = `denied` for any failure, otherwise `done` (or `failed` if the bank system then refused it);
- `detail` = `txn_hash`, `maker`, `submission` (jti), `approvals` (jtis) and, for a denial, `code`, `reason` and `fields` (Core 0.3 §8.1); for a success, the bank's `execution_ref` (e.g. a UTR, not an account number).

Receipts never contain the transaction, account numbers or party hashes. Whoever holds the approvals can prove what was approved; the receipt log proves that it was checked, when and with what result.

## 8. Worked example: the redirected payment

`conformance/vectors/banking.json`, vectors `tampered-in-transit` and `tampered-with-maker-account`:

1. The finance executive submits ₹2,00,000 to ABC Technologies (`txn_hash r16E…`).
2. The director sees that payment on a passkey-protected screen and approves it.
3. Between approval and execution, someone changes the beneficiary to XYZ Enterprises and the amount to ₹20,00,000, keeping the nonce.
4. `checkTransaction` on the changed transaction: the submission's `txn` differs → `approval_mismatch`, `fields: ["beneficiary", "amount"]`. If the attacker also re-signs the submission with the maker's stolen key, the **director's** approval no longer matches → the same answer. Nothing runs.

Other vectors cover: self-approval, the same approver twice, an approver without the approve scope, above their own limit, revoked, a rejection, an expired approval, voice-only and missing authentication, a replayed nonce, an expired transaction, and a maker grant from an outsider's root.

## 9. Security considerations

1. **What you see is what you sign.** All of this protects only the transaction the approver's device actually rendered. Render from the signed `txn`, on a device the bank controls (its own app), never from text a maker or agent supplied.
2. **Keys.** People's keys SHOULD be device-bound (passkeys / platform authenticators) or held in an HSM/KMS behind the bank's authentication. The domain JWKS is the trust anchor: protect who can publish it, and rotate and revoke (Core §7) when staff leave.
3. **Authentication strength.** Default `high` means passkey, or two of passcode/OTP. SMS OTP alone is phishable and SIM-swappable; it is `low` and should not approve large payments. Voice never counts.
4. **Plain `payment.approve` covers every role.** Issue role scopes; audit who holds the plain one.
5. **Collusion.** Maker-checker stops one person, not two who agree. Use `count: 2`, roles held by different departments, and limits.
6. **Old verifiers.** A Core-only verifier ignores `limits.approvals` and would allow a payment the maker's grant covers. Banks MUST gate execution with an AP-0005-aware check. As a fail-safe, also put `"confirm": ["payment.initiate"]` in the maker's grant, so a Core-only path still asks for a confirmation instead of running.
7. **Replay.** The nonce is stored only after every check passes, until `txn.exp`. The replay store must be shared by every executor (Redis `SET NX EXAT`, or a unique index).
8. **Clocks.** `auth_at` may be up to 300 s after `iat` (clock skew), never more. Keep servers on NTP.
9. **Privacy limits.** See §2.2: hashes stop linking across receipts, not targeted guessing by someone holding the transaction.
10. **AI agents.** An agent may hold `payment.initiate` and submit. It cannot approve: approvers are people with `payment.approve` and strong authentication. Scores or models may advise an approver; they never decide.

## 10. Non-goals

- KYC/AML, sanctions screening, fraud scoring and beneficiary name checks. Banks keep doing those; this only binds who agreed to what.
- Moving money, rails (NEFT/RTGS/IMPS/UPI/SWIFT) or core banking integration.
- Any compliance or certification claim. Rules like the RBI's maker-checker guidance are context for the design, not something this proposal claims to satisfy.

## 11. Open questions

1. **Batch payments.** One approval over a list (e.g. salaries) — a `txns` array with one hash, or a Merkle root?
2. **Rule matching by beneficiary.** "New beneficiary in the last 24 h needs one more approver" needs bank state; keep it out of the signed rules, or add a `new_beneficiary` flag in `txn` that the bank sets?
3. **`medium` assurance.** Which methods should count as medium (e.g. app-bound OTP)?
4. **Time windows.** Should rules carry `hours` (approvals only in office hours), reusing Core `limits.hours`?
5. **Withdrawal.** Should an approver be able to withdraw an approval before execution (a later `reject` from the same person), or only by revoking its jti?
6. **Version.** Approvals carry `v: "avow/0.2"` like other objects today; should they move with Core to `0.3`?
7. **Core type list.** Is adding `avow-approval+jwt` to the Core `typ` list right while this is a draft, or should it live in a separate banking profile?
