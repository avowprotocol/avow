# Northstar Bank (demo): Avow payment approvals

> **Demo with synthetic data. Simulated passkeys. Not a production system.**
> Northstar Bank, its people, accounts and companies are fictional.

A small web app that shows how a bank could use Avow's draft transaction-approval profile
([AP-0005](../../spec/proposals/AP-0005-transaction-approvals.md)) and the Core checks. A payment
only reaches the (fake, in-memory) core banking ledger after the **Avow gate** says yes, and every
decision (yes or no) gets a receipt signed by the bank, in one hash chain you can verify.

Every ALLOW/DENY comes from the real `@avowprotocol/sdk`: `checkTransaction` for payments,
`checkAction` for API and AI-agent requests. Only the rate counter in scenario 7 is demo code (see
limits below).

## Run it

From the repository root (Node 20 or newer):

```bash
npm ci
npm run build -w @avowprotocol/sdk
node examples/bank-demo/server.mjs          # http://127.0.0.1:5266/
```

Without a browser:

```bash
node examples/bank-demo/run-all.mjs         # table of every attack; exits 1 if any result is unexpected
node --test examples/bank-demo/test/        # unit tests
```

Settings (environment variables): `PORT` (default 5266), `HOST` (default 127.0.0.1),
`BASE_PATH` (default `/`, for example `/bank-demo/` behind a proxy). All browser URLs are relative.

## What you can do

- **Make a payment** as Asha (maker), approve it as Ravi, Meera, a signatory or Karan with a
  simulated passkey, then **Send to bank**. The gate shows each check as passed or failed.
- **Attack lab**: run each attack alone or **Run all**.
- **Receipt log**: every decision, newest first. **Verify chain** checks every signature and link.

People and limits (all in grants signed by the bank):

| Person | Grant | Limit |
|---|---|---|
| Asha, finance executive (maker) | `payment.initiate` + the company's approval rules | prepares up to ₹50,00,000 |
| Ravi, finance manager | `payment.approve:manager` | approves up to ₹1,00,000 |
| Meera, director | `payment.approve:director` | approves up to ₹25,00,000 |
| Signatory 1 and 2 | `payment.approve:signatory` | no own limit, rules decide |
| Karan, clerk | `data.read:accounts` | cannot approve |
| Banking assistant (AI agent) | `data.read:accounts`, `payment.prepare` | up to ₹50,000, cannot send or approve |
| Acme payments app (API client) | `data.read:payments` | 5 requests a minute |
| Partner fintech app (API client) | `data.read:payments` | revoked in scenario 9 |

Approval rules (all matching rules apply): up to ₹1,00,000 needs a manager or director; over
₹1,00,000 needs a director; over ₹10,00,000 also needs two different signatories.

## The 11 attacks

| # | Attack | Expected result |
|---|---|---|
| 1 | Normal ₹80,000 payment, maker → manager | ALLOW, ledger updated |
| 2 | ₹2,00,000 to ABC approved, changed to ₹20,00,000 to XYZ on the way | DENY `approval_mismatch` (beneficiary, amount) |
| 3 | Stolen login: attacker signs with their own key in Asha's name | DENY `unknown_key` |
| 4 | Maker prepares ₹60,00,000 / manager approves ₹2,00,000 | DENY `amount_exceeded` / `approver_limit_exceeded` |
| 5 | Expired approval / expired payment | DENY `approval_expired` / `txn_expired` |
| 6 | Clerk approves / maker approves own payment | DENY `approver_not_authorised` / `self_approval` |
| 7 | Leaked API key adds a beneficiary / 6th request in a minute | DENY `scope_denied` / `rate_limited` |
| 8 | AI assistant sends a payment / prepares ₹75,000 / prepares ₹20,000 | DENY `scope_denied` / DENY `amount_exceeded` / ALLOW |
| 9 | Partner app before / after its grant is revoked | ALLOW / DENY `revoked` |
| 10 | Same signed payment sent twice | ALLOW / DENY `replay` |
| 11 | ₹15,00,000: director + 1 signatory / same signatory twice / two signatories | DENY `approval_missing` / DENY `duplicate_approver` / ALLOW |

## API

| Method | Path | |
|---|---|---|
| GET | `api/state` | accounts, people, rules, payments, ledger |
| POST | `api/payments` | `{beneficiary: "abc"\|"sunrise", amount, purpose?}` (maker signs) |
| POST | `api/payments/:id/approve` | `{who: "manager"\|"director"\|"sig1"\|"sig2"\|"clerk"}` (simulated passkey) |
| POST | `api/payments/:id/execute` | runs the Avow gate, then the ledger if ALLOW |
| POST | `api/attacks/:id` / `api/attacks/run-all` | run attacks |
| GET | `api/receipts`, `api/receipts/verify` | receipt log and chain check |
| POST | `api/reset` | new state (keys stay) |
| GET | `.well-known/avow/jwks.json`, `.well-known/avow/revoked.json` | the bank's public keys and revocations |

## What is not real (honest limits)

- **Keys live in memory** in one Node process and are new at every start. A bank would keep
  signing keys in an HSM or cloud KMS and people's keys on their own devices.
- **Passkeys are simulated.** The server signs approvals for each person and writes
  `amr: ["passkey"]`. Real use needs WebAuthn on the approver's device, so the server never holds
  their key.
- **"Stolen login"** models an attacker who has the bank session but not the maker's device key. If
  the device itself is compromised, signatures alone do not help; that needs device security and
  risk checks.
- **The rate limit (scenario 7) is demo gate code.** The grant carries
  `limits.max_actions_per_minute`; Core `checkAction` does not count requests, so the bank gate
  does (the SDK's agent-side `ActionGuard` uses the same `rate_limited` code).
- **No real core banking, IAM, fraud or risk engine, AML or sanctions screening, maker/approver
  UI hardening, audit storage or pen test.** State is lost on restart and capped for a public demo.
- AP-0005 is a **draft**. Nothing here is a compliance claim (RBI, DPDP, PCI DSS or any other).
