"""AP-0005 (draft) unit tests: the same cases as packages/sdk/test/banking.test.ts."""
from __future__ import annotations

import pytest

from avow import (
    AvowError,
    approval_assurance,
    check_transaction,
    compare_amounts,
    create_approval,
    create_grant,
    create_transaction_receipt,
    decode,
    generate_key_pair,
    number_to_decimal,
    party_hash,
    static_resolver,
    transaction_hash,
    txn_diff,
    validate_approval_rules,
    verify,
)

NOW = 1_800_000_000
ORG = "avow:acme.example:org:acme"
MAKER = "avow:acme.example:human:maker"
BOSS = "avow:acme.example:human:boss"


def setup(limits=None):
    keys, jwks = {}, {"keys": []}
    for id in (ORG, MAKER, BOSS):
        k = generate_key_pair()
        keys[id] = {"private_jwk": k["private_jwk"], "kid": k["kid"], "iss": id}
        jwks["keys"].append(k["public_jwk"])

    def grant(sub, scopes, lim=None):
        p = {"sub": sub, "scopes": scopes, "exp": NOW + 86400, "iat": NOW - 60}
        if lim:
            p["limits"] = lim
        return create_grant(p, keys[ORG])

    maker_grant = grant(MAKER, ["payment.initiate"], limits)
    boss_grant = grant(BOSS, ["payment.approve"])
    nonce = "n-0123456789abcdef"
    txn = {
        "action": "payment.initiate",
        "amount": {"value": "5000", "currency": "INR"},
        "beneficiary": {"type": "upi", "hash": party_hash("upi", "abc@bank", nonce), "name_hint": "ABC"},
        "purpose": "vendor_payment",
        "exp": NOW + 600,
        "nonce": nonce,
    }
    resolve_key = static_resolver({"acme.example": jwks})
    submission = create_approval(keys[MAKER], "submit", txn, maker_grant, iat=NOW - 30)

    def approve(t=None, **extra):
        args = {"iat": NOW - 20, "auth": {"amr": ["passkey"], "auth_at": NOW - 40}, **extra}
        return create_approval(keys[BOSS], "approve", t or txn, boss_grant, **args)

    base = {
        "submission": submission,
        "grants": [[maker_grant], [boss_grant]],
        "trusted_roots": [ORG],
        "resolve_key": resolve_key,
        "now": NOW,
    }
    return {"keys": keys, "txn": txn, "approve": approve, "base": base, "resolve_key": resolve_key}


def test_amounts():
    assert compare_amounts("100000", "100000") == 0
    assert compare_amounts("100000.5", "100000") == 1
    assert compare_amounts("99999.999999", "100000") == -1
    assert number_to_decimal(100000) == "100000"
    assert number_to_decimal(100000.0) == "100000"
    assert number_to_decimal(2500.5) == "2500.5"
    assert number_to_decimal(1e21) is None
    assert number_to_decimal(-1) is None
    assert number_to_decimal(True) is None


def test_authentication_never_counts_voice():
    assert approval_assurance(["voice"]) is None
    assert approval_assurance(["voice", "otp"]) == "low"
    assert approval_assurance(["passcode", "otp"]) == "high"
    assert approval_assurance(["passkey"]) == "high"
    assert approval_assurance(["retina"]) is None


def test_txn_diff_order_and_party_salt():
    a = {"action": "x.y", "amount": 1, "beneficiary": 2, "extra": 1}
    assert txn_diff(a, {**a, "amount": 9, "beneficiary": 3, "zz": 1}) == ["beneficiary", "amount", "zz"]
    assert txn_diff(a, dict(a)) == []
    assert party_hash("upi", "abc@bank", "nonce-aaaaaaaaaaaa") != party_hash("upi", "abc@bank", "nonce-bbbbbbbbbbbb")


def test_bad_rules():
    with pytest.raises(AvowError, match="count"):
        validate_approval_rules([{"currency": "INR", "count": 0}])
    with pytest.raises(AvowError, match="over"):
        validate_approval_rules([{"currency": "INR", "count": 1, "over": "1.50"}])
    with pytest.raises(AvowError):
        validate_approval_rules([])


def test_no_rules_no_approvals():
    s = setup()
    r = check_transaction(s["txn"], **s["base"])
    assert r.ok and r.approvers == [] and r.txn_hash == transaction_hash(s["txn"])


@pytest.mark.parametrize("rules", [[{"currency": "INR", "up_to": "1000", "count": 1}], [{"currency": "USD", "count": 1}]])
def test_uncovered_amount_or_currency_fails_closed(rules):
    s = setup({"approvals": rules})
    r = check_transaction(s["txn"], approvals=[s["approve"]()], **s["base"])
    assert (r.ok, r.code) == (False, "no_approval_rule")


def test_rule_without_roles_counts_any_role():
    s = setup({"approvals": [{"currency": "INR", "count": 1}]})
    r = check_transaction(s["txn"], approvals=[s["approve"]()], **s["base"])
    assert r.ok and [a["id"] for a in r.approvers] == [BOSS] and r.rules == [0]


def test_low_assurance_and_auth_age():
    s = setup({"approvals": [{"currency": "INR", "count": 1, "min_assurance": "low", "max_auth_age_seconds": 10}]})
    otp = s["approve"](auth={"amr": ["otp"], "auth_at": NOW - 25})
    assert check_transaction(s["txn"], approvals=[otp], **s["base"]).ok
    old = s["approve"](auth={"amr": ["otp"], "auth_at": NOW - 60})
    assert check_transaction(s["txn"], approvals=[old], **s["base"]).code == "auth_expired"


def test_tampered_amount_is_a_mismatch():
    s = setup({"approvals": [{"currency": "INR", "count": 1}]})
    changed = {**s["txn"], "amount": {"value": "50000", "currency": "INR"}}
    r = check_transaction(changed, approvals=[s["approve"]()], **s["base"])
    assert (r.code, r.fields) == ("approval_mismatch", ["amount"])


def test_empty_trusted_roots_and_bad_amount():
    s = setup()
    assert check_transaction(s["txn"], **{**s["base"], "trusted_roots": []}).code == "untrusted_root"
    bad = {**s["txn"], "amount": {"value": "5000.00", "currency": "INR"}}
    assert check_transaction(bad, **s["base"]).code == "invalid_payload"


def test_approval_verifies_and_defaults_exp():
    s = setup()
    jws = s["approve"]()
    p = verify(jws, s["resolve_key"], now=NOW, expect_typ="avow-approval+jwt")["payload"]
    assert p["exp"] == s["txn"]["exp"] and p["txn_hash"] == transaction_hash(s["txn"])


def test_receipts_carry_no_account_data():
    s = setup({"approvals": [{"currency": "INR", "count": 1}]})
    denied = check_transaction(s["txn"], **s["base"])
    assert denied.code == "approval_missing"
    rec = decode(create_transaction_receipt(denied, s["keys"][ORG]))["payload"]
    assert rec["outcome"] == "denied" and rec["detail"]["code"] == "approval_missing"
    assert "beneficiary" not in str(rec) and "abc@bank" not in str(rec)

    ok = check_transaction(s["txn"], approvals=[s["approve"](jti="appr-1")], **s["base"])
    rec = decode(create_transaction_receipt(ok, s["keys"][ORG], execution_ref="UTR123"))["payload"]
    assert rec["outcome"] == "done" and rec["detail"]["approvals"] == ["appr-1"]
    assert rec["detail"]["execution_ref"] == "UTR123"
