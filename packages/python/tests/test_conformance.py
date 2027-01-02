"""Runs every Avow Core 0.2 conformance vector, exactly as conformance/README.md says."""
from __future__ import annotations

import pytest

from avow import (
    AvowError,
    canonical_json,
    card_key_resolver,
    check_action,
    check_tool,
    contact_allowed,
    hash,
    limits_widening,
    memory_replay_store,
    scope_covers,
    static_resolver,
    tool_description_hash,
    verify,
    verify_grant_chain,
    verify_receipt_chain,
)

from conftest import load_domains, load_vectors

DOMAIN_RESOLVER = static_resolver(load_domains())


def resolver_for(file: dict):
    """Domain keys for orgs, card keys for agents (the cards are verified first)."""
    cards = [
        verify(jws, DOMAIN_RESOLVER, now=file["now"], expect_typ="avow-card+jwt")["payload"] for jws in file["cards"]
    ]
    return card_key_resolver(cards, DOMAIN_RESOLVER)


def _ids(vectors, key="id"):
    return [v[key] for v in vectors]


# ------------------------------------------------------------------ verify.json

VERIFY = load_vectors("verify.json")
VERIFY_RESOLVER = resolver_for(VERIFY)


@pytest.mark.parametrize("v", VERIFY["vectors"], ids=_ids(VERIFY["vectors"]))
def test_verify(v):
    now = v.get("now", VERIFY["now"])
    if v["expect"]["valid"]:
        assert verify(v["jws"], VERIFY_RESOLVER, now=now, expect_typ=v.get("expect_typ"))
    else:
        with pytest.raises(AvowError) as info:
            verify(v["jws"], VERIFY_RESOLVER, now=now, expect_typ=v.get("expect_typ"))
        assert info.value.code == v["expect"]["error"], info.value.message


# ------------------------------------------------------------ grant-chains.json

GRANTS = load_vectors("grant-chains.json")
GRANTS_RESOLVER = resolver_for(GRANTS)


@pytest.mark.parametrize("v", GRANTS["vectors"], ids=_ids(GRANTS["vectors"]))
def test_grant_chain(v):
    now = v.get("now", GRANTS["now"])
    card = verify(v["card"], GRANTS_RESOLVER, now=now, expect_typ="avow-card+jwt")["payload"]
    r = verify_grant_chain(v["chain"], GRANTS_RESOLVER, now=now, card=card)
    assert {"ok": r.ok, "error": r.code} == {"ok": v["expect"]["ok"], "error": v["expect"].get("error")}, r.reason
    if "effective_scopes" in v["expect"]:
        assert r.effective["scopes"] == v["expect"]["effective_scopes"]
    if "effective_exp" in v["expect"]:
        assert r.effective["exp"] == v["expect"]["effective_exp"]
    if "effective_limits" in v["expect"]:
        assert r.effective["limits"] == v["expect"]["effective_limits"]


# ------------------------------------------------------------ check-action.json

CHECK = load_vectors("check-action.json")
CHECK_RESOLVER = resolver_for(CHECK)


@pytest.mark.parametrize("v", CHECK["vectors"], ids=_ids(CHECK["vectors"]))
def test_check_action(v):
    seen = memory_replay_store()  # one store per vector, shared by its steps
    for i, step in enumerate(v["steps"]):
        r = check_action(
            envelope=step["envelope"],
            intent=step["intent"],
            grants=step["grants"],
            card=step["card"],
            body=step.get("body", ""),
            now=step.get("now", CHECK["now"]),
            resolve_key=CHECK_RESOLVER,
            seen=seen,
        )
        got = {"step": i, "status": r.status}
        want = {"step": i, "status": step["expect"]["status"]}
        if "error" in step["expect"]:
            got["error"] = r.code
            want["error"] = step["expect"]["error"]
        if "needs_confirmation" in step["expect"]:
            got["needs_confirmation"] = r.needs_confirmation
            want["needs_confirmation"] = step["expect"]["needs_confirmation"]
        assert got == want, r.reason


# ---------------------------------------------------------- receipt-chains.json

RECEIPTS = load_vectors("receipt-chains.json")
RECEIPTS_RESOLVER = resolver_for(RECEIPTS)


@pytest.mark.parametrize("v", RECEIPTS["vectors"], ids=_ids(RECEIPTS["vectors"]))
def test_receipt_chain(v):
    r = verify_receipt_chain(v["receipts"], RECEIPTS_RESOLVER, now=v.get("now", RECEIPTS["now"]))
    assert {"ok": r.ok, "broken_at": r.broken_at, "error": r.code} == {
        "ok": v["expect"]["ok"],
        "broken_at": v["expect"].get("broken_at"),
        "error": v["expect"].get("error"),
    }, r.reason
    if "head" in v["expect"]:
        assert r.head == v["expect"]["head"]


# ---------------------------------------------- witnessed-receipts.json (AP-0002)

WITNESSED = load_vectors("witnessed-receipts.json")


@pytest.mark.parametrize("v", WITNESSED["vectors"], ids=_ids(WITNESSED["vectors"]))
def test_witnessed_receipt(v):
    from avow import verify_witnessed_receipt

    r = verify_witnessed_receipt(v["receipt"], DOMAIN_RESOLVER, v["gateway_card"], v["subject_card"], now=WITNESSED["now"])
    got = {"ok": True, "label": r["label"], "gateway": r["gateway"], "subject": r["subject"]} if r["ok"] else {"ok": False, "error": r["code"]}
    assert got == v["expect"], r.get("reason")


@pytest.mark.parametrize("c", WITNESSED["chains"], ids=_ids(WITNESSED["chains"]))
def test_witnessed_chain(c):
    from avow import verify

    gw = verify(c["gateway_card"], DOMAIN_RESOLVER, now=WITNESSED["now"], expect_typ="avow-card+jwt")["payload"]
    r = verify_receipt_chain(c["receipts"], card_key_resolver(gw, DOMAIN_RESOLVER), now=WITNESSED["now"])
    assert {"ok": r.ok, "head": r.head} == c["expect"], r.reason


@pytest.mark.parametrize("v", WITNESSED["labels"], ids=_ids(WITNESSED["labels"]))
def test_status_label(v):
    from avow import status_label, verify

    card = verify(v["card"], DOMAIN_RESOLVER, now=WITNESSED["now"], expect_typ="avow-card+jwt")["payload"] if v["card"] else None
    got = status_label(card, revoked=bool(v.get("revoked")), stopped=bool(v.get("stopped")), reported=bool(v.get("reported")))
    assert got == v["expect"]


# -------------------------------------------------------------------- hash.json

HASHES = load_vectors("hash.json")


@pytest.mark.parametrize("v", HASHES["vectors"], ids=_ids(HASHES["vectors"]))
def test_hash(v):
    data = bytes.fromhex(v["input_hex"]) if "input_hex" in v else v["input"]
    assert hash(data) == v["expect"]


# ------------------------------------------------------------------- tools.json

TOOLS = load_vectors("tools.json")


def test_tools_card_verifies():
    verify(TOOLS["card"], DOMAIN_RESOLVER, now=TOOLS["now"], expect_typ="avow-card+jwt")


@pytest.mark.parametrize("v", TOOLS["canonical_json"], ids=_ids(TOOLS["canonical_json"]))
def test_canonical_json(v):
    assert canonical_json(v["input"]) == v["expect"]


@pytest.mark.parametrize("v", TOOLS["tool_hashes"], ids=_ids(TOOLS["tool_hashes"]))
def test_tool_hash(v):
    assert canonical_json(
        {"name": v["tool"]["name"], "description": v["tool"].get("description", ""), "inputSchema": v["tool"].get("inputSchema", {})}
    ) == v["canonical"]
    assert hash(v["canonical"]) == v["expect"]
    assert tool_description_hash(v["tool"]) == v["expect"]


@pytest.mark.parametrize("v", TOOLS["vectors"], ids=_ids(TOOLS["vectors"]))
def test_check_tool(v):
    card = verify(TOOLS["card"], DOMAIN_RESOLVER, now=TOOLS["now"], expect_typ="avow-card+jwt")["payload"]
    r = check_tool(card, v["tool"], server=v.get("server"))
    assert {"ok": r.ok, "error": r.code} == {"ok": v["expect"]["ok"], "error": v["expect"].get("error")}, r.reason


# ------------------------------------------------------------------ limits.json

LIMITS = load_vectors("limits.json")


@pytest.mark.parametrize("v", LIMITS["limits_widening"], ids=_ids(LIMITS["limits_widening"]))
def test_limits_widening(v):
    assert (limits_widening(v.get("child"), v.get("parent")) is not None) == v["expect"]["widened"]


@pytest.mark.parametrize("v", LIMITS["vectors"], ids=_ids(LIMITS["vectors"]))
def test_contact_allowed(v):
    assert contact_allowed(v["history"], v["limit"], LIMITS["now"]) == v["expect"]["allowed"]


# ----------------------------------------------------------------- actions.json

ACTIONS = load_vectors("actions.json")


@pytest.mark.parametrize("v", ACTIONS["scope_covers"], ids=_ids(ACTIONS["scope_covers"]))
def test_scope_covers(v):
    assert scope_covers(v["granted"], v["requested"]) is v["expect"]


def _guard_for(scopes, deny):
    """A real ActionGuard holding one grant with these scopes and this deny list."""
    from avow import create_card, create_grant, generate_key_pair
    from avow.guard import ActionGuard

    now = 1796113800
    agent, org = "avow:ops.example:agent:clerk", "avow:ops.example:org:ops"
    op, ag = generate_key_pair(), generate_key_pair()
    op_signer = {"private_jwk": op["private_jwk"], "kid": op["kid"], "iss": org}
    card = create_card(
        {
            "iat": now - 60, "sub": agent, "kind": "agent", "name": "Clerk",
            "operator": {"id": org, "name": "Ops"}, "principal": {"id": org, "name": "Ops"},
            "ai": True, "channels": [{"type": "https"}], "purposes": ["support"],
            "max_scopes": list(scopes), "keys": {"keys": [ag["public_jwk"]]},
        },
        op_signer,
    )
    grant = create_grant(
        {"iat": now - 60, "exp": now + 3600, "sub": agent, "scopes": list(scopes), "limits": {"deny": list(deny)}, "parent": None},
        op_signer,
    )
    return ActionGuard(
        grants=[grant], card=card,
        signer={"private_jwk": ag["private_jwk"], "kid": ag["kid"], "iss": agent},
        resolve_key=static_resolver({"ops.example": [op["public_jwk"]]}),
        clock=lambda: now,
    )


@pytest.mark.parametrize("v", ACTIONS["deny"], ids=_ids(ACTIONS["deny"]))
def test_action_deny(v):
    # Asks the real guard, so a bug in ActionGuard's deny handling fails this vector.
    from avow.guard import Action

    name, _, resource = v["action"].partition(":")
    decision = _guard_for(v["scopes"], v["deny"]).check(Action(name, resource or None))
    assert (decision.outcome != "deny") is v["expect_allowed"], decision.reason
    if not v["expect_allowed"]:
        assert decision.code == "scope_denied"


# -------------------------------------------------------------- voice-passkey.json

VOICE_PASSKEY = load_vectors("voice-passkey.json")
VOICE_PASSKEY_RESOLVER = resolver_for(VOICE_PASSKEY)
_FORBIDDEN_VP_DETAIL_KEYS = {"pin", "passcode", "otp_code", "raw_audio", "audio", "voiceprint"}


def _vp_assurance(amr):
    known = {m for m in amr if isinstance(m, str) and m in {"voice", "passcode", "otp"}}
    if len(known) >= 2:
        return "high"
    if "voice" in known:
        return "medium"
    if len(known) == 1:
        return "low"
    return None


@pytest.mark.parametrize("v", VOICE_PASSKEY["assurance_levels"], ids=_ids(VOICE_PASSKEY["assurance_levels"]))
def test_voice_passkey_assurance_level(v):
    assert _vp_assurance(v["amr"]) == v["expect"]


def test_voice_passkey_receipts_and_chain():
    now = VOICE_PASSKEY["now"] + len(VOICE_PASSKEY["receipts"])
    chain = [r["jws"] for r in VOICE_PASSKEY["receipts"]]
    res = verify_receipt_chain(chain, VOICE_PASSKEY_RESOLVER, now=now)
    assert res.ok, res.reason
    for r in VOICE_PASSKEY["receipts"]:
        payload = verify(r["jws"], VOICE_PASSKEY_RESOLVER, now=now, expect_typ="avow-receipt+jwt")["payload"]
        assert payload["outcome"] == r["expect"]["outcome"]
        detail = payload.get("detail") or {}
        assert not (_FORBIDDEN_VP_DETAIL_KEYS & set(detail.keys()))
        if "assurance" in r["expect"]:
            assert _vp_assurance(detail.get("amr") or []) == r["expect"]["assurance"]
        if "code" in r["expect"]:
            assert detail.get("code") == r["expect"]["code"]


@pytest.mark.parametrize("v", VOICE_PASSKEY["checks"], ids=_ids(VOICE_PASSKEY["checks"]))
def test_voice_passkey_check(v):
    rank = {"low": 1, "medium": 2, "high": 3}
    seen = memory_replay_store()
    for i, step in enumerate(v["steps"]):
        req, p, now = step["requirement"], step["proof"], step["now"]
        if p is None:
            got = {"ok": False, "error": "auth_required"}
        elif not isinstance(p.get("auth_ref"), str) or not p["auth_ref"].strip():
            got = {"ok": False, "error": "auth_failed"}
        elif p["auth_at"] > now + 300 or now - p["auth_at"] > req["max_age_seconds"]:
            got = {"ok": False, "error": "auth_expired"}
        else:
            unique = list(dict.fromkeys(p["amr"]))
            actual = _vp_assurance(unique)
            if any(m not in unique for m in req["required_amr"]) or actual is None:
                got = {"ok": False, "error": "auth_insufficient"}
            elif p.get("assurance") is not None and (p["assurance"] not in rank or rank[p["assurance"]] > rank[actual]):
                got = {"ok": False, "error": "auth_insufficient"}
            elif rank[actual] < rank[req["min_assurance"]]:
                got = {"ok": False, "error": "auth_insufficient"}
            else:
                key = f"avow:vp:{len(p['auth_ref'])}:{p['auth_ref']}"
                prev = seen.put_if_absent(key, "1", p["auth_at"] + req["max_age_seconds"], now)
                got = {"ok": False, "error": "auth_replay"} if prev is not None else {"ok": True, "assurance": actual}
        assert {"step": i, **got} == {"step": i, **step["expect"]}


def test_every_vector_file_is_covered():
    import os

    from conftest import CONFORMANCE

    files = sorted(os.listdir(CONFORMANCE / "vectors"))
    assert files == sorted(
        ["verify.json", "grant-chains.json", "check-action.json", "receipt-chains.json", "hash.json", "tools.json", "limits.json", "actions.json", "witnessed-receipts.json", "banking.json", "voice-passkey.json"]
    )


# ------------------------------------------------------------------ banking.json (AP-0005, draft)

from avow import AvowError as _AvowError, check_transaction, party_hash, transaction_hash  # noqa: E402

BANKING = load_vectors("banking.json")


@pytest.mark.parametrize("v", BANKING["vectors"], ids=_ids(BANKING["vectors"]))
def test_banking(v):
    replay = memory_replay_store()
    for n in v.get("used_nonces", []):
        replay.put_if_absent(f"avow:txn:{n}", "used", BANKING["now"] + 7200, BANKING["now"])
    revoked = v.get("revoked", [])
    r = check_transaction(
        v["txn"],
        submission=v["submission"],
        approvals=v.get("approvals"),
        grants=v.get("grants", BANKING["grants"]),
        trusted_roots=BANKING["trusted_roots"],
        resolve_key=DOMAIN_RESOLVER,
        now=v.get("now", BANKING["now"]),
        is_revoked=lambda iss, jti: any(x["iss"] == iss and x["jti"] == jti for x in revoked),
        replay=replay,
    )
    if r.ok:
        got = {"ok": True, "approvers": [a["id"] for a in r.approvers]}
    else:
        got = {"ok": False, "error": r.code}
        if r.fields:
            got["fields"] = r.fields
    assert got == v["expect"], r.reason


@pytest.mark.parametrize("v", BANKING["txn_hashes"], ids=_ids(BANKING["txn_hashes"]))
def test_txn_hash(v):
    if v.get("expect_error"):
        with pytest.raises(_AvowError) as e:
            transaction_hash(v["txn"])
        assert e.value.code == v["expect_error"]
    else:
        assert transaction_hash(v["txn"]) == v["expect"]


@pytest.mark.parametrize("v", BANKING["party_hashes"], ids=_ids(BANKING["party_hashes"]))
def test_party_hash(v):
    assert party_hash(v["type"], v["value"], v["nonce"]) == v["expect"]
