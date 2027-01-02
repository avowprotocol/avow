"""Gateways, key custody and witnessed receipts (AP-0002), mirroring packages/sdk/test/gateway.test.ts."""
from __future__ import annotations

import pytest

from avow import (
    STATUS_TEXT,
    AvowError,
    card_key_resolver,
    create_card,
    create_receipt,
    create_witnessed_receipt,
    decode,
    generate_key_pair,
    static_resolver,
    status_label,
    trust_label,
    verify,
    verify_receipt_chain,
    verify_witnessed_receipt,
)

NOW = 1796113800
PLATFORM = "avow:platform.example:org:platform"
GATEWAY = "avow:platform.example:machine:voice-gw"
OTHER_GATEWAY = "avow:platform.example:machine:other-gw"
CLINIC = "avow:clinic.example:org:clinic"
AGENT = "avow:clinic.example:agent:priya"


def signer(iss):
    k = generate_key_pair()
    return {"private_jwk": k["private_jwk"], "public_jwk": k["public_jwk"], "kid": k["kid"], "iss": iss}


def setup(gateway=None, agent=None, gateway_key_in_domain=False, drop=()):
    platform, clinic, gw = signer(PLATFORM), signer(CLINIC), signer(GATEWAY)
    resolve = static_resolver({
        "platform.example": [platform["public_jwk"]] + ([gw["public_jwk"]] if gateway_key_in_domain else []),
        "clinic.example": [clinic["public_jwk"]],
    })
    gw_payload = {
        "iat": NOW - 86400, "sub": GATEWAY, "kind": "machine", "name": "Platform voice gateway",
        "operator": {"id": PLATFORM, "name": "Platform Ltd"}, "ai": False, "purposes": ["appointment"],
        "max_scopes": ["call.place"], "gateway": {"channels": ["voice", "whatsapp"], "mode": "hook"},
    }
    if not gateway_key_in_domain:
        gw_payload["keys"] = {"keys": [gw["public_jwk"]]}
    gw_payload.update(gateway or {})
    agent_payload = {
        "iat": NOW - 86400, "sub": AGENT, "kind": "agent", "name": "Priya",
        "operator": {"id": CLINIC, "name": "Green Leaf Clinic"}, "ai": True, "purposes": ["appointment"],
        "max_scopes": ["call.place", "message.send", "booking.create"], "custody": {"gateway": GATEWAY},
    }
    agent_payload.update(agent or {})
    for key in drop:
        gw_payload.pop(key, None)
        agent_payload.pop(key, None)
    gateway_card = create_card(gw_payload, platform)
    subject_card = create_card(agent_payload, clinic)

    def witness(prev=None, **extra):
        p = {"iat": NOW, "subject": AGENT, "action": "message.send:whatsapp", "outcome": "done", **extra}
        return create_witnessed_receipt(p, gw, prev)

    def check(jws, **kw):
        return verify_witnessed_receipt(jws, resolve, kw.get("gateway_card", gateway_card), subject_card, now=NOW)

    return {"gw": gw, "resolve": resolve, "gateway_card": gateway_card, "witness": witness, "check": check, "platform": platform}


def test_valid_witnessed_receipt():
    s = setup()
    jws = s["witness"]()
    r = s["check"](jws)
    assert r["ok"] and r["label"] == "wrapped" and r["gateway"] == GATEWAY and r["subject"] == AGENT
    assert r["gateway_operator"]["name"] == "Platform Ltd"
    p = decode(jws)["payload"]
    assert (p["iss"], p["log"], p["subject"], p["seq"]) == (GATEWAY, GATEWAY, AGENT, 1)


def test_gateway_key_from_domain():
    s = setup(gateway_key_in_domain=True)
    assert s["check"](s["witness"]())["ok"]


def test_agent_with_own_key_listing_gateway():
    s = setup(agent={"gateways": [OTHER_GATEWAY, GATEWAY]}, drop=("custody",))
    assert s["check"](s["witness"]())["ok"]


def test_chain_in_gateway_log():
    s = setup()
    r1 = s["witness"](action="call.start")
    r2 = s["witness"](r1, action="booking.create", outcome="denied")
    r3 = s["witness"](r2, action="call.end")
    gw_card = verify(s["gateway_card"], s["resolve"], now=NOW, expect_typ="avow-card+jwt")["payload"]
    keys = card_key_resolver(gw_card, s["resolve"])
    assert verify_receipt_chain([r1, r2, r3], keys, now=NOW).ok
    broken = verify_receipt_chain([r1, r3], keys, now=NOW)
    assert not broken.ok and broken.code == "seq_gap"


@pytest.mark.parametrize(
    "kw",
    [
        {"agent": {"custody": {"gateway": OTHER_GATEWAY}}},
        {"drop": ("custody",)},
    ],
)
def test_agent_does_not_name_this_gateway(kw):
    s = setup(**kw)
    assert s["check"](s["witness"]())["code"] == "not_a_gateway"


def test_card_without_gateway_field():
    s = setup(drop=("gateway",))
    assert s["check"](s["witness"]())["code"] == "not_a_gateway"


def test_sip_gateway_only_sees_call_start_and_end():
    s = setup(gateway={"gateway": {"channels": ["voice"], "mode": "sip"}})
    assert s["check"](s["witness"](action="call.start"))["ok"]
    assert s["check"](s["witness"](action="booking.create"))["code"] == "not_seen_by_gateway"


def test_subject_mismatch():
    s = setup()
    assert s["check"](s["witness"](subject="avow:clinic.example:agent:ravi"))["code"] == "sub_mismatch"


def test_no_subject_and_forged_signer():
    s = setup()
    plain = create_receipt({"iat": NOW, "action": "call.start", "outcome": "done"}, s["gw"])
    assert s["check"](plain)["code"] == "invalid_payload"
    forged = create_witnessed_receipt({"iat": NOW, "subject": AGENT, "action": "call.start", "outcome": "done"}, signer(GATEWAY))
    assert s["check"](forged)["code"] == "unknown_key"


def test_gateway_card_from_wrong_signer():
    s = setup()
    fake = dict(decode(s["gateway_card"])["payload"])
    fake.pop("jti")
    fake_card = create_card(fake, signer(PLATFORM))
    assert s["check"](s["witness"](), gateway_card=fake_card)["code"] == "unknown_key"


def test_create_witnessed_receipt_rules():
    s = setup()
    with pytest.raises(AvowError) as e:
        create_witnessed_receipt({"action": "call.start", "outcome": "done"}, s["gw"])
    assert e.value.code == "invalid_payload"
    with pytest.raises(AvowError) as e:
        create_witnessed_receipt({"subject": AGENT, "log": AGENT, "action": "call.start", "outcome": "done"}, s["gw"])
    assert e.value.code == "log_mismatch"
    with pytest.raises(AvowError) as e:
        create_witnessed_receipt({"subject": GATEWAY, "action": "call.start", "outcome": "done"}, s["gw"])
    assert e.value.code == "invalid_payload"


@pytest.mark.parametrize(
    "extra,kind,match",
    [
        ({"gateway": {"channels": ["voice"], "mode": "hook"}}, "agent", 'only allowed on a card of kind "machine"'),
        ({"gateway": {"channels": [], "mode": "hook"}}, "machine", "at least one channel"),
        ({"gateway": {"channels": ["fax"], "mode": "hook"}}, "machine", "expected one of"),
        ({"gateway": {"channels": ["voice"], "mode": "tap"}}, "machine", "mode"),
        ({"custody": {"gateway": "avow:platform.example:agent:x"}}, "agent", 'kind "machine"'),
        ({"gateways": [GATEWAY, GATEWAY]}, "agent", "repeat"),
        ({"gateways": []}, "agent", "1 to 16"),
    ],
)
def test_card_field_validation(extra, kind, match):
    op = signer(PLATFORM)
    payload = {
        "sub": GATEWAY if kind == "machine" else "avow:platform.example:agent:a", "kind": kind, "name": "x",
        "operator": {"id": PLATFORM}, "ai": False, "purposes": ["appointment"], "max_scopes": ["call.place"], **extra,
    }
    with pytest.raises(AvowError, match=match):
        create_card(payload, op)


def test_valid_proxy_gateway_card():
    assert create_card(
        {"sub": GATEWAY, "kind": "machine", "name": "x", "operator": {"id": PLATFORM}, "ai": False,
         "purposes": ["appointment"], "max_scopes": ["call.place"], "gateway": {"channels": ["voice", "mcp"], "mode": "proxy"}},
        signer(PLATFORM),
    )


def test_labels():
    card = {"sub": AGENT}
    assert trust_label(card) == {"label": "verified"}
    assert trust_label({**card, "gateways": [GATEWAY]}) == {"label": "verified"}
    assert trust_label({**card, "custody": {"gateway": GATEWAY}}) == {"label": "wrapped", "gateway": GATEWAY}
    assert status_label() == "unverified"
    assert status_label(card) == "verified"
    assert status_label({**card, "custody": {"gateway": GATEWAY}}) == "wrapped"
    assert status_label(card, revoked=True) == "reported"
    assert status_label(card, stopped=True) == "reported"
    assert status_label(reported=True) == "reported"
    assert "does not mean it is bad" in STATUS_TEXT["unverified"]["meaning"]
