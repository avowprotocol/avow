"""Tests for avow.registry.RegistryClient."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

import pytest

from avow import DEFAULT_REGISTRY_URL, RegistryClient, RegistryError


def make_client(routes: Dict[Tuple[str, str], Tuple[int, Any]]):
    calls: List[Dict[str, Any]] = []

    def transport(method: str, url: str, body: Optional[bytes], headers: Dict[str, str]) -> Tuple[int, bytes]:
        calls.append({"method": method, "url": url, "body": json.loads(body) if body else None, "headers": headers})
        path = url.removeprefix(DEFAULT_REGISTRY_URL) if url.startswith(DEFAULT_REGISTRY_URL) else url
        key = (method, path)
        if key not in routes:
            return 404, json.dumps({"error": "not_found"}).encode("utf-8")
        status, payload = routes[key]
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        return status, raw

    return RegistryClient(request=transport), calls


def test_rejects_invalid_base_url():
    for bad in ("", "ftp://example.com", "avowprotocol.dev", "https://"):
        with pytest.raises(ValueError):
            RegistryClient(bad)


def test_strips_trailing_slash():
    client, calls = make_client({("GET", "https://reg.example/health"): (200, {"ok": True})})
    client.base_url = "https://reg.example"
    assert client.health() == {"ok": True}
    assert calls[0]["url"] == "https://reg.example/health"


def test_cards_and_discovery():
    agent_id = "avow:clinic.example:agent:mira"
    encoded = "avow%3Aclinic.example%3Aagent%3Amira"
    client, calls = make_client({
        ("POST", "/api/v1/cards"): (201, {"id": agent_id, "level": "L0"}),
        ("GET", f"/api/v1/cards/{encoded}"): (200, {"agent": {"id": agent_id}, "reports": 0}),
        ("GET", "/api/v1/agents?domain=clinic.example&limit=5"): (200, {"agents": [{"id": agent_id}]}),
    })

    reg = client.register_card("card.jws.sig", jwks={"keys": [{"kty": "OKP"}]})
    assert reg["level"] == "L0"
    assert calls[0]["body"] == {"jws": "card.jws.sig", "jwks": {"keys": [{"kty": "OKP"}]}}
    assert calls[0]["headers"]["content-type"] == "application/json"

    assert client.get_card(agent_id)["agent"]["id"] == agent_id
    assert client.get_card("avow:clinic.example:agent:missing") is None

    found = client.find_agents(domain="clinic.example", limit=5)
    assert len(found["agents"]) == 1

    with pytest.raises(ValueError):
        client.find_agents()


def test_intents_verify_and_private_code_history():
    client, calls = make_client({
        ("POST", "/api/v1/intents"): (201, {"code": "482913", "spoken": "482 913"}),
        ("GET", "/api/v1/verify/code/482913"): (200, {"status": "valid"}),
        ("POST", "/api/v1/verify"): (200, {"valid": True}),
        ("GET", "/api/v1/codes?limit=10&before=1700000000"): (200, {"codes": []}),
    })

    assert client.register_intent("intent.jws.sig")["code"] == "482913"
    assert client.lookup_code("482 913")["status"] == "valid"
    assert client.lookup_code("999-999") is None

    with pytest.raises(ValueError):
        client.lookup_code("12345")

    assert client.verify_jws("any.jws.sig")["valid"] is True
    assert client.list_codes("req.jws.sig", limit=10, before=1700000000) == {"codes": []}
    assert calls[-1]["headers"]["authorization"] == "Avow req.jws.sig"


def test_revocations_log_heads_receipts_and_reports():
    client, calls = make_client({
        ("GET", "/.well-known/avow/jwks.json"): (200, {"keys": []}),
        ("POST", "/api/v1/revocations/sync"): (200, {"revoked": 2}),
        ("POST", "/api/v1/log-heads"): (201, {"seq": 5, "hash": "sha256:abc"}),
        ("GET", "/api/v1/log-heads?log=avow%3Aclinic.example%3Aorg%3Aclinic"): (200, {"seq": 5}),
        ("POST", "/api/v1/receipts/check"): (200, {"ok": True, "matches_published_head": True}),
        ("POST", "/api/v1/reports"): (201, {"ok": True}),
    })

    assert client.jwks() == {"keys": []}
    assert client.sync_revocations("  Clinic.Example ")["revoked"] == 2
    assert calls[1]["body"] == {"domain": "clinic.example"}

    assert client.publish_log_head("r5.jws.sig")["seq"] == 5
    assert client.get_log_head("avow:clinic.example:org:clinic")["seq"] == 5
    assert client.get_log_head("avow:clinic.example:org:missing") is None

    assert client.check_receipts(["r1.jws.sig"])["matches_published_head"] is True
    with pytest.raises(ValueError):
        client.check_receipts([])
    with pytest.raises(ValueError):
        client.check_receipts(["r"] * 1001)

    assert client.report("482913", "scam", detail="suspicious", from_number="+919876543210")["ok"] is True
    assert calls[-1]["body"] == {
        "target": "482913",
        "reason": "scam",
        "detail": "suspicious",
        "from": "+919876543210",
    }


def test_error_handling():
    client, _ = make_client({
        ("POST", "/api/v1/intents"): (403, {"error": "purpose_not_allowed", "detail": "not in card"}),
        ("GET", "/health"): (500, b"not json"),
    })

    with pytest.raises(RegistryError) as err:
        client.register_intent("bad.jws.sig")
    assert err.value.status == 403
    assert err.value.code == "purpose_not_allowed"
    assert err.value.detail == "not in card"

    with pytest.raises(RegistryError) as bad_json:
        client.health()
    assert bad_json.value.status == 500
    assert bad_json.value.code == "bad_response"


def test_network_error_wrapped():
    def boom(method, url, body, headers):
        raise OSError("connection refused")

    client = RegistryClient("https://reg.example", request=boom)
    with pytest.raises(RegistryError) as err:
        client.health()
    assert err.value.status == 0
    assert err.value.code == "network_error"
