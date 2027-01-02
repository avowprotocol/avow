"""Unit tests + local HTTP mock server for avow.VoicePasskeyClient (PRJ-059-T-0070)."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

import pytest

from avow import (
    VoicePasskeyClient,
    VoicePasskeyError,
    compute_assurance,
    validate_voice_passkey_proof,
)


def start_mock_voice_passkey_server(
    *,
    expected_api_key: Optional[str] = None,
    clock=None,
) -> Tuple[ThreadingHTTPServer, str, Dict[str, Any]]:
    """Spin up a test-only HTTP mock server on 127.0.0.1 port 0 (no biometrics, no real backend)."""
    enrolled: Dict[Tuple[str, str], Dict[str, Any]] = {}
    state: Dict[str, Any] = {
        "enrolled": enrolled,
        "requests": [],
        "next_override": None,  # (status, raw_bytes)
        "delay_seconds": 0.0,
        "custom_verify_proof": None,
        "seq": 0,
    }
    now_fn = clock or time.time

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            try:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        def _json(self, code: int, obj: Dict[str, Any]) -> None:
            self._send(code, json.dumps(obj).encode("utf-8"))

        def _auth_ok(self) -> bool:
            if not expected_api_key:
                return True
            return self.headers.get("Authorization") == f"Bearer {expected_api_key}"

        def _handle(self, method: str) -> None:
            parsed = urlsplit(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(n) if n > 0 else b""
            state["requests"].append({
                "method": method,
                "path": parsed.path,
                "headers": dict(self.headers),
                "body": json.loads(raw_body.decode("utf-8")) if raw_body else None,
            })

            if state["delay_seconds"]:
                time.sleep(state["delay_seconds"])

            if state["next_override"] is not None:
                code, raw = state["next_override"]
                state["next_override"] = None
                return self._send(code, raw, "text/plain")

            if not self._auth_ok():
                return self._json(401, {"ok": False, "code": "unauthorized", "message": "Invalid bearer token"})

            if method == "POST" and parsed.path == "/v1/voice-passkey/enrol":
                body = json.loads(raw_body.decode("utf-8"))
                key = (body["client_id"], body["caller_ref"])
                enrolled[key] = {"locked": False, "failed_attempts": 0, "metadata": body.get("metadata") or {}}
                return self._json(200, {"ok": True, "enrolled": True, "status": "enrolled"})

            if method == "GET" and parsed.path == "/v1/voice-passkey/status":
                qs = parse_qs(parsed.query)
                key = (qs.get("client_id", [""])[0], qs.get("caller_ref", [""])[0])
                rec = enrolled.get(key)
                if not rec:
                    return self._json(200, {"ok": True, "enrolled": False, "locked": False, "failed_attempts": 0})
                return self._json(200, {
                    "ok": True,
                    "enrolled": True,
                    "locked": rec["locked"],
                    "failed_attempts": rec["failed_attempts"],
                })

            if method == "POST" and parsed.path == "/v1/voice-passkey/revoke":
                body = json.loads(raw_body.decode("utf-8"))
                key = (body["client_id"], body["caller_ref"])
                existed = enrolled.pop(key, None) is not None
                return self._json(200, {"ok": True, "revoked": existed, "message": "revoked" if existed else "not found"})

            if method == "POST" and parsed.path == "/v1/voice-passkey/verify":
                body = json.loads(raw_body.decode("utf-8"))
                key = (body["client_id"], body["caller_ref"])
                rec = enrolled.get(key)
                if not rec:
                    return self._json(200, {"ok": False, "match": False, "code": "not_enrolled", "message": "Caller not enrolled"})
                if rec["locked"]:
                    return self._json(200, {"ok": False, "match": False, "code": "auth_locked", "message": "Caller is temporarily locked"})
                if body["caller_ref"].endswith("-mismatch"):
                    return self._json(200, {"ok": False, "match": False, "score": 0.18, "code": "voice_mismatch", "message": "Voice did not match"})

                if state["custom_verify_proof"] is not None:
                    proof = state["custom_verify_proof"]
                    state["custom_verify_proof"] = None
                    return self._json(200, {"ok": True, "match": True, "score": 0.91, "proof": proof})

                state["seq"] += 1
                amr = body.get("amr") or ["voice"]
                return self._json(200, {
                    "ok": True,
                    "match": True,
                    "score": 0.94,
                    "proof": {
                        "amr": amr,
                        "assurance": compute_assurance(amr),
                        "auth_ref": f"vp-mock-{state['seq']:04d}",
                        "auth_at": int(now_fn()),
                    },
                })

            return self._json(404, {"ok": False, "code": "not_found", "message": f"Unknown route: {parsed.path}"})

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}", state


def test_config_validation():
    for bad in ("", "   ", "ftp://example.com", "not-a-url"):
        with pytest.raises(ValueError):
            VoicePasskeyClient(bad)
    with pytest.raises(ValueError):
        VoicePasskeyClient("https://example.test", timeout=0)
    with pytest.raises(ValueError):
        VoicePasskeyClient("https://example.test", max_age_seconds=0)


def test_enrol_status_verify_revoke_success():
    now = 1796133600
    server, url, state = start_mock_voice_passkey_server(expected_api_key="test-token-123", clock=lambda: now)
    try:
        client = VoicePasskeyClient(
            url,
            api_key="test-token-123",
            headers={"X-Tenant": "clinic-qa"},
            clock=lambda: now,
        )
        assert client.status("clinic-1", "+15550100").enrolled is False

        enrol = client.enrol("clinic-1", "+15550100", metadata={"channel": "voice"})
        assert enrol.ok and enrol.enrolled and enrol.status == "enrolled"
        assert state["requests"][-1]["headers"].get("X-Tenant") == "clinic-qa"

        st = client.status("clinic-1", "+15550100")
        assert st.enrolled is True and st.locked is False

        vr = client.verify(
            "clinic-1",
            "+15550100",
            amr=["voice", "passcode"],
            required_amr=("voice", "passcode"),
            min_assurance="high",
        )
        assert vr.ok and vr.match and vr.proof is not None
        assert vr.proof.amr == ("voice", "passcode")
        assert vr.proof.assurance == "high"
        assert vr.proof.auth_ref == "vp-mock-0001"
        assert vr.proof.auth_at == now
        assert vr.proof.to_detail() == {
            "amr": ["voice", "passcode"],
            "assurance": "high",
            "auth_ref": "vp-mock-0001",
            "auth_at": now,
        }

        rev = client.revoke("clinic-1", "+15550100")
        assert rev.ok and rev.revoked is True
        assert client.status("clinic-1", "+15550100").enrolled is False
    finally:
        server.shutdown()
        server.server_close()


def test_verify_failures_and_locked():
    now = 1796133600
    server, url, state = start_mock_voice_passkey_server(clock=lambda: now)
    try:
        client = VoicePasskeyClient(url, clock=lambda: now)

        r_un = client.verify("clinic-1", "+15550199")
        assert not r_un.ok and not r_un.match and r_un.code == "not_enrolled" and r_un.proof is None

        client.enrol("clinic-1", "+15550100-mismatch")
        r_mm = client.verify("clinic-1", "+15550100-mismatch")
        assert not r_mm.ok and not r_mm.match and r_mm.code == "voice_mismatch"

        client.enrol("clinic-1", "+15550101")
        state["enrolled"][("clinic-1", "+15550101")]["locked"] = True
        r_lk = client.verify("clinic-1", "+15550101")
        assert not r_lk.ok and r_lk.code == "auth_locked"
    finally:
        server.shutdown()
        server.server_close()


def test_proof_validation_missing_expired_spoofed_and_secret_hygiene():
    now = 1796133600
    server, url, state = start_mock_voice_passkey_server(clock=lambda: now)
    try:
        client = VoicePasskeyClient(url, max_age_seconds=300, clock=lambda: now)
        client.enrol("clinic-1", "+15550100")

        # Missing proof in response
        state["custom_verify_proof"] = None
        with pytest.raises(VoicePasskeyError) as err:
            validate_voice_passkey_proof(None, now=now)
        assert err.value.code == "auth_required"

        # Expired proof
        state["custom_verify_proof"] = {"amr": ["voice"], "assurance": "medium", "auth_ref": "vp-old", "auth_at": now - 301}
        with pytest.raises(VoicePasskeyError) as err:
            client.verify("clinic-1", "+15550100")
        assert err.value.code == "auth_expired"

        # Future-skewed proof
        state["custom_verify_proof"] = {"amr": ["voice"], "assurance": "medium", "auth_ref": "vp-fut", "auth_at": now + 301}
        with pytest.raises(VoicePasskeyError) as err:
            client.verify("clinic-1", "+15550100")
        assert err.value.code == "auth_expired"

        # Spoofed assurance level (passcode claiming high)
        state["custom_verify_proof"] = {"amr": ["passcode"], "assurance": "high", "auth_ref": "vp-spf", "auth_at": now}
        with pytest.raises(VoicePasskeyError) as err:
            client.verify("clinic-1", "+15550100", min_assurance="high")
        assert err.value.code == "auth_insufficient"

        # Secret hygiene: raw PIN / audio forbidden
        state["custom_verify_proof"] = {"amr": ["voice", "passcode"], "auth_ref": "vp-bad", "auth_at": now, "pin": "1234"}
        with pytest.raises(VoicePasskeyError) as err:
            client.verify("clinic-1", "+15550100")
        assert err.value.code == "invalid_proof"
    finally:
        server.shutdown()
        server.server_close()


def test_server_errors_non_json_timeout_and_custom_paths():
    server, url, state = start_mock_voice_passkey_server(expected_api_key="ok-key")
    try:
        # 401 unauthorized on enrol
        bad_client = VoicePasskeyClient(url, api_key="wrong-key")
        with pytest.raises(VoicePasskeyError) as err:
            bad_client.enrol("clinic-1", "+15550100")
        assert err.value.code == "unauthorized" and err.value.status == 401

        client = VoicePasskeyClient(url, api_key="ok-key", timeout=0.2)

        # HTTP 500 JSON error
        state["next_override"] = (500, json.dumps({"code": "upstream_down", "message": "boom"}).encode("utf-8"))
        with pytest.raises(VoicePasskeyError) as err:
            client.status("clinic-1", "+15550100")
        assert err.value.code == "upstream_down" and err.value.status == 500

        # Non-JSON response
        state["next_override"] = (502, b"<html>bad gateway</html>")
        with pytest.raises(VoicePasskeyError) as err:
            client.status("clinic-1", "+15550100")
        assert err.value.code == "invalid_response" and err.value.status == 502

        # Timeout
        state["delay_seconds"] = 0.6
        with pytest.raises(VoicePasskeyError) as err:
            client.status("clinic-1", "+15550100")
        assert err.value.code == "timeout"
        state["delay_seconds"] = 0.0

        # Custom endpoint paths via pluggable transport
        seen_urls = []

        def fake_transport(method, full_url, headers, body, timeout):
            seen_urls.append((method, full_url))
            return 200, json.dumps({"ok": True, "enrolled": True}).encode("utf-8")

        custom = VoicePasskeyClient(
            "https://voice.example.test",
            paths={"enrol": "/custom/enrol"},
            transport=fake_transport,
        )
        custom.enrol("clinic-1", "+15550100")
        assert seen_urls == [("POST", "https://voice.example.test/custom/enrol")]
    finally:
        server.shutdown()
        server.server_close()
