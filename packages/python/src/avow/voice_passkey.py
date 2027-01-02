"""Reusable HTTP client for Voice Passkey services and AP-0004 proof validation.

Configures any provider URL at runtime (never hardcodes a server):

    from avow import VoicePasskeyClient

    client = VoicePasskeyClient(base_url=os.environ["VOICE_PASSKEY_BASE_URL"], api_key=os.getenv("VOICE_PASSKEY_API_KEY"))
    client.enrol(client_id="clinic-1", caller_ref="+15550100")
    result = client.verify(client_id="clinic-1", caller_ref="+15550100", min_assurance="medium")
    print(result.proof)  # VoicePasskeyProof(amr=('voice',), assurance='medium', auth_ref=..., auth_at=...)

Does not implement biometric storage or voice recognition itself — it is a lightweight client
wrapper that handles HTTP requests, headers, timeouts, errors, and AP-0004 proof checks.
"""
from __future__ import annotations

import json
import math
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .constants import MAX_IAT_SKEW_SECONDS
from .encoding import now_seconds

KNOWN_AMR = frozenset({"voice", "passcode", "otp"})
_ASSURANCE_RANK = {"low": 1, "medium": 2, "high": 3}
_FORBIDDEN_PROOF_KEYS = frozenset({"pin", "passcode", "otp_code", "raw_audio", "audio", "voiceprint", "template"})

DEFAULT_PATHS: Dict[str, str] = {
    "enrol": "/v1/voice-passkey/enrol",
    "verify": "/v1/voice-passkey/verify",
    "status": "/v1/voice-passkey/status",
    "revoke": "/v1/voice-passkey/revoke",
}

Transport = Callable[[str, str, Dict[str, str], Optional[bytes], float], Tuple[int, bytes]]


class VoicePasskeyError(Exception):
    """Error raised for invalid configuration, HTTP/network failures, or invalid AP-0004 proofs."""

    def __init__(self, code: str, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status

    def __repr__(self) -> str:
        return f"VoicePasskeyError({self.code!r}, {self.message!r}, status={self.status!r})"


@dataclass(frozen=True)
class VoicePasskeyProof:
    """Validated non-secret AP-0004 Voice Passkey proof (no raw PIN, OTP, or audio)."""

    amr: Tuple[str, ...]
    assurance: str
    auth_ref: str
    auth_at: int

    def to_detail(self) -> Dict[str, Any]:
        """Return a Receipt `detail`-ready dict matching AP-0004 §4."""
        return {
            "amr": list(self.amr),
            "assurance": self.assurance,
            "auth_ref": self.auth_ref,
            "auth_at": self.auth_at,
        }


@dataclass(frozen=True)
class EnrolResult:
    ok: bool
    enrolled: bool
    client_id: str
    caller_ref: str
    status: str = "enrolled"
    detail: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    match: bool
    proof: Optional[VoicePasskeyProof] = None
    score: Optional[float] = None
    code: Optional[str] = None
    message: str = ""


@dataclass(frozen=True)
class StatusResult:
    ok: bool
    enrolled: bool
    client_id: str
    caller_ref: str
    locked: bool = False
    failed_attempts: int = 0
    detail: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RevokeResult:
    ok: bool
    revoked: bool
    client_id: str
    caller_ref: str
    message: str = ""


def compute_assurance(amr: Sequence[str]) -> Optional[str]:
    """Derive the AP-0004 assurance level from unique known `amr` values."""
    known = {m for m in amr if isinstance(m, str) and m in KNOWN_AMR}
    if len(known) >= 2:
        return "high"
    if "voice" in known:
        return "medium"
    if len(known) == 1:
        return "low"
    return None


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def validate_voice_passkey_proof(
    raw: Any,
    *,
    required_amr: Sequence[str] = (),
    min_assurance: Optional[str] = None,
    max_age_seconds: int = 300,
    now: Optional[float] = None,
    skew_seconds: int = MAX_IAT_SKEW_SECONDS,
) -> VoicePasskeyProof:
    """Validate an AP-0004 proof dictionary returned by a Voice Passkey verify endpoint.

    Raises VoicePasskeyError on missing, malformed, secret-bearing, spoofed, insufficient,
    expired, or future-skewed proof data.
    """
    if not isinstance(raw, Mapping):
        raise VoicePasskeyError("auth_required", "Verification response did not include an AP-0004 proof")

    leaked = sorted(_FORBIDDEN_PROOF_KEYS & set(raw.keys()))
    if leaked:
        raise VoicePasskeyError(
            "invalid_proof",
            f"Proof must not include sensitive raw field(s): {', '.join(leaked)}",
        )

    auth_ref = raw.get("auth_ref")
    if not isinstance(auth_ref, str) or not auth_ref.strip():
        raise VoicePasskeyError("auth_failed", "Proof is missing a non-empty auth_ref")

    auth_at = raw.get("auth_at")
    if not _is_finite_number(auth_at):
        raise VoicePasskeyError("auth_failed", "Proof is missing a numeric auth_at timestamp")
    auth_at_num = float(auth_at)

    if not isinstance(max_age_seconds, int) or isinstance(max_age_seconds, bool) or max_age_seconds <= 0:
        raise ValueError("max_age_seconds must be a positive integer")

    ts = now_seconds() if now is None else float(now)
    if auth_at_num > ts + skew_seconds:
        raise VoicePasskeyError(
            "auth_expired",
            f"Proof auth_at is {int(auth_at_num - ts)}s in the future (max skew {skew_seconds}s)",
        )
    if ts - auth_at_num > max_age_seconds:
        raise VoicePasskeyError(
            "auth_expired",
            f"Proof is {int(ts - auth_at_num)}s old (max {max_age_seconds}s)",
        )

    amr_raw = raw.get("amr")
    if not isinstance(amr_raw, (list, tuple)) or isinstance(amr_raw, (str, bytes)):
        raise VoicePasskeyError("auth_insufficient", "Proof amr must be a list of method strings")

    unique_amr: List[str] = []
    for method in amr_raw:
        if isinstance(method, str) and method and method not in unique_amr:
            unique_amr.append(method)

    missing = [m for m in required_amr if m not in unique_amr]
    if missing:
        raise VoicePasskeyError(
            "auth_insufficient",
            f"Proof is missing required amr method(s): {', '.join(missing)}",
        )

    actual_level = compute_assurance(unique_amr)
    if actual_level is None:
        raise VoicePasskeyError("auth_insufficient", "Proof contains no recognised amr methods")

    claimed = raw.get("assurance")
    if claimed is not None:
        if claimed not in _ASSURANCE_RANK:
            raise VoicePasskeyError("auth_insufficient", f"Proof has unknown assurance level {claimed!r}")
        if _ASSURANCE_RANK[claimed] > _ASSURANCE_RANK[actual_level]:
            raise VoicePasskeyError(
                "auth_insufficient",
                f"Claimed assurance {claimed!r} exceeds {actual_level!r} justified by amr",
            )

    if min_assurance is not None:
        if min_assurance not in _ASSURANCE_RANK:
            raise ValueError(f"min_assurance must be one of {sorted(_ASSURANCE_RANK)} (got {min_assurance!r})")
        if _ASSURANCE_RANK[actual_level] < _ASSURANCE_RANK[min_assurance]:
            raise VoicePasskeyError(
                "auth_insufficient",
                f"Proof assurance {actual_level!r} is below required {min_assurance!r}",
            )

    return VoicePasskeyProof(
        amr=tuple(m for m in unique_amr if m in KNOWN_AMR),
        assurance=actual_level,
        auth_ref=auth_ref.strip(),
        auth_at=int(auth_at_num),
    )


def _validate_base_url(base_url: str) -> str:
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url is required and must be an http:// or https:// URL")
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"base_url must be a valid http:// or https:// URL (got {base_url!r})")
    return cleaned


def _urllib_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    timeout: float,
) -> Tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except (TimeoutError, socket.timeout) as err:
        raise VoicePasskeyError("timeout", f"Voice Passkey request timed out after {timeout}s") from err
    except urllib.error.URLError as err:
        if isinstance(err.reason, (TimeoutError, socket.timeout)):
            raise VoicePasskeyError("timeout", f"Voice Passkey request timed out after {timeout}s") from err
        raise VoicePasskeyError("network_error", f"Voice Passkey request failed: {err.reason}") from err
    except OSError as err:
        raise VoicePasskeyError("network_error", f"Voice Passkey request failed: {err}") from err


def _require_non_empty(name: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


class VoicePasskeyClient:
    """Client for a configurable Voice Passkey HTTP service (no hardcoded server URL)."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        timeout: float = 10.0,
        paths: Optional[Mapping[str, str]] = None,
        transport: Optional[Transport] = None,
        max_age_seconds: int = 300,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.base_url = _validate_base_url(base_url)
        if not _is_finite_number(timeout) or float(timeout) <= 0:
            raise ValueError("timeout must be a positive number of seconds")
        if not isinstance(max_age_seconds, int) or isinstance(max_age_seconds, bool) or max_age_seconds <= 0:
            raise ValueError("max_age_seconds must be a positive integer")
        self.api_key = api_key
        self.default_headers = dict(headers or {})
        self.timeout = float(timeout)
        self.paths = {**DEFAULT_PATHS, **dict(paths or {})}
        self._transport = transport or _urllib_transport
        self.max_age_seconds = max_age_seconds
        self._clock = clock or now_seconds

    def _build_headers(self, *, has_body: bool) -> Dict[str, str]:
        out: Dict[str, str] = {"Accept": "application/json"}
        if has_body:
            out["Content-Type"] = "application/json"
        if self.api_key:
            out["Authorization"] = f"Bearer {self.api_key}"
        out.update(self.default_headers)
        return out

    def _request_json(
        self,
        method: str,
        route_key: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        query: Optional[Mapping[str, str]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        path = self.paths[route_key]
        if not path.startswith("/"):
            path = "/" + path
        url = self.base_url + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = self._build_headers(has_body=body is not None)
        status, raw = self._transport(method, url, headers, body, self.timeout)

        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, ValueError) as err:
            raise VoicePasskeyError(
                "invalid_response",
                f"Voice Passkey server returned non-JSON response (HTTP {status})",
                status=status,
            ) from err

        if not isinstance(data, dict):
            raise VoicePasskeyError(
                "invalid_response",
                f"Voice Passkey server response must be a JSON object (HTTP {status})",
                status=status,
            )

        if status >= 500:
            code = str(data.get("code") or "server_error")
            msg = str(data.get("message") or data.get("error") or f"Voice Passkey server error (HTTP {status})")
            raise VoicePasskeyError(code, msg, status=status)

        return status, data

    def enrol(
        self,
        client_id: str,
        caller_ref: str,
        *,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> EnrolResult:
        """Enrol a caller profile with the configured Voice Passkey service."""
        cid = _require_non_empty("client_id", client_id)
        cref = _require_non_empty("caller_ref", caller_ref)
        body: Dict[str, Any] = {"client_id": cid, "caller_ref": cref}
        if metadata is not None:
            body["metadata"] = dict(metadata)
        status, data = self._request_json("POST", "enrol", payload=body)
        if status >= 400 or data.get("ok") is False:
            raise VoicePasskeyError(
                str(data.get("code") or "enrol_failed"),
                str(data.get("message") or data.get("error") or f"Enrol failed (HTTP {status})"),
                status=status,
            )
        return EnrolResult(
            ok=True,
            enrolled=bool(data.get("enrolled", True)),
            client_id=cid,
            caller_ref=cref,
            status=str(data.get("status") or "enrolled"),
            detail={k: v for k, v in data.items() if k not in ("ok", "enrolled", "status")},
        )

    def verify(
        self,
        client_id: str,
        caller_ref: str,
        *,
        challenge_ref: Optional[str] = None,
        amr: Optional[Sequence[str]] = None,
        required_amr: Sequence[str] = (),
        min_assurance: Optional[str] = None,
        max_age_seconds: Optional[int] = None,
    ) -> VerifyResult:
        """Verify a caller and validate the returned AP-0004 proof."""
        cid = _require_non_empty("client_id", client_id)
        cref = _require_non_empty("caller_ref", caller_ref)
        body: Dict[str, Any] = {"client_id": cid, "caller_ref": cref}
        if challenge_ref is not None:
            body["challenge_ref"] = challenge_ref
        if amr is not None:
            body["amr"] = list(amr)
        status, data = self._request_json("POST", "verify", payload=body)

        if status >= 400 or data.get("ok") is False or data.get("match") is False:
            return VerifyResult(
                ok=False,
                match=False,
                proof=None,
                score=float(data["score"]) if _is_finite_number(data.get("score")) else None,
                code=str(data.get("code") or "auth_failed"),
                message=str(data.get("message") or data.get("error") or f"Verification failed (HTTP {status})"),
            )

        proof = validate_voice_passkey_proof(
            data.get("proof"),
            required_amr=required_amr,
            min_assurance=min_assurance,
            max_age_seconds=self.max_age_seconds if max_age_seconds is None else max_age_seconds,
            now=self._clock(),
        )
        return VerifyResult(
            ok=True,
            match=True,
            proof=proof,
            score=float(data["score"]) if _is_finite_number(data.get("score")) else None,
            message=str(data.get("message") or "Voice Passkey verified."),
        )

    def status(self, client_id: str, caller_ref: str) -> StatusResult:
        """Check whether a caller is enrolled or temporarily locked."""
        cid = _require_non_empty("client_id", client_id)
        cref = _require_non_empty("caller_ref", caller_ref)
        status_code, data = self._request_json("GET", "status", query={"client_id": cid, "caller_ref": cref})
        if status_code >= 400 or data.get("ok") is False:
            raise VoicePasskeyError(
                str(data.get("code") or "status_failed"),
                str(data.get("message") or data.get("error") or f"Status check failed (HTTP {status_code})"),
                status=status_code,
            )
        return StatusResult(
            ok=True,
            enrolled=bool(data.get("enrolled", False)),
            client_id=cid,
            caller_ref=cref,
            locked=bool(data.get("locked", False)),
            failed_attempts=int(data.get("failed_attempts") or 0),
            detail={k: v for k, v in data.items() if k not in ("ok", "enrolled", "locked", "failed_attempts")},
        )

    def revoke(self, client_id: str, caller_ref: str) -> RevokeResult:
        """Revoke or remove a caller's Voice Passkey enrolment."""
        cid = _require_non_empty("client_id", client_id)
        cref = _require_non_empty("caller_ref", caller_ref)
        status_code, data = self._request_json("POST", "revoke", payload={"client_id": cid, "caller_ref": cref})
        if status_code >= 400 or data.get("ok") is False:
            raise VoicePasskeyError(
                str(data.get("code") or "revoke_failed"),
                str(data.get("message") or data.get("error") or f"Revoke failed (HTTP {status_code})"),
                status=status_code,
            )
        return RevokeResult(
            ok=True,
            revoked=bool(data.get("revoked", True)),
            client_id=cid,
            caller_ref=cref,
            message=str(data.get("message") or "Voice Passkey revoked."),
        )
