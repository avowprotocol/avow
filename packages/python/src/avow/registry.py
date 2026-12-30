"""Client for an Avow registry (``apps/registry`` / ``https://avowprotocol.dev``).

Uses the Python standard library only (``urllib``), refuses HTTP redirects and caps
response sizes at ``MAX_RESPONSE_BYTES``. Pass a custom ``request`` callable for tests
or custom transports (e.g. ``httpx``, ``requests``):

    request(method, url, body_bytes_or_none, headers) -> (status, response_bytes)
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from .resolvers import MAX_FETCH_BYTES, _NoRedirect

DEFAULT_REGISTRY_URL = "https://avowprotocol.dev"
MAX_RESPONSE_BYTES = MAX_FETCH_BYTES

#: Transport callable: (method, url, body, headers) -> (status_code, response_bytes).
HttpTransport = Callable[[str, str, Optional[bytes], Dict[str, str]], Tuple[int, bytes]]

_SIX_DIGITS = re.compile(r"^\d{6}$")
_opener = urllib.request.build_opener(_NoRedirect)


class RegistryError(Exception):
    """Raised when an Avow registry answers with an error or an unexpected payload."""

    def __init__(self, status: int, code: str, detail: str = "", body: Any = None) -> None:
        message = f"{code} (HTTP {status}): {detail}" if detail else f"{code} (HTTP {status})"
        super().__init__(message)
        self.status = status
        self.code = code
        self.detail = detail
        self.body = body

    def __repr__(self) -> str:
        return f"RegistryError({self.status!r}, {self.code!r}, {self.detail!r})"


def _urllib_request(
    method: str,
    url: str,
    body: Optional[bytes],
    headers: Dict[str, str],
    timeout: float = 10.0,
) -> Tuple[int, bytes]:
    req = urllib.request.Request(
        url,
        data=body,
        method=method,
        headers={"user-agent": "avow-python", **headers},
    )
    try:
        with _opener.open(req, timeout=timeout) as res:  # noqa: S310 (configured registry URL)
            raw = res.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise RegistryError(502, "response_too_large", f"{url} answered more than {MAX_RESPONSE_BYTES} bytes")
            return res.status, raw
    except urllib.error.HTTPError as e:
        return e.code, e.read(MAX_RESPONSE_BYTES) if e.fp is not None else b""


def _decode_json(status: int, raw: bytes, url: str) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        raise RegistryError(status, "bad_response", f"{url} did not return valid JSON") from None


def _raise_for_status(status: int, data: Any, url: str) -> None:
    if isinstance(data, dict):
        code = str(data.get("error") or data.get("status") or "registry_error")
        detail = str(data.get("detail") or data.get("message") or "")
        raise RegistryError(status, code, detail, body=data)
    raise RegistryError(status, "registry_error", f"{url} answered HTTP {status}", body=data)


class RegistryClient:
    """Synchronous client for the public Avow registry HTTP API (``/api/v1/*``)."""

    def __init__(
        self,
        base_url: str = DEFAULT_REGISTRY_URL,
        *,
        timeout: float = 10.0,
        request: Optional[HttpTransport] = None,
    ) -> None:
        cleaned = base_url.strip().rstrip("/")
        parsed = urllib.parse.urlsplit(cleaned)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError(f"invalid registry URL: {base_url!r}")
        self.base_url = cleaned
        self.timeout = timeout
        self._request: HttpTransport = request or (
            lambda method, url, body, headers: _urllib_request(method, url, body, headers, timeout=self.timeout)
        )

    def _call(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Mapping[str, Any]] = None,
        json_body: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        allow_404: bool = False,
    ) -> Any:
        url = self.base_url + path
        if query:
            pairs = [(k, str(v)) for k, v in query.items() if v is not None]
            if pairs:
                url = f"{url}?{urllib.parse.urlencode(pairs)}"

        req_headers: Dict[str, str] = {"accept": "application/json", **(dict(headers) if headers else {})}
        body_bytes: Optional[bytes] = None
        if json_body is not None:
            body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            req_headers["content-type"] = "application/json"

        try:
            status, raw = self._request(method, url, body_bytes, req_headers)
        except RegistryError:
            raise
        except Exception as err:
            raise RegistryError(0, "network_error", f"could not reach {url}: {err}") from None

        if allow_404 and status == 404:
            return None

        data = _decode_json(status, raw, url)
        if not (200 <= status < 300):
            _raise_for_status(status, data, url)
        return data

    # -- Service metadata ------------------------------------------------------------------

    def health(self) -> Dict[str, Any]:
        """``GET /health``."""
        return self._call("GET", "/health")

    def jwks(self) -> Dict[str, Any]:
        """``GET /.well-known/avow/jwks.json``."""
        return self._call("GET", "/.well-known/avow/jwks.json")

    # -- Agent Cards & discovery -----------------------------------------------------------

    def register_card(self, card_jws: str, *, jwks: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """``POST /api/v1/cards``. Pass ``jwks`` only for self-asserted (L0) registration."""
        body: Dict[str, Any] = {"jws": card_jws}
        if jwks is not None:
            body["jwks"] = dict(jwks)
        return self._call("POST", "/api/v1/cards", json_body=body)

    def get_card(self, agent_id: str) -> Optional[Dict[str, Any]]:
        """``GET /api/v1/cards/:id``. Returns ``None`` if not registered."""
        encoded = urllib.parse.quote(agent_id, safe="")
        return self._call("GET", f"/api/v1/cards/{encoded}", allow_404=True)

    def find_agents(
        self,
        *,
        domain: Optional[str] = None,
        number: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        """``GET /api/v1/agents`` by operator ``domain`` and/or E.164 ``number``."""
        if not domain and not number:
            raise ValueError("pass domain and/or number")
        return self._call("GET", "/api/v1/agents", query={"domain": domain, "number": number, "limit": limit})

    # -- Intents, verify codes & private code history --------------------------------------

    def register_intent(self, intent_jws: str) -> Dict[str, Any]:
        """``POST /api/v1/intents``. Returns ``{code, spoken, verify_url, expires_at}``."""
        return self._call("POST", "/api/v1/intents", json_body={"jws": intent_jws})

    def lookup_code(self, code: str) -> Optional[Dict[str, Any]]:
        """``GET /api/v1/verify/code/:code``. Spaces and dashes are ignored; ``None`` on 404."""
        digits = re.sub(r"[\s-]", "", str(code))
        if not _SIX_DIGITS.match(digits):
            raise ValueError("verify code must be exactly 6 digits")
        return self._call("GET", f"/api/v1/verify/code/{digits}", allow_404=True)

    def list_codes(
        self,
        request_jws: str,
        *,
        limit: Optional[int] = None,
        before: Optional[int] = None,
    ) -> Dict[str, Any]:
        """``GET /api/v1/codes`` using a short-lived ``avow-request+jwt`` signed by the agent key."""
        return self._call(
            "GET",
            "/api/v1/codes",
            query={"limit": limit, "before": before},
            headers={"authorization": f"Avow {request_jws}"},
        )

    def verify_jws(self, jws: str) -> Dict[str, Any]:
        """``POST /api/v1/verify``. Checks and explains any Avow compact JWS."""
        return self._call("POST", "/api/v1/verify", json_body={"jws": jws})

    # -- Revocations, log heads, receipts & reports ----------------------------------------

    def sync_revocations(self, domain: str) -> Dict[str, Any]:
        """``POST /api/v1/revocations/sync``."""
        return self._call("POST", "/api/v1/revocations/sync", json_body={"domain": domain.strip().lower()})

    def publish_log_head(self, receipt_jws: str) -> Dict[str, Any]:
        """``POST /api/v1/log-heads``."""
        return self._call("POST", "/api/v1/log-heads", json_body={"jws": receipt_jws})

    def get_log_head(self, log_id: str) -> Optional[Dict[str, Any]]:
        """``GET /api/v1/log-heads?log=...``. Returns ``None`` if no head is published yet."""
        return self._call("GET", "/api/v1/log-heads", query={"log": log_id}, allow_404=True)

    def check_receipts(self, receipts: Sequence[str]) -> Dict[str, Any]:
        """``POST /api/v1/receipts/check`` (oldest first, at most 1000)."""
        items = list(receipts)
        if not items or len(items) > 1000:
            raise ValueError("receipts must contain between 1 and 1000 JWS strings")
        return self._call("POST", "/api/v1/receipts/check", json_body={"receipts": items})

    def report(
        self,
        target: str,
        reason: str,
        *,
        detail: Optional[str] = None,
        from_number: Optional[str] = None,
    ) -> Dict[str, Any]:
        """``POST /api/v1/reports``. ``target`` is an agent Avow ID or a 6-digit verify code."""
        body: Dict[str, Any] = {"target": target, "reason": reason}
        if detail is not None:
            body["detail"] = detail
        if from_number is not None:
            body["from"] = from_number
        return self._call("POST", "/api/v1/reports", json_body=body)
