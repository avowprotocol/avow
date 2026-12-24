"""Property-based fuzz tests for Avow's JWS decoder, verifier and object validators.

Runs fast locally by default (200 examples per property). Nightly CI sets
``AVOW_FUZZ_EXAMPLES=1000`` and files an issue on any crash.

    pip install -e ".[test,fuzz]"
    python -m pytest tests/test_fuzz.py
"""
from __future__ import annotations

import base64
import json
import os
from typing import Any

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402

from avow import (  # noqa: E402
    ALL_TYPS,
    AvowError,
    canonical_json,
    decode,
    parse_avow_id,
    try_verify,
    validate_payload,
    verify_grant_chain,
    verify_receipt_chain,
)

MAX_EXAMPLES = int(os.environ.get("AVOW_FUZZ_EXAMPLES", "200"))
FUZZ_SETTINGS = settings(
    max_examples=MAX_EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)

_b64url = lambda data: base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")  # noqa: E731


def _null_resolver(iss: str, kid: str):
    return None


# Bounded recursive JSON strategy (includes non-finite floats, unicode, null bytes, deep nesting).
JSON_PRIMITIVES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**63), max_value=2**63),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=64),
)
JSON_VALUES: st.SearchStrategy[Any] = st.recursive(
    JSON_PRIMITIVES,
    lambda children: st.one_of(
        st.lists(children, max_size=6),
        st.dictionaries(st.text(max_size=24), children, max_size=8),
    ),
    max_leaves=25,
)


def _craft_jws_like() -> st.SearchStrategy[str]:
    """Strings shaped like compact JWS tokens with arbitrary header/payload/signature bytes."""
    return st.tuples(
        st.one_of(st.binary(max_size=128), JSON_VALUES.map(lambda v: json.dumps(v, allow_nan=True).encode("utf-8", "replace"))),
        st.one_of(st.binary(max_size=256), JSON_VALUES.map(lambda v: json.dumps(v, allow_nan=True).encode("utf-8", "replace"))),
        st.binary(max_size=96),
    ).map(lambda parts: f"{_b64url(parts[0])}.{_b64url(parts[1])}.{_b64url(parts[2])}")


@FUZZ_SETTINGS
@given(raw=st.one_of(st.text(max_size=512), _craft_jws_like()))
def test_fuzz_decode_only_raises_avow_error(raw: str) -> None:
    try:
        res = decode(raw)
        assert isinstance(res, dict) and "header" in res and "payload" in res
    except AvowError:
        pass


@FUZZ_SETTINGS
@given(raw=st.one_of(st.text(max_size=512), _craft_jws_like()), expect_typ=st.one_of(st.none(), st.sampled_from(sorted(ALL_TYPS)), st.text(max_size=32)))
def test_fuzz_try_verify_never_crashes(raw: str, expect_typ: Any) -> None:
    res = try_verify(raw, _null_resolver, expect_typ=expect_typ)
    assert isinstance(res, dict) and isinstance(res.get("ok"), bool)


@FUZZ_SETTINGS
@given(typ=st.one_of(st.sampled_from(sorted(ALL_TYPS)), st.text(max_size=24)), payload=JSON_VALUES)
def test_fuzz_validate_payload_only_raises_avow_error(typ: str, payload: Any) -> None:
    try:
        validate_payload(typ, payload)
    except AvowError:
        pass


@FUZZ_SETTINGS
@given(raw=st.text(max_size=256))
def test_fuzz_parse_avow_id_never_crashes(raw: str) -> None:
    res = parse_avow_id(raw)
    assert res is None or (isinstance(res, dict) and {"domain", "kind", "name"} <= set(res))


@FUZZ_SETTINGS
@given(chain=st.lists(st.one_of(st.text(max_size=256), _craft_jws_like()), max_size=5))
def test_fuzz_verify_grant_chain_never_crashes(chain: list[str]) -> None:
    res = verify_grant_chain(chain, _null_resolver)
    assert isinstance(res.ok, bool)


@FUZZ_SETTINGS
@given(receipts=st.lists(st.one_of(st.text(max_size=256), _craft_jws_like()), max_size=5))
def test_fuzz_verify_receipt_chain_never_crashes(receipts: list[str]) -> None:
    res = verify_receipt_chain(receipts, _null_resolver)
    assert isinstance(res.ok, bool)


@FUZZ_SETTINGS
@given(value=JSON_VALUES)
def test_fuzz_canonical_json_never_crashes_unexpectedly(value: Any) -> None:
    try:
        out = canonical_json(value)
        assert isinstance(out, str)
    except (AvowError, ValueError, TypeError):
        # Non-finite numbers (NaN/Infinity) are rejected explicitly per RFC 8785.
        pass
