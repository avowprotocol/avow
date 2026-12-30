"""Gateways, key custody and witnessed receipts: proposal AP-0002 (draft). Mirrors gateway.ts.

A gateway is a ``machine`` whose card has ``gateway: {channels, mode}``. It signs and records for
agents that do not sign Avow objects themselves. An agent whose key the gateway holds says so in
its own card (``custody.gateway``); an agent that holds its own key but routes traffic through a
gateway lists it in ``gateways``. A receipt the gateway signs about such an agent carries
``subject``: it proves the gateway saw the action, not that the agent signed it. Verifiers show
these as "Wrapped", never "Verified".
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from .constants import SIP_GATEWAY_ACTIONS, TYP
from .errors import AvowError, to_avow_error
from .resolvers import card_key_resolver
from .sign import _iss_of, create_receipt
from .types import KeyResolver, RevocationChecker, SignerLike
from .verify import verify

__all__ = [
    "trust_label",
    "status_label",
    "STATUS_TEXT",
    "create_witnessed_receipt",
    "verify_witnessed_receipt",
]


def trust_label(card: Mapping[str, Any]) -> Dict[str, str]:
    """The label for an agent whose (verified) card payload you hold (AP-0002 §4):
    ``{"label": "wrapped", "gateway": <id>}`` when a gateway holds its key (``custody``),
    otherwise ``{"label": "verified"}``. Listing gateways in ``gateways`` does not change it."""
    custody = card.get("custody")
    gw = custody.get("gateway") if isinstance(custody, dict) else None
    if isinstance(gw, str) and gw:
        return {"label": "wrapped", "gateway": gw}
    return {"label": "verified"}


def status_label(
    card: Optional[Mapping[str, Any]] = None,
    revoked: bool = False,
    stopped: bool = False,
    reported: bool = False,
) -> str:
    """The status anyone sees: ``verified``, ``wrapped``, ``unverified`` or ``reported``.

    Revoked, stopped and reported win; no card means ``unverified`` (no proof, which is not the
    same as bad). What counts as ``reported`` (how many reports, in what window) is the registry's
    policy: one report alone should not flip the label."""
    if revoked or stopped or reported:
        return "reported"
    if not card:
        return "unverified"
    return trust_label(card)["label"]


#: Plain wording for each label. "Unverified" never accuses: it only says there is no proof.
STATUS_TEXT: Dict[str, Dict[str, str]] = {
    "verified": {
        "title": "Verified",
        "meaning": "This agent signs for itself with a valid Avow key that has not been revoked.",
        "advice": "Go ahead, within the purpose shown.",
    },
    "wrapped": {
        "title": "Wrapped",
        "meaning": "This agent is covered by an Avow Gateway run by a named company, which signs and records for it.",
        "advice": "Go ahead, within the purpose shown.",
    },
    "unverified": {
        "title": "Unverified",
        "meaning": "There is no Avow proof for this. That does not mean it is bad, only that nothing can be checked.",
        "advice": "Be careful. Do not share codes, money or private data.",
    },
    "reported": {
        "title": "Reported or revoked",
        "meaning": "People have reported it, or its operator revoked its key or stopped it.",
        "advice": "Stop. Do not continue.",
    },
}


def create_witnessed_receipt(payload: Mapping[str, Any], gateway_signer: SignerLike, prev: Optional[str] = None) -> str:
    """Signs a witnessed receipt (AP-0002 §3): the gateway records an action of ``subject`` that it
    saw, in the gateway's own log. Pass the gateway's previous receipt as ``prev``."""
    subject = payload.get("subject") if isinstance(payload, Mapping) else None
    if not isinstance(subject, str) or not subject:
        raise AvowError("invalid_payload", 'a witnessed receipt needs "subject": the Avow ID of the agent the gateway acted for')
    iss = _iss_of(gateway_signer)
    if payload.get("log") is not None and payload["log"] != iss:
        raise AvowError("log_mismatch", f"a witnessed receipt goes into the gateway's own log ({iss}), not {payload['log']}")
    return create_receipt({**payload, "log": iss}, gateway_signer, prev)


def verify_witnessed_receipt(
    jws: str,
    resolve_key: KeyResolver,
    gateway_card: str,
    subject_card: str,
    now: Optional[float] = None,
    is_revoked: Optional[RevocationChecker] = None,
) -> Dict[str, Any]:
    """Verifies a witnessed receipt (AP-0002 §3). Same checks and codes as verifyWitnessedReceipt
    in the TypeScript SDK. ``resolve_key`` must resolve DOMAIN keys; both cards are verified with
    it. Returns ``{"ok": True, "label": "wrapped", "gateway", "gateway_operator", "subject",
    "receipt"}`` or ``{"ok": False, "code", "reason"}``."""

    def fail(code: str, reason: str) -> Dict[str, Any]:
        return {"ok": False, "code": code, "reason": reason}

    try:
        gw = verify(gateway_card, resolve_key, now=now, expect_typ=TYP["card"], is_revoked=is_revoked)["payload"]
        subj = verify(subject_card, resolve_key, now=now, expect_typ=TYP["card"], is_revoked=is_revoked)["payload"]
        receipt = verify(
            jws, card_key_resolver(gw, resolve_key), now=now, expect_typ=TYP["receipt"], is_revoked=is_revoked
        )["payload"]

        if not receipt.get("subject"):
            return fail("invalid_payload", 'this receipt has no "subject": it is not a witnessed receipt (check it as a normal receipt)')
        if receipt["iss"] != gw["sub"]:
            return fail("issuer_mismatch", f"the receipt is signed by {receipt['iss']}, not by the gateway {gw['sub']}")
        if receipt["log"] != receipt["iss"]:
            return fail("log_mismatch", f"a witnessed receipt must be in the gateway's own log ({receipt['iss']}), not {receipt['log']}")
        if not gw.get("gateway"):
            return fail("not_a_gateway", f'{gw["sub"]} is not a gateway: its card has no "gateway"')
        if subj["sub"] != receipt["subject"]:
            return fail("sub_mismatch", f"the subject card is for {subj['sub']}, but the receipt is about {receipt['subject']}")
        custody = subj.get("custody") if isinstance(subj.get("custody"), dict) else {}
        named = custody.get("gateway") == gw["sub"] or gw["sub"] in (subj.get("gateways") or [])
        if not named:
            return fail("not_a_gateway", f'{subj["sub"]} does not name {gw["sub"]} as its gateway (in "custody" or "gateways")')
        if gw["gateway"].get("mode") == "sip" and receipt["action"] not in SIP_GATEWAY_ACTIONS:
            return fail(
                "not_seen_by_gateway",
                f'a sip gateway only sees {" and ".join(SIP_GATEWAY_ACTIONS)}, so it cannot witness "{receipt["action"]}"',
            )
        return {
            "ok": True,
            "label": "wrapped",
            "gateway": gw["sub"],
            "gateway_operator": gw.get("operator"),
            "subject": subj["sub"],
            "receipt": receipt,
        }
    except Exception as err:  # noqa: BLE001 - every failure becomes a code, like the TS SDK
        e = to_avow_error(err)
        return fail(e.code, e.message)
