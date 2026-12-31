"""Transaction-bound approvals and maker-checker rules (proposal AP-0005, DRAFT, not normative).

Mirrors packages/sdk/src/banking.ts: same checks, same order, same error codes.

A maker signs the exact transaction (``decision: "submit"``); approvers sign the same transaction
(``"approve"`` or ``"reject"``). Each signature covers every field, so a transaction changed after
approval no longer matches. The rules that decide how many approvals are needed live in the
maker's grant (``limits.approvals``); an approver's authority is an ordinary grant with the scope
``payment.approve[:<role>]``. Everything here is deterministic.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from .constants import (
    APPROVE_SCOPE,
    ASSURANCE_LEVELS,
    DEFAULT_APPROVAL_AUTH_MAX_AGE_SECONDS,
    MAX_IAT_SKEW_SECONDS,
    TXN_FIELDS,
    TYP,
    VERSION,
)
from .encoding import js_number, now_seconds, uuid
from .errors import AvowError, to_avow_error
from .grants import verify_grant_chain
from .hash import hash, hash_ref
from .scopes import scope_allowed
from .sign import create_receipt, sign_object
from .tools import canonical_json
from .validate import validate_approval_rules, validate_transaction
from .verify import verify

__all__ = [
    "party_hash",
    "transaction_hash",
    "txn_diff",
    "compare_amounts",
    "number_to_decimal",
    "approval_assurance",
    "create_approval",
    "check_transaction",
    "create_transaction_receipt",
    "CheckTransactionResult",
]

# ---- Hashes ------------------------------------------------------------------------------------


def party_hash(type: str, value: str, nonce: str) -> str:
    """Salted hash of an account, UPI ID, IBAN… (AP-0005 §2.2): sha256 over the canonical JSON of
    ``{"n": <txn nonce>, "t": <type>, "v": <value>}``. The nonce makes hashes differ between
    transactions; it does not stop someone who holds the transaction from testing a guessed account
    number, so transactions and approvals are confidential and receipts carry only txn_hash."""
    for v in (type, value, nonce):
        if not isinstance(v, str) or not v:
            raise TypeError("party_hash needs a type, a value and the transaction nonce")
    return hash(canonical_json({"n": nonce, "t": type, "v": value}))


def transaction_hash(txn: Mapping[str, Any]) -> str:
    """txn_hash (AP-0005 §2.3): sha256 over the canonical JSON of the whole transaction. Validates it first."""
    validate_transaction(txn)
    return hash(canonical_json(txn))


def txn_diff(a: Mapping[str, Any], b: Mapping[str, Any]) -> List[str]:
    """Top-level transaction fields whose values differ, in TXN_FIELDS order, then unknown fields sorted
    (by UTF-16 code units, like the TypeScript SDK; field names are ASCII in practice)."""
    keys = set(a.keys()) | set(b.keys())
    order = [k for k in TXN_FIELDS if k in keys] + sorted(k for k in keys if k not in TXN_FIELDS)

    def same(k: str) -> bool:
        if k not in a and k not in b:
            return True
        if (k in a) != (k in b):
            return False
        return canonical_json(a[k]) == canonical_json(b[k])

    return [k for k in order if not same(k)]


# ---- Amounts -----------------------------------------------------------------------------------

_SCALE = 6


def _scaled(value: str) -> int:
    int_part, _, frac = value.partition(".")
    return int(int_part) * 10**_SCALE + int((frac + "0" * _SCALE)[:_SCALE])


def compare_amounts(a: str, b: str) -> int:
    """-1, 0 or 1. Both arguments are canonical decimal strings (validate first)."""
    x, y = _scaled(a), _scaled(b)
    return -1 if x < y else 1 if x > y else 0


def number_to_decimal(n: Any) -> Optional[str]:
    """A Core ``max_amount.value`` (a JSON number) as a canonical decimal string, or None when it
    cannot be written without an exponent or more than 6 decimals (formatted as JavaScript's String(n))."""
    if isinstance(n, bool) or not isinstance(n, (int, float)):
        return None
    if isinstance(n, float) and (n != n or n in (float("inf"), float("-inf"))):
        return None
    if n < 0:
        return None
    s = js_number(n)
    if "e" in s.lower():
        return None
    int_part, _, frac = s.partition(".")
    frac = frac.rstrip("0")
    if len(frac) > _SCALE:
        return None
    return f"{int_part}.{frac}" if frac else int_part


def _num(v: Any) -> str:
    return js_number(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else str(v)


# ---- Authentication ----------------------------------------------------------------------------

_APPROVAL_METHODS = {"passcode", "otp", "passkey"}


def approval_assurance(amr: Optional[Sequence[str]]) -> Optional[str]:
    """The authentication level of an approval from its ``amr``: ``passkey`` or two distinct counted
    methods = high; one = low; none = None. ``voice`` is ignored, so it can never approve money."""
    methods = {m for m in (amr or []) if m in _APPROVAL_METHODS}
    if "passkey" in methods or len(methods) >= 2:
        return "high"
    return "low" if len(methods) == 1 else None


def _rank(level: str) -> int:
    return ASSURANCE_LEVELS.index(level) if level in ASSURANCE_LEVELS else -1


# ---- Creating approvals ------------------------------------------------------------------------


def create_approval(
    signer: Any,
    decision: str,
    txn: Mapping[str, Any],
    grant: str,
    role: Optional[str] = None,
    auth: Optional[Mapping[str, Any]] = None,
    note: Optional[str] = None,
    display: Optional[str] = None,
    iat: Optional[int] = None,
    exp: Optional[int] = None,
    jti: Optional[str] = None,
) -> str:
    """Signs a maker's submission or an approver's decision over the exact transaction (AP-0005 §3).
    ``grant`` is the signer's leaf grant (JWS or its hash); ``exp`` defaults to the transaction's exp."""
    txn_h = transaction_hash(txn)
    signer_iss = signer["iss"] if isinstance(signer, Mapping) else getattr(signer, "iss")
    payload: Dict[str, Any] = {
        "v": VERSION,
        "iss": signer_iss,
        "iat": now_seconds() if iat is None else iat,
        "exp": txn["exp"] if exp is None else exp,
        "jti": uuid() if jti is None else jti,
        "decision": decision,
        "txn": dict(txn),
        "txn_hash": txn_h,
        "grant": hash_ref(grant),
    }
    for k, v in (("role", role), ("auth", auth), ("note", note), ("display", display)):
        if v is not None:
            payload[k] = dict(v) if isinstance(v, Mapping) else v
    return sign_object(TYP["approval"], payload, signer)


# ---- Checking a transaction --------------------------------------------------------------------


@dataclass
class CheckTransactionResult:
    ok: bool
    code: Optional[str] = None
    reason: Optional[str] = None
    #: With approval_mismatch: the transaction fields that differ.
    fields: Optional[List[str]] = None
    txn_hash: Optional[str] = None
    action: Optional[str] = None
    #: {"id", "jti", "grant"}
    maker: Optional[Dict[str, str]] = None
    #: [{"id", "role"?, "jti"}]
    approvers: List[Dict[str, str]] = field(default_factory=list)
    #: Indexes of the rules in limits.approvals that applied.
    rules: List[int] = field(default_factory=list)


class _Deny(Exception):
    def __init__(self, code: str, reason: str, fields: Optional[List[str]] = None) -> None:
        super().__init__(reason)
        self.code, self.reason, self.fields = code, reason, fields


def _verify_approval(jws: str, label: str, resolve_key: Any, now: float, is_revoked: Any) -> Dict[str, Any]:
    try:
        payload = verify(jws, resolve_key, now=now, expect_typ=TYP["approval"], is_revoked=is_revoked)["payload"]
    except Exception as err:  # noqa: BLE001 - every failure becomes a denial with a stable code
        e = to_avow_error(err)
        raise _Deny("approval_expired" if e.code == "expired" else e.code, f"{label}: {e.message}")
    if hash(canonical_json(payload["txn"])) != payload["txn_hash"]:
        raise _Deny("invalid_payload", f"{label}: txn_hash does not match its own txn")
    return payload


def _chain_for(grant_hash: str, chains: Sequence[Sequence[str]]) -> Optional[List[str]]:
    for c in chains or []:
        if isinstance(c, (list, tuple)) and c and hash(c[0]) == grant_hash:
            return list(c)
    return None


def check_transaction(
    txn: Mapping[str, Any],
    submission: str,
    grants: Sequence[Sequence[str]],
    trusted_roots: Sequence[str],
    resolve_key: Callable[[str, str], Any],
    approvals: Optional[Sequence[str]] = None,
    now: Optional[float] = None,
    is_revoked: Optional[Callable[[str, str], bool]] = None,
    replay: Any = None,
) -> CheckTransactionResult:
    """Decides whether a transaction may run (AP-0005 §6), in the same order as the TypeScript SDK:
    transaction; maker's submission; maker's grant; each approval; the rules; the nonce. Any presented
    approval that fails is a denial: approvals are never silently skipped."""
    if now is None:
        now = now_seconds()
    txn_h: Optional[str] = None
    maker: Optional[Dict[str, str]] = None
    approvers: List[Dict[str, str]] = []
    try:
        if not callable(resolve_key):
            raise _Deny("unknown_key", "check_transaction needs resolve_key")
        if not trusted_roots:
            raise _Deny("untrusted_root", "check_transaction needs trusted_roots (the bank or company that issues grants)")
        # 1. Transaction
        try:
            txn_h = transaction_hash(txn)
        except Exception as err:  # noqa: BLE001
            raise _Deny("invalid_payload", to_avow_error(err).message)
        if now >= txn["exp"]:
            raise _Deny("txn_expired", f"the transaction expired {_num(now - txn['exp'])}s ago")

        # 2. Maker's submission
        sub = _verify_approval(submission, "submission", resolve_key, now, is_revoked)
        if sub["decision"] != "submit":
            raise _Deny("invalid_payload", f'submission: decision must be "submit" (got "{sub["decision"]}")')
        diff = txn_diff(sub["txn"], txn)
        if diff:
            raise _Deny("approval_mismatch", f"the transaction differs from what the maker submitted: {', '.join(diff)}", diff)

        # 3. Maker's authority
        maker_chain = _chain_for(sub["grant"], grants)
        if maker_chain is None:
            raise _Deny("chain_empty", f"no grant chain was given for the maker's grant {sub['grant']}")
        mg = verify_grant_chain(maker_chain, resolve_key, now=now, trusted_roots=list(trusted_roots), is_revoked=is_revoked)
        if not mg.ok:
            raise _Deny(mg.code or "chain_broken", f"maker: {mg.reason}")
        mgrant = mg.effective or {}
        if mgrant.get("sub") != sub["iss"]:
            raise _Deny("sub_mismatch", f"the maker's grant is for {mgrant.get('sub')}, but the submission is signed by {sub['iss']}")
        if not scope_allowed(mgrant.get("scopes") or [], txn["action"]):
            raise _Deny("scope_denied", f"the maker's grant does not include {txn['action']}")
        limits = mgrant.get("limits") or {}
        mmax = limits.get("max_amount")
        if mmax:
            cap = number_to_decimal(mmax.get("value"))
            if mmax.get("currency") != txn["amount"]["currency"]:
                raise _Deny("amount_exceeded", f"the maker may move {mmax.get('currency')}, not {txn['amount']['currency']}")
            if cap is None:
                raise _Deny("invalid_payload", f"the maker's max_amount {_num(mmax.get('value'))} is not a plain decimal")
            if compare_amounts(txn["amount"]["value"], cap) > 0:
                raise _Deny("amount_exceeded", f"{txn['amount']['value']} {txn['amount']['currency']} is above the maker's max_amount {cap}")
        maker = {"id": sub["iss"], "jti": sub["jti"], "grant": sub["grant"]}

        # 4. Approvals
        approved: List[Dict[str, Any]] = []
        seen: set = set()
        for i, jws in enumerate(approvals or []):
            label = f"approval[{i}]"
            a = _verify_approval(jws, label, resolve_key, now, is_revoked)
            if a["decision"] == "submit":
                raise _Deny("invalid_payload", f'{label}: only the maker submits; an approval must say "approve" or "reject"')
            d = txn_diff(a["txn"], txn)
            if d:
                raise _Deny("approval_mismatch", f"{label} by {a['iss']} was given for a different transaction: {', '.join(d)} changed", d)
            if a["decision"] == "reject":
                note = f" ({a['note']})" if a.get("note") else ""
                raise _Deny("approval_rejected", f"{label}: {a['iss']} rejected this transaction{note}")
            if a["iss"] == sub["iss"]:
                raise _Deny("self_approval", f"{label}: the maker {a['iss']} cannot approve their own transaction")
            if a["iss"] in seen:
                raise _Deny("duplicate_approver", f"{label}: {a['iss']} has already approved; each approval must come from a different person")
            seen.add(a["iss"])
            chain = _chain_for(a["grant"], grants)
            if chain is None:
                raise _Deny("approver_not_authorised", f"{label}: no grant chain was given for {a['iss']}'s grant {a['grant']}")
            g = verify_grant_chain(chain, resolve_key, now=now, trusted_roots=list(trusted_roots), is_revoked=is_revoked)
            if not g.ok:
                raise _Deny("approver_not_authorised", f"{label}: {a['iss']}'s grant is not valid ({g.code}: {g.reason})")
            eg = g.effective or {}
            if eg.get("sub") != a["iss"]:
                raise _Deny("approver_not_authorised", f"{label}: the grant is for {eg.get('sub')}, but the approval is signed by {a['iss']}")
            needed = f"{APPROVE_SCOPE}:{a['role']}" if a.get("role") else APPROVE_SCOPE
            if not scope_allowed(eg.get("scopes") or [], needed):
                raise _Deny("approver_not_authorised", f"{label}: {a['iss']}'s grant does not include {needed}")
            amax = (eg.get("limits") or {}).get("max_amount")
            if amax:
                cap = number_to_decimal(amax.get("value"))
                if amax.get("currency") != txn["amount"]["currency"] or cap is None or compare_amounts(txn["amount"]["value"], cap) > 0:
                    raise _Deny(
                        "approver_limit_exceeded",
                        f"{label}: {a['iss']} may approve up to {_num(amax.get('value'))} {amax.get('currency')}, "
                        f"not {txn['amount']['value']} {txn['amount']['currency']}",
                    )
            approved.append(a)
            info = {"id": a["iss"], "jti": a["jti"]}
            if a.get("role"):
                info = {"id": a["iss"], "role": a["role"], "jti": a["jti"]}
            approvers.append(info)

        # 5. Rules
        rules = limits.get("approvals")
        applied: List[int] = []
        if rules is not None:
            try:
                validate_approval_rules(rules)
            except Exception as err:  # noqa: BLE001
                raise _Deny("invalid_payload", to_avow_error(err).message)
            amt, cur = txn["amount"]["value"], txn["amount"]["currency"]
            for idx, r in enumerate(rules):
                if r["currency"] != cur:
                    continue
                if "over" in r and compare_amounts(amt, r["over"]) <= 0:
                    continue
                if "up_to" in r and compare_amounts(amt, r["up_to"]) > 0:
                    continue
                applied.append(idx)
            if not applied:
                raise _Deny("no_approval_rule", f"no approval rule covers {amt} {cur}, so the transaction cannot run")
            for idx in applied:
                r = rules[idx]
                need = r.get("min_assurance", "high")
                max_age = r.get("max_auth_age_seconds", DEFAULT_APPROVAL_AUTH_MAX_AGE_SECONDS)
                roles = r.get("roles")
                eligible = [p for p in approved if roles is None or (p.get("role") is not None and p["role"] in roles)]
                for p in eligible:
                    auth = p.get("auth")
                    if not auth:
                        raise _Deny("auth_required", f"the approval by {p['iss']} carries no authentication, but rule {idx} needs {need} assurance")
                    level = approval_assurance(auth.get("amr"))
                    if level is None or _rank(level) < _rank(need):
                        methods = ", ".join(auth.get("amr") or []) or "no methods"
                        raise _Deny(
                            "auth_insufficient",
                            f"the approval by {p['iss']} is {level or 'unauthenticated'} ({methods}), but rule {idx} needs {need}; voice never counts for money",
                        )
                    if auth["auth_at"] > p["iat"] + MAX_IAT_SKEW_SECONDS or p["iat"] - auth["auth_at"] > max_age:
                        raise _Deny("auth_expired", f"the approval by {p['iss']} was signed {p['iat'] - auth['auth_at']}s after its authentication (max {max_age}s)")
                if len(eligible) < r["count"]:
                    who = f" in role {' or '.join(roles)}" if roles else ""
                    raise _Deny("approval_missing", f"rule {idx} needs {r['count']} approval(s){who} for {amt} {cur}; {len(eligible)} given")

        # 6. Replay
        if replay is not None:
            prior = replay.put_if_absent(f"avow:txn:{txn['nonce']}", txn_h, txn["exp"], now)
            if prior is not None:
                raise _Deny("replay", f"the transaction nonce {txn['nonce']} was already used")
        return CheckTransactionResult(ok=True, txn_hash=txn_h, action=txn["action"], maker=maker, approvers=approvers, rules=applied)
    except _Deny as d:
        return CheckTransactionResult(
            ok=False,
            code=d.code,
            reason=d.reason,
            fields=d.fields,
            txn_hash=txn_h,
            action=txn.get("action") if txn_h and isinstance(txn, Mapping) else None,
            maker=maker,
            approvers=approvers,
        )
    except Exception as err:  # noqa: BLE001
        e = to_avow_error(err)
        return CheckTransactionResult(ok=False, code=e.code, reason=e.message, txn_hash=txn_h, maker=maker, approvers=approvers)


# ---- Receipts ----------------------------------------------------------------------------------


def create_transaction_receipt(
    result: CheckTransactionResult,
    signer: Any,
    outcome: Optional[str] = None,
    prev: Optional[str] = None,
    evidence: Optional[Sequence[Mapping[str, Any]]] = None,
    execution_ref: Optional[str] = None,
    display: Optional[str] = None,
) -> str:
    """Signs the receipt for a checked transaction (Core §8, §8.1): ``detail`` holds txn_hash, the
    approval jtis and, for a denial, ``code`` / ``reason`` (and ``fields`` on a mismatch). Never
    account numbers or the transaction itself. ``outcome`` is "done" (default) or "failed" for an
    allowed transaction; a denial is always "denied"."""
    if not result.txn_hash or not result.action:
        raise AvowError("invalid_payload", "only a check of a well-formed transaction can be receipted")
    detail: Dict[str, Any] = {"txn_hash": result.txn_hash}
    if result.maker:
        detail["maker"] = result.maker["id"]
        detail["submission"] = result.maker["jti"]
    detail["approvals"] = [a["jti"] for a in result.approvers]
    if not result.ok:
        detail["code"] = result.code
        detail["reason"] = result.reason
        if result.fields:
            detail["fields"] = result.fields
    elif execution_ref:
        detail["execution_ref"] = execution_ref
    payload: Dict[str, Any] = {
        "action": result.action,
        "outcome": (outcome or "done") if result.ok else "denied",
        "detail": detail,
    }
    if result.maker:
        payload["grant"] = result.maker["grant"]
    if evidence:
        payload["evidence"] = [dict(e) for e in evidence]
    if display:
        payload["display"] = display
    return create_receipt(payload, signer, prev=prev)

