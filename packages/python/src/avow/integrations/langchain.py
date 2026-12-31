"""Put LangChain / LangGraph tools behind an Avow guard, verify peer agents, and require Voice Passkey.

    from avow.integrations.langchain import (
        VoicePasskeyProof,
        VoicePasskeyRequirement,
        guard_tools,
        verify_agent,
        verify_agent_tool,
    )

    tools = guard_tools(
        guard,
        [reschedule_appointment, send_email],
        actions={
            "reschedule_appointment": "booking.reschedule",
            "send_email": "message.send",
        },
        voice_passkey={
            "reschedule_appointment": VoicePasskeyRequirement(
                required_amr=("voice", "passcode"),
                min_assurance="high",
                max_age_seconds=300,
            ),
        },
        get_passkey_proof=lambda name, args: current_proof,
    )

Every call of a guarded tool is checked against the agent's Avow Grant first: allowed calls run
and get a signed receipt; blocked ones do not run and the model receives
"Blocked by Avow: <code>: <reason>" as the tool result, so it can explain or try something else.
Tools in the grant's `confirm` list wait for the guard's approver.

When a tool has a VoicePasskeyRequirement (AP-0004), the caller's Voice Passkey proof is verified
before the tool runs: required `amr` methods, recomputed assurance level (`low` / `medium` / `high`),
freshness (`max_age_seconds` with clock skew), and single-use `auth_ref` replay protection. Raw
PINs, OTPs, and audio are never recorded in receipts.

Mapping: `actions[name]` is a scope string ("message.send", "data.read:crm") or a function
(args) -> Action. Unlisted tools become `tool.<name>` (lower case, other characters -> "_"), so a
grant can allow them one by one ("tool.search") or together ("tool.*"). Tool arguments are never
put in receipts: only the scope and a short target (the tool name, or what your Action sets).
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from ..check import check_action
from ..constants import MAX_IAT_SKEW_SECONDS
from ..encoding import now_seconds
from ..guard.core import Action, ActionBlocked, ActionGuard, Decision
from ..replay import ReplayStore, memory_replay_store
from ..types import CheckActionResult, KeyResolver, RevocationChecker
from ._common import blocked_message, tool_scope

try:
    from langchain_core.tools import BaseTool, StructuredTool, Tool
    from pydantic import BaseModel, Field
except ImportError as e:  # pragma: no cover
    raise ImportError('avow.integrations.langchain needs LangChain: pip install "avowprotocol[langchain]"') from e

ActionSpec = Union[str, Callable[[Dict[str, Any]], Action]]

KNOWN_AMR = frozenset({"voice", "passcode", "otp"})
_ASSURANCE_RANK = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class VoicePasskeyRequirement:
    """Minimum Voice Passkey verification policy for a tool action (AP-0004)."""

    required_amr: Tuple[str, ...] = ()
    min_assurance: str = "medium"
    max_age_seconds: int = 300

    def __post_init__(self) -> None:
        if self.min_assurance not in _ASSURANCE_RANK:
            raise ValueError(f"min_assurance must be one of {sorted(_ASSURANCE_RANK)} (got {self.min_assurance!r})")
        if not isinstance(self.max_age_seconds, int) or isinstance(self.max_age_seconds, bool) or self.max_age_seconds <= 0:
            raise ValueError("max_age_seconds must be a positive integer")
        if isinstance(self.required_amr, str):
            raise TypeError("required_amr must be a tuple/list of method strings, not a single string")
        object.__setattr__(self, "required_amr", tuple(self.required_amr))


@dataclass(frozen=True)
class VoicePasskeyProof:
    """Non-secret Voice Passkey verification evidence (never pass raw PIN, OTP, or audio)."""

    amr: Tuple[str, ...]
    auth_ref: str
    auth_at: int
    assurance: Optional[str] = None

    def __post_init__(self) -> None:
        if isinstance(self.amr, str):
            raise TypeError("amr must be a tuple/list of method strings, not a single string")
        object.__setattr__(self, "amr", tuple(self.amr))


@dataclass(frozen=True)
class VoicePasskeyResult:
    """Outcome of checking a VoicePasskeyProof against a VoicePasskeyRequirement."""

    ok: bool
    code: Optional[str] = None
    reason: str = ""
    detail: Optional[Dict[str, Any]] = None


ProofProvider = Callable[[str, Dict[str, Any]], Optional[VoicePasskeyProof]]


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


def _passkey_replay_key(auth_ref: str) -> str:
    return f"avow:vp:{len(auth_ref)}:{auth_ref}"


def check_voice_passkey(
    proof: Optional[VoicePasskeyProof],
    requirement: VoicePasskeyRequirement,
    *,
    seen: Optional[ReplayStore] = None,
    now: Optional[float] = None,
) -> VoicePasskeyResult:
    """Validate Voice Passkey evidence against `requirement` (AP-0004 §1, §2, §5, §7).

    Checks non-destructive rules first so an invalid or spoofed proof never burns a valid `auth_ref`.
    """
    if proof is None:
        return VoicePasskeyResult(False, "auth_required", "Voice Passkey verification is required for this action")

    if not isinstance(proof.auth_ref, str) or not proof.auth_ref.strip():
        return VoicePasskeyResult(False, "auth_failed", "Voice Passkey proof is missing a valid auth_ref")

    if not isinstance(proof.auth_at, (int, float)) or isinstance(proof.auth_at, bool):
        return VoicePasskeyResult(False, "auth_failed", "Voice Passkey proof is missing a valid auth_at timestamp")

    ts = now_seconds() if now is None else now
    if proof.auth_at > ts + MAX_IAT_SKEW_SECONDS:
        return VoicePasskeyResult(
            False,
            "auth_expired",
            f"Voice Passkey auth_at is {int(proof.auth_at - ts)}s in the future (max skew {MAX_IAT_SKEW_SECONDS}s)",
        )
    age = ts - proof.auth_at
    if age > requirement.max_age_seconds:
        return VoicePasskeyResult(
            False,
            "auth_expired",
            f"Voice Passkey verification is {int(age)}s old (max {requirement.max_age_seconds}s)",
        )

    # Deduplicate while preserving order for clean receipts.
    unique_amr: List[str] = []
    for method in proof.amr:
        if isinstance(method, str) and method and method not in unique_amr:
            unique_amr.append(method)
    amr_set = set(unique_amr)

    missing = [m for m in requirement.required_amr if m not in amr_set]
    if missing:
        return VoicePasskeyResult(
            False,
            "auth_insufficient",
            f"Voice Passkey missing required method(s): {', '.join(missing)}",
        )

    actual_level = compute_assurance(unique_amr)
    if actual_level is None:
        return VoicePasskeyResult(False, "auth_insufficient", "Voice Passkey has no recognised amr methods")

    if proof.assurance is not None:
        if proof.assurance not in _ASSURANCE_RANK:
            return VoicePasskeyResult(False, "auth_insufficient", f"unknown assurance level {proof.assurance!r}")
        if _ASSURANCE_RANK[proof.assurance] > _ASSURANCE_RANK[actual_level]:
            return VoicePasskeyResult(
                False,
                "auth_insufficient",
                f"claimed assurance {proof.assurance!r} exceeds level {actual_level!r} justified by amr",
            )

    if _ASSURANCE_RANK[actual_level] < _ASSURANCE_RANK[requirement.min_assurance]:
        return VoicePasskeyResult(
            False,
            "auth_insufficient",
            f"assurance {actual_level!r} is below required {requirement.min_assurance!r}",
        )

    # Check single-use replay last so rejected proofs do not consume auth_ref.
    auth_ref = proof.auth_ref.strip()
    if seen is not None:
        exp = float(proof.auth_at) + requirement.max_age_seconds
        if seen.put_if_absent(_passkey_replay_key(auth_ref), "1", exp, ts) is not None:
            return VoicePasskeyResult(False, "auth_replay", f"Voice Passkey auth_ref {auth_ref!r} was already used")

    return VoicePasskeyResult(
        True,
        detail={
            "amr": [m for m in unique_amr if m in KNOWN_AMR],
            "assurance": actual_level,
            "auth_ref": auth_ref,
            "auth_at": int(proof.auth_at),
        },
    )


def verify_agent(
    envelope: str,
    intent: str,
    grants: Sequence[str],
    card: str,
    resolve_key: KeyResolver,
    *,
    body: Union[str, bytes, None] = b"",
    now: Optional[float] = None,
    seen: Optional[ReplayStore] = None,
    audience: Union[Dict[str, Any], str, None] = None,
    country: Optional[str] = None,
    amount: Optional[Dict[str, Any]] = None,
    is_revoked: Optional[RevocationChecker] = None,
) -> CheckActionResult:
    """Verify an incoming agent request (Card, Intent, Envelope, Grant chain, limits, replay)."""
    return check_action(
        envelope=envelope,
        intent=intent,
        grants=grants,
        card=card,
        resolve_key=resolve_key,
        body=body,
        now=now,
        seen=seen,
        audience=audience,
        country=country,
        amount=amount,
        is_revoked=is_revoked,
    )


class _VerifyAgentArgs(BaseModel):
    envelope: str = Field(description="Compact JWS envelope sent by the peer agent.")
    intent: str = Field(description="Compact JWS intent sent by the peer agent.")
    grants: List[str] = Field(description="Grant JWS chain, leaf first.")
    card: str = Field(description="Peer agent's Agent Card JWS signed by its operator.")
    body: str = Field(default="", description="Exact request body string covered by body_hash.")
    now: Optional[float] = Field(default=None, description="Optional Unix timestamp for verification.")


def verify_agent_tool(
    resolve_key: KeyResolver,
    *,
    seen: Optional[ReplayStore] = None,
    audience: Union[Dict[str, Any], str, None] = None,
    is_revoked: Optional[RevocationChecker] = None,
    name: str = "verify_agent",
    description: str = "Verify a peer AI agent's Avow Card, Intent, Envelope, and Grant chain before trusting its request.",
    on_block: str = "return",
) -> BaseTool:
    """Create a LangChain tool that verifies an incoming Avow-signed agent request."""
    if on_block not in ("return", "raise"):
        raise ValueError('on_block must be "return" or "raise"')
    replay = seen if seen is not None else memory_replay_store()

    def _run(
        envelope: str,
        intent: str,
        grants: List[str],
        card: str,
        body: str = "",
        now: Optional[float] = None,
    ) -> Any:
        result = verify_agent(
            envelope=envelope,
            intent=intent,
            grants=grants,
            card=card,
            resolve_key=resolve_key,
            body=body,
            now=now,
            seen=replay,
            audience=audience,
            is_revoked=is_revoked,
        )
        if not result.ok:
            msg = f"Blocked by Avow: {result.code}: {result.reason}"
            if on_block == "raise":
                raise ActionBlocked(Decision(Action("agent.verify", target=name), "deny", result.code, result.reason or ""))
            return msg
        return {
            "ok": True,
            "status": result.status,
            "agent": (result.card or {}).get("sub"),
            "agent_name": (result.card or {}).get("name"),
            "action": (result.envelope or {}).get("action"),
            "purpose": (result.intent or {}).get("purpose"),
            "needs_confirmation": result.needs_confirmation,
        }

    return StructuredTool.from_function(func=_run, args_schema=_VerifyAgentArgs, name=name, description=description)


def _action_for(tool: BaseTool, spec: Optional[ActionSpec], args: Dict[str, Any]) -> Action:
    if spec is None:
        return Action(tool_scope(tool.name), target=tool.name)
    if isinstance(spec, str):
        name, _, resource = spec.partition(":")
        return Action(name, resource or None, target=tool.name)
    act = spec(args)
    if not isinstance(act, Action):
        raise TypeError(f"the action function for {tool.name} must return avow.guard.Action")
    if act.target is None:
        act.target = tool.name
    return act


def _check_and_attach_passkey(
    guard: ActionGuard,
    act: Action,
    tool_name: str,
    args: Dict[str, Any],
    requirement: Optional[VoicePasskeyRequirement],
    get_passkey_proof: Optional[ProofProvider],
    passkey_store: Optional[ReplayStore],
) -> Optional[ActionBlocked]:
    if requirement is None:
        return None
    proof = get_passkey_proof(tool_name, args) if get_passkey_proof is not None else None
    vp = check_voice_passkey(proof, requirement, seen=passkey_store, now=guard._clock())
    if not vp.ok:
        decision = Decision(act, "deny", vp.code, vp.reason)
        guard._record(act, "denied", decision)
        guard._emit("blocked", act, decision.code, decision.reason)
        return ActionBlocked(decision)
    if vp.detail:
        act.detail = {**vp.detail, **act.detail}
    return None


def guard_tool(
    guard: ActionGuard,
    tool: BaseTool,
    action: Optional[ActionSpec] = None,
    on_block: str = "return",
    *,
    voice_passkey: Optional[VoicePasskeyRequirement] = None,
    get_passkey_proof: Optional[ProofProvider] = None,
    passkey_store: Optional[ReplayStore] = None,
) -> BaseTool:
    """One tool. on_block="return" gives the model a "Blocked by Avow" result; "raise" raises ActionBlocked.

    When `voice_passkey` is given, the caller's proof from `get_passkey_proof(tool_name, args)` is
    checked before the tool runs, and verified `amr`/`assurance`/`auth_ref`/`auth_at` evidence is
    written to the signed receipt's `detail`.
    """
    if on_block not in ("return", "raise"):
        raise ValueError('on_block must be "return" or "raise"')
    vp_store = passkey_store if passkey_store is not None else (memory_replay_store() if voice_passkey is not None else None)

    def run(args: Dict[str, Any], tool_input: Any) -> Any:
        act = _action_for(tool, action, args)
        blocked = _check_and_attach_passkey(guard, act, tool.name, args, voice_passkey, get_passkey_proof, vp_store)
        if blocked is not None:
            if on_block == "raise":
                raise blocked
            return blocked_message(blocked)
        try:
            return guard.perform(act, lambda: tool.invoke(tool_input))
        except ActionBlocked as e:
            if on_block == "raise":
                raise
            return blocked_message(e)

    async def arun(args: Dict[str, Any], tool_input: Any) -> Any:
        act = _action_for(tool, action, args)
        blocked = _check_and_attach_passkey(guard, act, tool.name, args, voice_passkey, get_passkey_proof, vp_store)
        if blocked is not None:
            if on_block == "raise":
                raise blocked
            return blocked_message(blocked)
        loop = asyncio.get_running_loop()

        def call() -> Any:  # runs in a worker thread; the tool itself runs back on the event loop
            return asyncio.run_coroutine_threadsafe(tool.ainvoke(tool_input), loop).result()

        try:
            return await asyncio.get_running_loop().run_in_executor(None, guard.perform, act, call)
        except ActionBlocked as e:
            if on_block == "raise":
                raise
            return blocked_message(e)

    common = dict(name=tool.name, description=tool.description, return_direct=tool.return_direct)
    if tool.args_schema is None:  # single string input (classic Tool)
        def f1(tool_input: str) -> Any:
            return run({"tool_input": tool_input}, tool_input)

        async def af1(tool_input: str) -> Any:
            return await arun({"tool_input": tool_input}, tool_input)

        return Tool(func=f1, coroutine=af1, **common)

    def f(**kwargs: Any) -> Any:
        return run(kwargs, kwargs)

    async def af(**kwargs: Any) -> Any:
        return await arun(kwargs, kwargs)

    return StructuredTool.from_function(func=f, coroutine=af, args_schema=tool.args_schema, infer_schema=False, **common)


def guard_tools(
    guard: ActionGuard,
    tools: Sequence[BaseTool],
    actions: Optional[Mapping[str, ActionSpec]] = None,
    on_block: str = "return",
    *,
    voice_passkey: Optional[Mapping[str, VoicePasskeyRequirement]] = None,
    get_passkey_proof: Optional[ProofProvider] = None,
    passkey_store: Optional[ReplayStore] = None,
) -> List[BaseTool]:
    """Wrap every tool. `actions` maps tool names to a scope or a function (args) -> Action.

    `voice_passkey` optionally maps tool names to a VoicePasskeyRequirement (AP-0004).
    """
    actions = dict(actions or {})
    vp_map = dict(voice_passkey or {})
    tool_names = {t.name for t in tools}
    unknown = set(actions) - tool_names
    if unknown:
        raise ValueError(f"actions given for tools that are not in the list: {sorted(unknown)}")
    unknown_vp = set(vp_map) - tool_names
    if unknown_vp:
        raise ValueError(f"voice_passkey given for tools that are not in the list: {sorted(unknown_vp)}")
    shared_vp_store = passkey_store if passkey_store is not None else (memory_replay_store() if vp_map else None)
    return [
        guard_tool(
            guard,
            t,
            actions.get(t.name),
            on_block,
            voice_passkey=vp_map.get(t.name),
            get_passkey_proof=get_passkey_proof,
            passkey_store=shared_vp_store,
        )
        for t in tools
    ]
