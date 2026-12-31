from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("langchain_core")

from langchain_core.messages import ToolMessage  # noqa: E402
from langchain_core.tools import Tool, tool  # noqa: E402

from avow.guard import Action, ActionBlocked, Approval  # noqa: E402
from avow.integrations.langchain import guard_tools, tool_scope  # noqa: E402
from test_guard import make  # noqa: E402

CALLS = []


@tool
def send_email(to: str, body: str) -> str:
    """Send an email."""
    CALLS.append(("send_email", to))
    return f"sent to {to}"


@tool
def pay_invoice(invoice: str, amount: float) -> str:
    """Pay an invoice."""
    CALLS.append(("pay_invoice", invoice))
    return f"paid {invoice}"


@tool
def delete_records(table: str) -> str:
    """Delete records."""
    CALLS.append(("delete_records", table))
    return "deleted"


@tool
async def lookup(customer: str) -> str:
    """Look up a customer (async)."""
    CALLS.append(("lookup", customer))
    return f"{customer}: VIP"


search = Tool(name="Web Search", description="search the web", func=lambda q: (CALLS.append(("search", q)), "results")[1])


def setup(approver=None):
    CALLS.clear()
    guard, events, resolve = make(
        {"scopes": ["message.send", "payment.initiate", "tool.lookup", "tool.web_search"], "limits": {"max_amount": {"value": 5000, "currency": "INR"}}, "confirm": ["payment.initiate"]},
        approver=approver,
        max_scopes=["message.send", "payment.initiate", "tool.*"],
    )
    tools = guard_tools(guard, [send_email, pay_invoice, delete_records, lookup, search], actions={
        "send_email": "message.send",
        "pay_invoice": lambda a: Action("payment.initiate", target="pay invoice", amount={"value": a["amount"], "currency": "INR"}),
    })
    return guard, events, resolve, {t.name: t for t in tools}


def test_scope_names():
    assert tool_scope("Web Search") == "tool.web_search"
    assert tool_scope("2fa-reset") == "tool.t2fa-reset"


def test_allowed_tool_runs_and_records_without_arguments():
    guard, _, _, t = setup()
    assert t["send_email"].invoke({"to": "ravi@example.com", "body": "secret quarterly numbers"}) == "sent to ravi@example.com"
    r = guard.log.entries()[-1]
    assert (r["action"], r["outcome"], r["detail"]["target"]) == ("message.send", "done", "send_email")
    assert "secret quarterly numbers" not in "".join(guard.log.receipts)
    assert "ravi@example.com" not in "".join(guard.log.receipts)


def test_unlisted_tool_is_blocked_and_model_is_told():
    guard, events, _, t = setup()
    out = t["delete_records"].invoke({"table": "customers"})
    assert out.startswith("Blocked by Avow: scope_denied") and ("delete_records", "customers") not in CALLS
    assert guard.log.entries()[-1]["action"] == "tool.delete_records"
    assert events[-1]["type"] == "blocked"


def test_tool_call_from_a_model_gets_a_tool_message():
    _, _, _, t = setup()
    msg = t["delete_records"].invoke({"name": "delete_records", "args": {"table": "x"}, "id": "call_1", "type": "tool_call"})
    assert isinstance(msg, ToolMessage) and msg.tool_call_id == "call_1" and "Blocked by Avow" in msg.content


def test_payment_needs_approval_and_respects_amount():
    asked = []
    guard, _, _, t = setup(approver=lambda a, d: (asked.append(a.scope), Approval(True, by={"type": "tel", "value": "+919800000000"}))[1])
    assert t["pay_invoice"].invoke({"invoice": "INV-7", "amount": 1200}) == "paid INV-7"
    assert asked == ["payment.initiate"]
    assert "amount_exceeded" in t["pay_invoice"].invoke({"invoice": "INV-8", "amount": 9000})
    assert ("pay_invoice", "INV-8") not in CALLS


def test_classic_single_input_tool():
    guard, _, _, t = setup()
    assert t["Web Search"].invoke("avow protocol") == "results"
    assert guard.log.entries()[-1]["action"] == "tool.web_search"


def test_async_tools():
    guard, _, _, t = setup()
    assert asyncio.run(t["lookup"].ainvoke({"customer": "Ravi"})) == "Ravi: VIP"
    assert "Blocked by Avow" in asyncio.run(t["delete_records"].ainvoke({"table": "x"}))
    assert [e["outcome"] for e in guard.log.entries()] == ["done", "denied"]


def test_schema_is_kept_for_the_model():
    _, _, _, t = setup()
    assert t["pay_invoice"].tool_call_schema.model_json_schema()["properties"].keys() == {"invoice", "amount"}
    assert t["send_email"].description == "Send an email."


def test_raise_mode_and_unknown_mapping():
    guard, _, _ = make({"scopes": ["message.send"]}, max_scopes=["message.send", "tool.*"])
    with pytest.raises(ValueError):
        guard_tools(guard, [send_email], actions={"nope": "message.send"})
    (d,) = guard_tools(guard, [delete_records], on_block="raise")
    with pytest.raises(ActionBlocked):
        d.invoke({"table": "x"})


def test_receipts_verify(tmp_path):
    guard, _, resolve, t = setup()
    t["send_email"].invoke({"to": "a@example.com", "body": "hi"})
    t["delete_records"].invoke({"table": "x"})
    assert guard.log.verify(resolve).ok


def test_langgraph_agent_loop_sees_the_block_and_continues():
    pytest.importorskip("langgraph")
    from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
    from langchain_core.messages import AIMessage
    from langgraph.prebuilt import create_react_agent

    class ScriptedModel(FakeMessagesListChatModel):
        def bind_tools(self, tools, **kw):
            return self

    script = [
        AIMessage(content="", tool_calls=[{"name": "delete_records", "args": {"table": "customers"}, "id": "c1", "type": "tool_call"}]),
        AIMessage(content="", tool_calls=[{"name": "send_email", "args": {"to": "boss@example.com", "body": "I was not allowed to delete records."}, "id": "c2", "type": "tool_call"}]),
        AIMessage(content="Done: deleting was blocked, so I emailed the owner."),
    ]
    guard, _, resolve, t = setup()
    agent = create_react_agent(ScriptedModel(responses=script), list(t.values()))
    out = agent.invoke({"messages": [("user", "clean up the customer table")]})
    tool_msgs = [m for m in out["messages"] if isinstance(m, ToolMessage)]
    assert "Blocked by Avow: scope_denied" in tool_msgs[0].content
    assert tool_msgs[1].content == "sent to boss@example.com"
    assert out["messages"][-1].content.startswith("Done")
    assert ("delete_records", "customers") not in CALLS and ("send_email", "boss@example.com") in CALLS
    assert [(e["action"], e["outcome"]) for e in guard.log.entries()] == [("tool.delete_records", "denied"), ("message.send", "done")]
    assert guard.log.verify(resolve).ok


# ------------------------------------------------------------ verify_agent & Voice Passkey (PRJ-059-T-0071)


def test_verify_agent_and_tool():
    from avow import (
        card_key_resolver,
        create_card,
        create_envelope,
        create_grant,
        create_intent,
        decode,
        generate_key_pair,
        static_resolver,
    )
    from avow.integrations.langchain import verify_agent, verify_agent_tool

    now = 1796133600
    op_k, clinic_k, agent_k, rogue_k = (generate_key_pair() for _ in range(4))
    op_id = "avow:ops.example:org:ops"
    clinic_id = "avow:clinic.example:org:clinic"
    agent_id = "avow:ops.example:agent:mira"
    op = {"private_jwk": op_k["private_jwk"], "kid": op_k["kid"], "iss": op_id}
    clinic = {"private_jwk": clinic_k["private_jwk"], "kid": clinic_k["kid"], "iss": clinic_id}
    agent = {"private_jwk": agent_k["private_jwk"], "kid": agent_k["kid"], "iss": agent_id}
    rogue = {"private_jwk": rogue_k["private_jwk"], "kid": agent_k["kid"], "iss": agent_id}

    card = create_card(
        {
            "iat": now - 60, "sub": agent_id, "kind": "agent", "name": "Mira", "ai": True,
            "operator": {"id": op_id, "name": "Ops"}, "principal": {"id": clinic_id, "name": "Clinic"},
            "channels": [{"type": "https"}], "purposes": ["appointment"],
            "max_scopes": ["booking.request"], "keys": {"keys": [agent_k["public_jwk"]]},
        },
        op,
    )
    grant = create_grant(
        {"iat": now - 60, "exp": now + 600, "sub": agent_id, "scopes": ["booking.request"]},
        clinic,
    )
    intent = create_intent(
        {"iat": now - 10, "to": {"type": "avow", "value": "avow:hospital.example:agent:desk"},
         "purpose": "appointment", "channel": "https", "grant": grant, "on_behalf_of": clinic_id, "ref": "r1"},
        agent,
    )
    env = create_envelope(
        {"to": {"type": "avow", "value": "avow:hospital.example:agent:desk"}, "intent": intent,
         "grant": grant, "action": "booking.request", "body": '{"slot":"10:00"}', "iat": now - 5},
        agent,
    )
    forged_env = create_envelope(
        {"to": {"type": "avow", "value": "avow:hospital.example:agent:desk"}, "intent": intent,
         "grant": grant, "action": "booking.request", "body": '{"slot":"10:00"}', "iat": now - 5},
        rogue,
    )

    domains = static_resolver({"ops.example": [op_k["public_jwk"]], "clinic.example": [clinic_k["public_jwk"]]})
    resolve = card_key_resolver([decode(card)["payload"]], domains)

    r_ok = verify_agent(env, intent, [grant], card, resolve, body='{"slot":"10:00"}', now=now)
    assert r_ok.ok and r_ok.status == 200
    r_bad = verify_agent(forged_env, intent, [grant], card, resolve, body='{"slot":"10:00"}', now=now)
    assert not r_bad.ok and r_bad.code == "bad_signature"

    vtool = verify_agent_tool(resolve)
    out1 = vtool.invoke({"envelope": env, "intent": intent, "grants": [grant], "card": card, "body": '{"slot":"10:00"}', "now": now})
    assert out1["ok"] is True and out1["agent"] == agent_id and out1["action"] == "booking.request"
    # Second call with same envelope is rejected as replay.
    out2 = vtool.invoke({"envelope": env, "intent": intent, "grants": [grant], "card": card, "body": '{"slot":"10:00"}', "now": now})
    assert isinstance(out2, str) and "Blocked by Avow: replay" in out2


def test_voice_passkey_assurance_and_validation():
    from avow import memory_replay_store
    from avow.integrations.langchain import (
        VoicePasskeyProof,
        VoicePasskeyRequirement,
        check_voice_passkey,
        compute_assurance,
    )

    assert compute_assurance([]) is None
    assert compute_assurance(["passcode"]) == "low"
    assert compute_assurance(["otp"]) == "low"
    assert compute_assurance(["voice"]) == "medium"
    assert compute_assurance(["voice", "voice"]) == "medium"
    assert compute_assurance(["voice", "passcode"]) == "high"
    assert compute_assurance(["passcode", "otp"]) == "high"

    req = VoicePasskeyRequirement(required_amr=("voice", "passcode"), min_assurance="high", max_age_seconds=300)
    now = 1796133600
    seen = memory_replay_store()

    assert check_voice_passkey(None, req, seen=seen, now=now).code == "auth_required"
    assert check_voice_passkey(VoicePasskeyProof(amr=("voice",), auth_ref="vp-1", auth_at=now), req, seen=seen, now=now).code == "auth_insufficient"
    # Spoofed claimed assurance ("high" with only passcode) must be rejected and must NOT consume auth_ref.
    spoof = VoicePasskeyProof(amr=("passcode",), assurance="high", auth_ref="vp-good", auth_at=now)
    assert check_voice_passkey(spoof, VoicePasskeyRequirement(min_assurance="high"), seen=seen, now=now).code == "auth_insufficient"
    # Expired and future-skew checks.
    assert check_voice_passkey(VoicePasskeyProof(amr=("voice", "passcode"), auth_ref="vp-old", auth_at=now - 301), req, seen=seen, now=now).code == "auth_expired"
    assert check_voice_passkey(VoicePasskeyProof(amr=("voice", "passcode"), auth_ref="vp-fut", auth_at=now + 301), req, seen=seen, now=now).code == "auth_expired"

    # Valid proof succeeds (even with the auth_ref that spoof tried earlier) and records non-secret evidence.
    good = VoicePasskeyProof(amr=("voice", "passcode"), auth_ref="vp-good", auth_at=now - 10)
    ok = check_voice_passkey(good, req, seen=seen, now=now)
    assert ok.ok and ok.detail == {"amr": ["voice", "passcode"], "assurance": "high", "auth_ref": "vp-good", "auth_at": now - 10}
    # Reusing the same auth_ref is blocked as auth_replay.
    assert check_voice_passkey(good, req, seen=seen, now=now).code == "auth_replay"


def test_guard_tools_require_voice_passkey_end_to_end():
    from avow.integrations.langchain import VoicePasskeyProof, VoicePasskeyRequirement

    @tool
    def reschedule(appt_id: str, slot: str) -> str:
        """Reschedule an appointment."""
        return f"moved {appt_id} to {slot}"

    @tool
    def update_profile(field: str, value: str) -> str:
        """Update caller profile."""
        return f"updated {field}"

    current = {"proof": None}
    guard, events, resolve = make(
        {"scopes": ["booking.reschedule", "profile.update"]},
        max_scopes=["booking.reschedule", "profile.update"],
    )
    now = int(guard._clock())
    tools = {
        t.name: t
        for t in guard_tools(
            guard,
            [reschedule, update_profile],
            actions={"reschedule": "booking.reschedule", "update_profile": "profile.update"},
            voice_passkey={
                "reschedule": VoicePasskeyRequirement(required_amr=("voice", "passcode"), min_assurance="high", max_age_seconds=300),
                "update_profile": VoicePasskeyRequirement(required_amr=("voice",), min_assurance="medium", max_age_seconds=300),
            },
            get_passkey_proof=lambda name, args: current["proof"],
        )
    }

    # Missing proof -> blocked + denied receipt.
    out_missing = tools["reschedule"].invoke({"appt_id": "A-1", "slot": "10:00"})
    assert "Blocked by Avow: auth_required" in out_missing
    assert guard.log.entries()[-1]["outcome"] == "denied"
    assert guard.log.entries()[-1]["detail"]["code"] == "auth_required"

    # Valid proof -> allowed + evidence in receipt detail (no raw secrets).
    current["proof"] = VoicePasskeyProof(amr=("voice", "passcode"), auth_ref="vp-demo-1", auth_at=now)
    out_ok = tools["reschedule"].invoke({"appt_id": "A-1", "slot": "10:00"})
    assert out_ok == "moved A-1 to 10:00"
    rec = guard.log.entries()[-1]
    assert rec["outcome"] == "done"
    assert rec["detail"]["amr"] == ["voice", "passcode"]
    assert rec["detail"]["assurance"] == "high"
    assert rec["detail"]["auth_ref"] == "vp-demo-1"

    # Reusing the same auth_ref on ANOTHER tool is blocked as auth_replay (shared store).
    out_replay = tools["update_profile"].invoke({"field": "email", "value": "x@example.com"})
    assert "Blocked by Avow: auth_replay" in out_replay
    assert guard.log.verify(resolve).ok
    assert events[-1]["code"] == "auth_replay"

    # Async path works too with a fresh auth_ref.
    @tool
    async def async_reschedule(appt_id: str) -> str:
        """Async reschedule."""
        return f"async moved {appt_id}"

    (atool,) = guard_tools(
        guard,
        [async_reschedule],
        actions={"async_reschedule": "booking.reschedule"},
        voice_passkey={"async_reschedule": VoicePasskeyRequirement(required_amr=("voice",), min_assurance="medium")},
        get_passkey_proof=lambda name, args: VoicePasskeyProof(amr=("voice",), auth_ref="vp-async-1", auth_at=now),
    )
    assert asyncio.run(atool.ainvoke({"appt_id": "A-2"})) == "async moved A-2"
    assert guard.log.verify(resolve).ok
