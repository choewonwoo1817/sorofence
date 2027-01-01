"""Tests for the reusable SoroFence core (sorofence_core)."""

from __future__ import annotations

import json

import pytest

from sorofence_core import (
    CAPABILITY_DENY_REASONS,
    Capability,
    CapabilityError,
    CapabilityLedger,
    InMemoryCapabilityLedger,
    Intent,
    IntentError,
    Policy,
    canonical_intent_json,
    evaluate_rules,
    intent_diff,
    intent_hash,
    intent_hash_bytes,
    normalize_intent,
    run_capability_parity_vectors,
)
from sorofence_core.intent import intent_for_x402, verify_intent_hash

XLM = 10_000_000
NOW = 1_797_163_200
DAY = NOW // 86_400
LEDGER = 1_000

INTENT = {
    "merchant": "merchant_a",
    "resource": "market-intel",
    "action": "x402.purchase",
    "qty": 1,
    "max_unit_price": 10_000_000,
    "currency": "XLM",
    "task_id": "task-001",
}
H_OK = intent_hash(INTENT)
POLICY = Policy(active=True, per_tx_limit=5 * XLM, daily_limit=10 * XLM, allowed_merchants=("merchant_a", "merchant_b"))


def _ledger() -> InMemoryCapabilityLedger:
    ledger = InMemoryCapabilityLedger(token="vault_token", ledger=LEDGER, now=NOW, vault_balance=100 * XLM)
    ledger.set_policy("agent", POLICY)
    return ledger


def _cap(**overrides) -> Capability:
    data = {
        "cap_id": "cap-1",
        "agent": "agent",
        "merchant": "merchant_a",
        "token": "vault_token",
        "max_amount": 4 * XLM,
        "expiry_ledger": LEDGER + 10,
        "intent_hash": H_OK,
        "active": True,
    }
    data.update(overrides)
    return Capability.from_dict(data)


@pytest.mark.parametrize("mode", ["revoked", "expired", "quarantined"])
def test_ancestor_agent_controls_child_and_delegation_budget(mode):
    from dataclasses import replace
    ledger = _ledger()
    ledger.set_policy("worker", POLICY)
    ledger.register_capability(_cap(cap_id="root", max_amount=5 * XLM))
    ledger.enable_delegation("root", 3)
    params = dict(parent_cap_id="root", child_cap_id="child", sub_agent="worker",
                  child_max_amount=2 * XLM, child_expiry_ledger=LEDGER + 5, child_intent_hash=H_OK)
    with pytest.raises(CapabilityError) as invalid:
        ledger.delegate_capability(**{**params, "sub_agent": "missing"})
    assert invalid.value.code == "DelegationNotAllowed"
    assert ledger.get_capability("root").max_amount == 5 * XLM
    ledger.delegate_capability(**params)
    with pytest.raises(CapabilityError) as cycle:
        ledger.delegate_capability(**{**params, "parent_cap_id": "child", "child_cap_id": "cycle", "sub_agent": "agent"})
    assert cycle.value.code == "SelfDelegationNotAllowed"
    assert ledger.get_capability("child").max_amount == 2 * XLM
    if mode == "revoked":
        ledger.set_policy("agent", replace(POLICY, active=False))
    elif mode == "expired":
        ledger.set_policy("agent", replace(POLICY, expires_at=NOW - 1))
    else:
        ledger.configure_circuit_breaker("agent", 1)
        ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=XLM, cap_id="root", intent_hash="f" * 64)
    assert ledger.has_revoked_ancestor("child")
    receipt = ledger.spend_with_capability(agent="worker", merchant="merchant_a", amount=XLM, cap_id="child", intent_hash=H_OK)
    assert not receipt.approved and receipt.reason == "CapabilityParentRevoked"
    with pytest.raises(CapabilityError) as revoked:
        ledger.delegate_capability(**{**params, "child_cap_id": "another"})
    assert revoked.value.code == "DelegationNotAllowed"
    assert ledger.get_capability("root").max_amount == 3 * XLM


def test_disabling_quarantine_records_same_audit_as_explicit_clear():
    ledgers = [_ledger(), _ledger()]
    for ledger in ledgers:
        ledger.register_capability(_cap())
        ledger.configure_circuit_breaker("agent", 1)
        ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=XLM, cap_id="cap-1", intent_hash="f" * 64)
    ledgers[0].configure_circuit_breaker("agent", 0)
    ledgers[1].clear_quarantine("agent")
    assert ledgers[0].get_audit_chain() == ledgers[1].get_audit_chain()
    assert ledgers[0].quarantine_trail == ledgers[1].quarantine_trail


def test_audit_address_hash_has_no_optional_sdk_dependency(monkeypatch):
    import hashlib
    import sys

    from stellar_sdk import Address, Keypair

    from sorofence_core.capability import _address_xdr_hash
    address = Keypair.from_raw_ed25519_public_key(bytes(range(32))).public_key
    expected = hashlib.sha256(Address(address).to_xdr_sc_val().to_xdr_bytes()).digest()
    monkeypatch.setitem(sys.modules, "stellar_sdk", None)
    assert _address_xdr_hash(address) == expected


# ---------------------------------------------------------------------------
# Canonical intent commitment
# ---------------------------------------------------------------------------


def test_intent_hash_is_deterministic_across_key_orders_and_whitespace():
    reordered = dict(reversed(list(INTENT.items())))
    assert intent_hash(INTENT) == intent_hash(reordered)
    assert canonical_intent_json(INTENT) == canonical_intent_json(reordered)
    # Canonical JSON: sorted keys, no spaces, UTF-8 text kept verbatim.
    assert canonical_intent_json(INTENT).startswith('{"action":"x402.purchase","currency":"XLM"')
    assert " " not in canonical_intent_json(INTENT)
    assert len(intent_hash_bytes(INTENT)) == 32
    assert len(H_OK) == 64 and H_OK == H_OK.lower()


def test_intent_commitment_changes_on_every_authorized_field():
    base = intent_hash(INTENT)
    mutations = {
        "merchant": dict(INTENT, merchant="merchant_b"),
        "resource": dict(INTENT, resource="threat-feed"),
        "action": dict(INTENT, action="transfer"),
        "qty": dict(INTENT, qty=2),
        "max_unit_price": dict(INTENT, max_unit_price=10_000_001),
        "currency": dict(INTENT, currency="USDC"),
        "task_id": dict(INTENT, task_id="task-002"),
    }
    hashes = {field: intent_hash(intent) for field, intent in mutations.items()}
    assert len(set(hashes.values())) == len(mutations)
    assert base not in hashes.values()
    for field, intent in mutations.items():
        diff = intent_diff(INTENT, intent)
        assert diff["matches"] is False
        assert [f["field"] for f in diff["fields"]] == [field]
        assert diff["fields"][0]["expected"] == INTENT[field]
        assert diff["fields"][0]["actual"] == intent[field]


def test_intent_diff_reports_no_changed_fields_for_identical_intent():
    diff = intent_diff(INTENT, dict(INTENT))
    assert diff["matches"] is True
    assert diff["expected_hash"] == diff["actual_hash"] == H_OK
    assert diff["fields"] == []


def test_intent_validation_rejects_malformed_inputs():
    with pytest.raises(IntentError):
        normalize_intent(dict(INTENT, extra="x"))
    with pytest.raises(IntentError):
        normalize_intent({k: v for k, v in INTENT.items() if k != "task_id"})
    with pytest.raises(IntentError):
        normalize_intent(dict(INTENT, qty=0))
    with pytest.raises(IntentError):
        normalize_intent(dict(INTENT, qty=True))
    with pytest.raises(IntentError):
        normalize_intent(dict(INTENT, max_unit_price=1.5))
    with pytest.raises(IntentError):
        normalize_intent(dict(INTENT, merchant="  "))


@pytest.mark.parametrize("price", [1.75, True, "10", -1])
def test_x402_price_requires_nonnegative_integer_base_units(price):
    with pytest.raises(IntentError, match="max_unit_price"):
        intent_for_x402(resource_id="data", merchant="A", task_id="001", amount_base_units=price)


@pytest.mark.parametrize("field", ["qty", "max_unit_price"])
def test_intent_fields_fit_the_sdk_integer_range(field):
    limit = (1 << 127) - 1
    intent = Intent.from_dict({**INTENT, field: limit})
    assert str(limit) in intent.canonical_json()
    with pytest.raises(IntentError, match=field):
        canonical_intent_json({**INTENT, field: limit + 1})


def test_intent_errors_have_a_consistent_api():
    with pytest.raises(IntentError, match="field names"):
        normalize_intent({**INTENT, 1: "extra"})
    assert not verify_intent_hash(INTENT, "가" * 64)


def test_intent_typed_wrapper_and_x402_helper_agree():
    intent = Intent.from_dict(INTENT)
    assert intent.commitment_hex() == H_OK
    assert Intent.from_dict(intent.to_dict()) == intent
    x402 = intent_for_x402(resource_id="market-intel", merchant="merchant_a", amount_base_units=10_000_000, task_id="task-001")
    assert x402.commitment_hex() == H_OK
    assert verify_intent_hash(x402, H_OK) is True
    assert verify_intent_hash(x402, H_OK.upper()) is True
    assert verify_intent_hash(x402, "0" * 64) is False
    assert verify_intent_hash(x402, None) is False  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Capability lifecycle & state machine
# ---------------------------------------------------------------------------


def test_capability_serialization_preserves_contract_types():
    cap = _cap(active=False)
    assert Capability.from_dict(cap.to_dict()) == cap
    for key, value in (("active", "false"), ("max_amount", 2.5), ("expiry_ledger", True), ("agent", None)):
        with pytest.raises(ValueError, match=key):
            Capability.from_dict({**cap.to_dict(), key: value})
    for invalid in (_cap(max_amount=2**127), _cap(expiry_ledger=2**32)):
        with pytest.raises(CapabilityError):
            _ledger().register_capability(invalid)


def test_capability_adapter_matches_preview_and_keeps_snapshot_independent():
    from sorofence_core.capability import redeem_capability

    ledger = _ledger()
    ledger.set_policy("delegate", POLICY)
    ledger.register_capability(_cap())
    ledger.enable_delegation("cap-1", 1)
    params = dict(parent_cap_id="cap-1", child_cap_id="child", sub_agent="delegate",
                  child_max_amount=XLM, child_expiry_ledger=LEDGER + 5, child_intent_hash=H_OK)
    before = ledger.state_snapshot()
    for key, value in (("child_max_amount", 1.5), ("child_expiry_ledger", LEDGER + 1.5), ("child_cap_id", "")):
        with pytest.raises(CapabilityError) as err:
            ledger.delegate_capability(**{**params, key: value})
        assert err.value.code == "InvalidCapability"
        assert ledger.state_snapshot() == before

    ledger.delegate_capability(**params)
    snapshot = ledger.state_snapshot()
    snapshot["audit_chain"]["entries"][0]["amount"] = "0"
    snapshot["delegation_trail"][0]["sub_agent"] = "edited"
    assert ledger.verify_audit_chain()["ok"]
    assert ledger.delegation_trail[0]["sub_agent"] == "delegate"

    request = dict(agent="delegate", merchant="merchant_a", amount=XLM, cap_id="child", intent_hash=H_OK)
    ledger.set_guardian("guardian")
    ledger.guardian_quarantine(caller="guardian", agent="delegate")
    preview = ledger.preview_spend_with_capability(**request)
    assert preview.reason == "AgentQuarantined"
    assert redeem_capability(ledger, **request) == preview
    ledger.clear_quarantine("delegate")
    assert ledger.preview_spend_with_capability(**request).approved
    ledger.revoke_capability("cap-1")
    preview = ledger.preview_spend_with_capability(**request)
    assert preview.reason == "CapabilityParentRevoked"
    assert redeem_capability(ledger, **request) == preview
    assert not ledger.is_nullifier_consumed("child")

    ledger.register_capability(_cap(cap_id="next"))
    request.update(agent="agent", cap_id="next")
    approved = ledger.preview_spend_with_capability(**request)
    assert approved.approved and redeem_capability(ledger, **request) == approved
    assert ledger.is_nullifier_consumed("next")


def test_registration_validation_and_duplicate_and_revoke():
    ledger = _ledger()
    registered = ledger.register_capability(_cap())
    assert registered == _cap()
    assert ledger.capability_status("cap-1") == "active"
    with pytest.raises(CapabilityError) as dup:
        ledger.register_capability(_cap())
    assert dup.value.code == "CapabilityAlreadyExists"

    invalid_cases = [
        _cap(cap_id="c-amount", max_amount=0),
        _cap(cap_id="c-expiry", expiry_ledger=LEDGER),
        _cap(cap_id="c-token", token="other_token"),
        _cap(cap_id="c-intent", intent_hash="not-a-hash"),
        _cap(cap_id=""),
    ]
    for capability in invalid_cases:
        with pytest.raises(CapabilityError) as exc:
            ledger.register_capability(capability)
        assert exc.value.code == "InvalidCapability"

    ledger.revoke_capability("cap-1")
    assert ledger.capability_status("cap-1") == "revoked"
    with pytest.raises(CapabilityError) as missing:
        ledger.revoke_capability("nope")
    assert missing.value.code == "CapabilityNotFound"


def test_happy_path_consumes_nullifier_and_moves_value():
    ledger = _ledger()
    ledger.register_capability(_cap())
    assert isinstance(ledger, CapabilityLedger)

    decision = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert decision.approved is True and decision.reason == "None"
    assert decision.spent_today == 2 * XLM and decision.daily_remaining == 8 * XLM
    assert ledger.is_nullifier_consumed("cap-1") is True
    assert ledger.get_nullifier("cap-1").consumed_ledger == LEDGER
    assert ledger.vault_balance() == 98 * XLM
    assert ledger.paid_out == {"merchant_a": 2 * XLM}
    assert ledger.capability_status("cap-1") == "consumed"
    assert [e["kind"] for e in ledger.spend_trail] == ["CapabilitySpent"]
    assert ledger.deny_trail == []


def test_replay_is_denied_without_moving_tokens_and_leaves_deny_trail():
    ledger = _ledger()
    ledger.register_capability(_cap())
    first = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert first.approved
    second = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=1 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert second.approved is False and second.reason == "CapabilityReplayed"
    assert ledger.vault_balance() == 98 * XLM
    assert ledger.paid_out == {"merchant_a": 2 * XLM}
    assert ledger.deny_trail[-1]["kind"] == "CapabilityDenied"
    assert ledger.deny_trail[-1]["reason"] == "CapabilityReplayed"
    assert ledger.deny_trail[-1]["cap_id"] == "cap-1"
    # The denial did not advance the daily bucket either.
    assert ledger.get_daily_spend("agent") == (DAY, 2 * XLM)


def test_same_merchant_intent_swap_under_cap_is_intent_mismatch():
    ledger = _ledger()
    ledger.register_capability(_cap(max_amount=4 * XLM))
    swapped = intent_hash(dict(INTENT, max_unit_price=40_000_000))
    decision = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=swapped)
    assert decision.approved is False and decision.reason == "IntentMismatch"
    assert ledger.is_nullifier_consumed("cap-1") is False
    assert ledger.capability_status("cap-1") == "active"
    assert ledger.vault_balance() == 100 * XLM
    # The capability can still be used later with the exact authorized intent.
    ok = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert ok.approved is True


def test_expiry_revocation_agent_and_merchant_binding():
    ledger = _ledger()
    ledger.register_capability(_cap())
    ledger.set_clock(ledger=LEDGER + 11)
    expired = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert expired.reason == "CapabilityExpired"
    ledger.set_clock(ledger=LEDGER + 10)
    at_expiry = ledger.preview_spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert at_expiry.approved is True

    # Cross-agent hijack: capability bound to another agent.
    ledger_b = _ledger()
    ledger_b.set_policy("agent", POLICY)
    ledger_b.inject_capability(_cap(agent="other_agent"))
    hijack = ledger_b.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert hijack.reason == "CapabilityAgentMismatch"

    # Merchant binding: capability authorized merchant_b, request pays merchant_a.
    ledger_c = _ledger()
    ledger_c.inject_capability(_cap(merchant="merchant_b"))
    wrong_merchant = ledger_c.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert wrong_merchant.reason == "CapabilityMerchantMismatch"

    # Revoked capability.
    ledger_d = _ledger()
    ledger_d.register_capability(_cap())
    ledger_d.revoke_capability("cap-1")
    revoked = ledger_d.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert revoked.reason == "CapabilityRevoked"


def test_amount_tamper_under_cap_vs_above_cap():
    ledger = _ledger()
    ledger.register_capability(_cap(max_amount=3 * XLM))
    over = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=4 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert over.approved is False and over.reason == "CapabilityAmountExceeds"
    assert ledger.is_nullifier_consumed("cap-1") is False
    exact = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=3 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert exact.approved is True


def test_capability_never_widens_the_base_policy():
    # Merchant not allowlisted despite capability binding matching.
    ledger = _ledger()
    ledger.inject_capability(_cap(merchant="merchant_unlisted", max_amount=5 * XLM))
    denied = ledger.spend_with_capability(agent="agent", merchant="merchant_unlisted", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert denied.reason == "MerchantNotAllowed"

    # Per-transaction limit.
    ledger_b = _ledger()
    ledger_b.inject_capability(_cap(max_amount=10 * XLM))
    over_tx = ledger_b.spend_with_capability(agent="agent", merchant="merchant_a", amount=6 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert over_tx.reason == "AmountExceedsPerTx"

    # Daily bucket.
    ledger_c = _ledger()
    ledger_c.set_daily_bucket("agent", DAY, 9 * XLM)
    ledger_c.inject_capability(_cap(max_amount=4 * XLM))
    over_daily = ledger_c.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert over_daily.reason == "AmountExceedsDailyLimit"

    # Vault balance.
    ledger_d = _ledger()
    ledger_d.set_vault_balance(1 * XLM)
    ledger_d.inject_capability(_cap())
    poor = ledger_d.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert poor.reason == "VaultInsufficient"

    # Kill switch.
    ledger_e = _ledger()
    ledger_e.set_paused(True)
    ledger_e.inject_capability(_cap())
    paused = ledger_e.spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert paused.reason == "VaultPaused"


@pytest.mark.parametrize("invalid_amount", [0, 1.75, True, "1", 2**127])
def test_preview_is_pure_and_invalid_amount_is_an_error_without_side_effects(invalid_amount):
    ledger = _ledger()
    ledger.register_capability(_cap())
    preview = ledger.preview_spend_with_capability(agent="agent", merchant="merchant_a", amount=2 * XLM, cap_id="cap-1", intent_hash=H_OK)
    assert preview.approved is True
    assert ledger.is_nullifier_consumed("cap-1") is False
    assert ledger.spend_trail == [] and ledger.deny_trail == []

    before = ledger.vault_balance(), ledger.get_daily_spend("agent"), ledger.get_audit_chain()
    error = ledger.spend_with_capability(
        agent="agent", merchant="merchant_a", amount=invalid_amount, cap_id="cap-1", intent_hash=H_OK
    )
    assert error.error == "InvalidAmount"
    assert before == (ledger.vault_balance(), ledger.get_daily_spend("agent"), ledger.get_audit_chain())
    assert not ledger.is_nullifier_consumed("cap-1")
    assert not ledger.paid_out
    assert ledger.spend_trail == [] and ledger.deny_trail == []


def test_deny_reason_codes_match_contract_enum_order():
    assert CAPABILITY_DENY_REASONS[0] == "None"
    assert CAPABILITY_DENY_REASONS.index("VaultPaused") == 1
    assert CAPABILITY_DENY_REASONS.index("VaultInsufficient") == 8
    assert CAPABILITY_DENY_REASONS.index("CapabilityNotFound") == 9
    assert CAPABILITY_DENY_REASONS.index("CapabilityExpired") == 11
    assert CAPABILITY_DENY_REASONS.index("CapabilityReplayed") == 12
    assert CAPABILITY_DENY_REASONS.index("IntentMismatch") == 13
    assert CAPABILITY_DENY_REASONS.index("CapabilityAmountExceeds") == 17


# ---------------------------------------------------------------------------
# Parity vectors
# ---------------------------------------------------------------------------


def test_base_parity_vectors_match_core_engine():
    from console.preflight import run_parity_vectors

    result = run_parity_vectors()
    assert result["total"] == 26 and result["passed"] == 26 and result["failed"] == []
    # The core evaluate_rules is the same function object re-exported by preflight.
    assert evaluate_rules is __import__("console.preflight", fromlist=["evaluate_rules"]).evaluate_rules


def test_capability_parity_vectors_all_pass_in_python_state_machine():
    result = run_capability_parity_vectors()
    assert result["total"] == 25 and result["passed"] == 25, result["failed"]
    reasons = {
        json.loads(json.dumps(r["decision"])).get("reason") if "reason" in r["decision"] else r["decision"].get("error")
        for r in result["results"]
    }
    for required in ("IntentMismatch", "CapabilityReplayed", "CapabilityExpired", "CapabilityAgentMismatch", "CapabilityAmountExceeds"):
        assert required in reasons


def test_x402_verifier_maps_every_capability_deny_reason_to_a_policy_code():
    from x402_demo.verifier import POLICY_ERROR_REASON

    capability_reasons = CAPABILITY_DENY_REASONS[9:]
    assert len(capability_reasons) == 17
    for reason in capability_reasons:
        assert POLICY_ERROR_REASON.get(reason) == f"policy_{reason_to_code(reason)}"


def test_v6_circuit_breaker_auto_quarantines_and_owner_clears():
    ledger = _ledger()
    cb = ledger.configure_circuit_breaker("agent", 2)
    assert cb.max_consecutive_denials == 2 and cb.quarantined is False

    ledger.register_capability(_cap(cap_id="cap-cb", max_amount=3 * XLM, intent_hash=H_OK))
    h_swap = "b" * 64 if H_OK != "b" * 64 else "c" * 64
    # 2 consecutive IntentMismatch probes trip autonomous quarantine
    d1 = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=XLM, cap_id="cap-cb", intent_hash=h_swap)
    assert d1.reason == "IntentMismatch" and ledger.get_circuit_breaker("agent").quarantined is False
    d2 = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=XLM, cap_id="cap-cb", intent_hash=h_swap)
    assert d2.reason == "IntentMismatch" and ledger.get_circuit_breaker("agent").quarantined is True
    assert ledger.quarantine_trail[-1]["kind"] == "AgentAutoQuarantined"

    # Authentic intent is now blocked by AgentQuarantined until owner clears
    blocked = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=XLM, cap_id="cap-cb", intent_hash=H_OK)
    assert blocked.approved is False and blocked.reason == "AgentQuarantined"

    ledger.clear_quarantine("agent")
    assert ledger.get_circuit_breaker("agent").quarantined is False
    resumed = ledger.spend_with_capability(agent="agent", merchant="merchant_a", amount=XLM, cap_id="cap-cb", intent_hash=H_OK)
    assert resumed.approved is True


def test_v6_a2a_delegation_conserves_budget_and_cascades_revocation():
    ledger = _ledger()
    ledger.set_policy(
        "other_agent",
        Policy(active=True, per_tx_limit=5 * XLM, daily_limit=10 * XLM, allowed_merchants=("merchant_a",), expires_at=0),
    )
    ledger.register_capability(_cap(cap_id="cap-root", max_amount=5 * XLM, expiry_ledger=LEDGER + 200, intent_hash=H_OK))
    # Fail-safe: cannot delegate before owner opts in
    with pytest.raises(CapabilityError) as err:
        ledger.delegate_capability(
            parent_cap_id="cap-root",
            child_cap_id="cap-child-a",
            sub_agent="other_agent",
            child_max_amount=2 * XLM,
            child_expiry_ledger=LEDGER + 100,
            child_intent_hash=H_OK,
        )
    assert err.value.code == "DelegationNotAllowed"

    ledger.enable_delegation("cap-root", 2)
    ledger.delegate_capability(
        parent_cap_id="cap-root",
        child_cap_id="cap-child-a",
        sub_agent="other_agent",
        child_max_amount=3 * XLM,
        child_expiry_ledger=LEDGER + 100,
        child_intent_hash=H_OK,
    )
    # Parent remaining attenuated 5 -> 2 XLM; delegating 3 XLM more must fail (zero inflation!)
    assert ledger.get_capability("cap-root").max_amount == 2 * XLM
    with pytest.raises(CapabilityError) as over:
        ledger.delegate_capability(
            parent_cap_id="cap-root",
            child_cap_id="cap-child-b",
            sub_agent="other_agent",
            child_max_amount=3 * XLM,
            child_expiry_ledger=LEDGER + 100,
            child_intent_hash=H_OK,
        )
    assert over.value.code == "DelegationExceedsParent"

    # Owner revokes root -> cascades immediately to child_a
    ledger.revoke_capability("cap-root")
    assert ledger.capability_status("cap-child-a") == "parent_revoked"
    denied = ledger.spend_with_capability(
        agent="other_agent",
        merchant="merchant_a",
        amount=XLM,
        cap_id="cap-child-a",
        intent_hash=H_OK,
    )
    assert denied.approved is False and denied.reason == "CapabilityParentRevoked"


def test_v8_merkle_blind_allowlist_scales_to_1000_merchants_and_blocks_tamper():
    from sorofence_core import MerkleAllowlist, compute_cosign_digest, verify_merkle_proof

    entries = [(f"merchant-{i:04d}", f"salt-{i:04d}") for i in range(1000)]
    tree = MerkleAllowlist(entries)
    assert tree.count == 1000
    assert tree.depth == 10  # log2(1000) == 10 levels -> 32 B root on-chain!
    assert len(tree.root_hex) == 64

    proof = tree.proof_for("merchant-0512")
    assert len(proof["proof"]) == 10
    assert verify_merkle_proof(
        root=tree.root_hex,
        merchant="merchant-0512",
        leaf_salt=proof["leaf_salt"],
        proof=proof["proof"],
    )
    # Wrong salt or unlisted rogue merchant fails cryptographically.
    assert not verify_merkle_proof(
        root=tree.root_hex,
        merchant="merchant-0512",
        leaf_salt="wrong-salt",
        proof=proof["proof"],
    )
    assert not verify_merkle_proof(
        root=tree.root_hex,
        merchant="merchant-rogue",
        leaf_salt=proof["leaf_salt"],
        proof=proof["proof"],
    )

    # Tier-2 co-sign digest changes on any bound parameter.
    d1 = compute_cosign_digest(
        contract="C_CONTRACT",
        agent="G_AGENT",
        merchant="G_MERCHANT",
        amount=3 * XLM,
        intent_hash=H_OK,
        expiry_ledger=1200,
    )
    d2 = compute_cosign_digest(
        contract="C_CONTRACT",
        agent="G_AGENT",
        merchant="G_MERCHANT",
        amount=4 * XLM,
        intent_hash=H_OK,
        expiry_ledger=1200,
    )
    assert len(d1) == 64 and d1 != d2


def test_f16_lone_surrogate_in_intent_raises_intent_error_not_unicode_error():
    bad_intent = dict(INTENT, resource="bad-\ud800-resource")
    with pytest.raises(IntentError):
        intent_hash(bad_intent)


def reason_to_code(reason: str) -> str:
    # CamelCase -> snake_case (CapabilityAgentMismatch -> capability_agent_mismatch)
    out: list[str] = []
    for index, ch in enumerate(reason):
        if ch.isupper() and index > 0:
            out.append("_")
        out.append(ch.lower())
    return "".join(out)


def test_invalid_audit_fields_report_invalid_entry():
    from sorofence_core.capability import verify_audit_chain

    row = dict(seq=1, prev_head="0" * 64, new_head="1" * 64, event_kind=1, reason=0,
               amount="1", timestamp=1, ledger=1, agent="agent", merchant="merchant")
    for invalid in [{}, None, {**row, "reason": True}, {**row, "ledger": 2**32}, {**row, "amount": "invalid"}]:
        assert verify_audit_chain([invalid])["error"] == "invalid_entry"


def test_capability_hex_has_one_identity_through_delegation_and_payment():
    ledger = _ledger()
    ledger.set_policy("worker", POLICY)
    root, child = "ab" * 32, "cd" * 32
    ledger.register_capability(_cap(cap_id=root.upper()))
    with pytest.raises(CapabilityError) as dup:
        ledger.register_capability(_cap(cap_id=root))
    assert dup.value.code == "CapabilityAlreadyExists"
    ledger.enable_delegation(root.upper(), 1)
    ledger.delegate_capability(parent_cap_id=root, child_cap_id=child.upper(), sub_agent="worker",
                               child_max_amount=XLM, child_expiry_ledger=LEDGER + 5, child_intent_hash=H_OK)
    assert ledger.get_delegation_meta(child.upper()).parent_cap_id == root
    payment = dict(agent="worker", merchant="merchant_a", amount=XLM, intent_hash=H_OK)
    assert ledger.spend_with_capability(cap_id=child.upper(), **payment).approved
    assert ledger.spend_with_capability(cap_id=child, **payment).reason == "CapabilityReplayed"
    assert ledger.capability_status(child.upper()) == "consumed"
    assert ledger.get_nullifier(child) == ledger.get_nullifier(child.upper())
    assert ledger.paid_out == {"merchant_a": XLM}
    assert ledger.verify_audit_chain()["ok"]
    ledger.revoke_capability(root.upper())
    assert ledger.capability_status(root) == "revoked"


def test_simulation_rejects_invalid_state_before_writes():
    ledger = _ledger()
    ledger.register_canary_capability(_cap(cap_id="CA" * 32))
    before = ledger.state_snapshot()
    with pytest.raises(ValueError):
        ledger.set_clock(ledger=LEDGER + 1, now=-1)
    with pytest.raises(ValueError):
        ledger.configure_circuit_breaker("agent", -1)
    with pytest.raises(CapabilityError):
        ledger.enable_delegation("ca" * 32, 1.5)
    assert ledger.state_snapshot() == before
    ledger.set_clock(ledger=LEDGER + 11)
    assert ledger.capability_status("ca" * 32) == "expired"


def test_encoding_failure_leaves_denial_counters_and_delegated_budget_unchanged():
    ledger = _ledger()
    ledger.register_capability(_cap())
    ledger.enable_delegation("cap-1", 1)
    ledger.configure_circuit_breaker("agent", 1)
    bad_address = "G" + "A" * 55
    ledger.set_policy(bad_address, POLICY)
    before = ledger.state_snapshot()
    with pytest.raises(ValueError, match="checksum"):
        ledger.spend_with_capability(agent="agent", merchant=bad_address, amount=XLM,
                                     cap_id="cap-1", intent_hash=H_OK)
    with pytest.raises(ValueError, match="checksum"):
        ledger.delegate_capability(parent_cap_id="cap-1", child_cap_id="worker-order", sub_agent=bad_address,
                                   child_max_amount=XLM, child_expiry_ledger=LEDGER + 5, child_intent_hash=H_OK)
    assert ledger.state_snapshot() == before
