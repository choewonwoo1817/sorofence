"""Parity and edge-case tests for the Python preflight engine."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from console.preflight import (
    DAY_SECONDS,
    DENY_REASONS,
    I128_MAX,
    PARITY_VECTORS_PATH,
    Policy,
    evaluate_rules,
    load_parity_vectors,
    run_parity_vectors,
)

T0 = 1_797_163_200  # day 20800, 12:00 UTC
XLM = 10_000_000


def make_policy(**overrides) -> Policy:
    data = {
        "active": True,
        "per_tx_limit": str(5 * XLM),
        "daily_limit": str(10 * XLM),
        "allowed_merchants": ["merchant_a"],
        "expires_at": 0,
    }
    data.update(overrides)
    return Policy.from_dict(data)


_UNSET = object()


def evaluate(amount: int, policy=_UNSET, **overrides):
    args = dict(
        paused=False,
        policy=make_policy() if policy is _UNSET else policy,
        spent_day=20800,
        spent_today=0,
        vault_balance=50 * XLM,
        now=T0,
        merchant="merchant_a",
        amount=amount,
    )
    args.update(overrides)
    return evaluate_rules(**args)


def test_parity_vectors_all_pass():
    result = run_parity_vectors()
    assert result["total"] == len(load_parity_vectors()["vectors"])
    assert result["total"] == 26
    evidence = Path(__file__).resolve().parents[2] / "deploy" / "testnet-evidence.json"
    recorded = json.loads(evidence.read_text(encoding="utf-8"))
    if recorded["status"] == "DEPLOYED":
        results = recorded["parity"]["results"]
        assert len(results) == 26 and all(entry["passed"] is True for entry in results)
        assert {entry["id"] for entry in result["results"]} == {entry["id"] for entry in results}
    assert result["failed"] == []
    assert result["passed"] == result["total"]
    for entry in result["results"]:
        assert entry["passed"], entry


def test_parity_vectors_cover_every_deny_reason_and_errors():
    doc = json.loads(Path(PARITY_VECTORS_PATH).read_text(encoding="utf-8"))
    reasons = set()
    errors = set()
    for vector in doc["vectors"]:
        expect = vector["expect"]
        if "error" in expect:
            errors.add(expect["error"])
        else:
            reasons.add(expect["reason"])
    assert set(DENY_REASONS) <= reasons
    assert errors == {"InvalidAmount"}
    ids = [v["id"] for v in doc["vectors"]]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("amount", [1.75, True, "1", 2**127])
def test_direct_preflight_requires_integer_stroops(amount):
    result = evaluate(amount)
    assert not result.approved and result.error == "InvalidAmount"
    assert result.spent_today == result.daily_remaining == 0


def test_non_positive_amounts_are_argument_errors():
    zero = evaluate(0)
    assert zero.error == "InvalidAmount"
    assert not zero.approved
    negative = evaluate(-XLM)
    assert negative.error == "InvalidAmount"
    # Arguments are checked before paused / registration, matching the contract.
    assert evaluate(0, paused=True).error == "InvalidAmount"
    assert evaluate(0, policy=None).error == "InvalidAmount"


def test_check_precedence_matches_contract():
    # paused wins over everything
    assert evaluate(XLM, paused=True, policy=None).reason == "VaultPaused"
    # unregistered next
    assert evaluate(XLM, policy=None, vault_balance=0).reason == "AgentNotRegistered"
    # revoked before expiry/merchant
    revoked = make_policy(active=False, expires_at=1, allowed_merchants=[])
    assert evaluate(XLM, policy=revoked, now=T0 + 10, merchant="x").reason == "AgentRevoked"
    # expired before merchant
    expired = make_policy(expires_at=T0 - 1, allowed_merchants=[])
    assert evaluate(XLM, policy=expired, merchant="x").reason == "PolicyExpired"
    # merchant before per-tx
    assert evaluate(99 * XLM, merchant="x").reason == "MerchantNotAllowed"
    # per-tx before daily
    assert evaluate(9 * XLM, spent_today=9 * XLM).reason == "AmountExceedsPerTx"
    # daily before vault
    assert evaluate(2 * XLM, spent_today=9 * XLM, vault_balance=0).reason == "AmountExceedsDailyLimit"
    # vault last
    assert evaluate(2 * XLM, vault_balance=XLM).reason == "VaultInsufficient"


def test_daily_bucket_rolls_over_at_utc_midnight():
    day = T0 // DAY_SECONDS
    just_before_midnight = (day + 1) * DAY_SECONDS - 1
    midnight = (day + 1) * DAY_SECONDS

    before = evaluate(5 * XLM, spent_day=day, spent_today=10 * XLM, now=just_before_midnight)
    assert not before.approved
    assert before.reason == "AmountExceedsDailyLimit"
    assert before.day == day

    after = evaluate(5 * XLM, spent_day=day, spent_today=10 * XLM, now=midnight)
    assert after.approved
    assert after.day == day + 1
    assert after.spent_today == 5 * XLM
    assert after.daily_remaining == 5 * XLM


def test_i128_overflow_is_a_daily_limit_denial_not_a_wraparound():
    policy = make_policy(per_tx_limit=str(50 * XLM), daily_limit=str(I128_MAX))
    decision = evaluate(10, policy=policy, spent_today=I128_MAX - 5, vault_balance=I128_MAX)
    assert decision.reason == "AmountExceedsDailyLimit"
    assert decision.spent_today == I128_MAX - 5
    assert decision.daily_remaining == 5


def test_remaining_is_clamped_to_zero_when_tightened_policy_is_already_exceeded():
    decision = evaluate(XLM, spent_today=12 * XLM)
    assert decision.reason == "AmountExceedsDailyLimit"
    assert decision.spent_today == 12 * XLM
    assert decision.daily_remaining == 0


def test_policy_changes_keep_realized_spend_until_utc_midnight():
    midnight = (T0 // DAY_SECONDS + 1) * DAY_SECONDS
    first = evaluate(5 * XLM, now=midnight - 1)
    assert first.approved
    lowered = make_policy(per_tx_limit=2 * XLM, daily_limit=4 * XLM)
    raised = make_policy(per_tx_limit=2 * XLM, daily_limit=6 * XLM)
    denied = evaluate(XLM, lowered, spent_today=first.spent_today, now=midnight - 1)
    assert not denied.approved and denied.reason == "AmountExceedsDailyLimit"
    assert (denied.spent_today, denied.daily_remaining) == (5 * XLM, 0)
    exact = evaluate(XLM, raised, spent_today=denied.spent_today, now=midnight - 1)
    assert exact.approved and (exact.spent_today, exact.daily_remaining) == (6 * XLM, 0)
    fresh = evaluate(XLM, raised, spent_day=exact.day, spent_today=exact.spent_today, now=midnight)
    assert fresh.approved and fresh.day == exact.day + 1
    assert (fresh.spent_today, fresh.daily_remaining) == (XLM, 5 * XLM)


def test_expiry_boundary_is_inclusive():
    policy = make_policy(expires_at=T0)
    assert evaluate(XLM, policy=policy, now=T0).approved
    assert evaluate(XLM, policy=policy, now=T0 + 1).reason == "PolicyExpired"


def test_policy_validation_mirrors_contract():
    assert make_policy().validate(T0) is None
    assert make_policy(per_tx_limit="0").validate(T0) == "InvalidPolicy"
    assert make_policy(per_tx_limit="-1").validate(T0) == "InvalidPolicy"
    assert make_policy(per_tx_limit=str(10 * XLM), daily_limit=str(5 * XLM)).validate(T0) == "InvalidPolicy"
    assert make_policy(expires_at=T0).validate(T0) == "InvalidPolicy"
    assert make_policy(expires_at=T0 + 1).validate(T0) is None
    too_many = make_policy(allowed_merchants=[f"m{i}" for i in range(33)])
    assert too_many.validate(T0) == "TooManyMerchants"
    assert make_policy(allowed_merchants=[f"m{i}" for i in range(32)]).validate(T0) is None


def test_policy_dict_roundtrip():
    policy = make_policy(expires_at=T0 + 3600)
    again = Policy.from_dict(policy.to_dict())
    assert again == policy
    assert again.allowed_merchants == ("merchant_a",)
    assert int(again.to_dict()["per_tx_limit"]) == 5 * XLM


def test_amounts_accept_plain_strings_from_scenario():
    # Scenario files carry base-unit strings; int() conversion is exercised everywhere.
    decision = evaluate(int("15000000"))
    assert decision.approved
    assert decision.spent_today == 15_000_000


@pytest.mark.parametrize("fields", [
    {"active": "false"}, {"allowed_merchants": "abc"}, {"allowed_merchants": [1]},
    {"per_tx_limit": 1.5}, {"daily_limit": True}, {"expires_at": "1e7"},
])
def test_policy_snapshot_rejects_implicit_conversions(fields):
    with pytest.raises(ValueError):
        make_policy(**fields)


def test_policy_validation_checks_stellar_integer_ranges():
    assert make_policy(daily_limit=I128_MAX).validate(T0) is None
    assert make_policy(daily_limit=I128_MAX + 1).validate(T0) == "InvalidPolicy"
    assert make_policy(expires_at=(1 << 64) - 1).validate(T0) is None
    assert make_policy(expires_at=1 << 64).validate(T0) == "InvalidPolicy"
    assert evaluate(I128_MAX + 1).error == "InvalidAmount"


@pytest.mark.parametrize(("field", "value"), [
    ("paused", "false"), ("registered", 1), ("spent_today", 1.75),
    ("spent_day", True), ("now", 2**64), ("vault_balance", "-1"),
    ("request.amount", 10000000.5), ("request.amount", str(2**127)),
    ("policy.active", 1), ("policy.expires_at", -1), ("request.agent", "other"),
    ("expect.approved", 1), ("expect.daily_remaining", None),
])
def test_invalid_case_cannot_count_as_a_policy_match(tmp_path, field, value):
    doc = load_parity_vectors()
    case = doc["vectors"][0]
    parent, _, key = field.rpartition(".")
    target = case[parent] if parent else case
    if value is None:
        del target[key]
    else:
        target[key] = value
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match=case["id"]):
        load_parity_vectors(path)
    report = run_parity_vectors(path)
    assert report["passed"] == 0 and report["failed"]


def test_duplicate_cases_are_not_counted_twice(tmp_path):
    doc = load_parity_vectors()
    doc["vectors"][-1] = doc["vectors"][0]
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="unique identifier"):
        load_parity_vectors(path)
    assert run_parity_vectors(path)["failed"]


def test_valid_case_with_different_result_retains_both_decisions(tmp_path):
    doc = load_parity_vectors()
    case = doc["vectors"][0]
    case["expect"]["daily_remaining"] = "1"
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    report = run_parity_vectors(path)
    assert report["passed"] == 25
    failure, = report["failed"]
    assert failure["id"] == case["id"]
    assert failure["expected"]["daily_remaining"] == "1"
    assert failure["actual"]["daily_remaining"] == "90000000"


@pytest.mark.parametrize(("key", "value"), [
    ("version", True), ("version", 2), ("decimals", 6), ("day_seconds", 3600), ("i128_max", str(2**127)),
])
def test_incompatible_policy_metadata_does_not_certify_results(tmp_path, key, value):
    doc = load_parity_vectors()
    doc[key] = value
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match=key):
        load_parity_vectors(path)
    assert run_parity_vectors(path)["passed"] == 0


def test_unregistered_case_cannot_silently_ignore_policy(tmp_path):
    doc = load_parity_vectors()
    doc["vectors"][0]["registered"] = False
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="null policy"):
        load_parity_vectors(path)
