"""SoroFence off-chain preflight engine.

This module is a thin compatibility layer over :mod:`sorofence_core.policy`,
the plain-Python mirror of the on-chain decision function ``evaluate_rules`` in
``contracts/orbitguard-policy/src/policy.rs``. Agents and dashboards use it to
fail fast with a readable reason *before* signing a transaction; the Soroban
contract remains the authority that actually moves funds.

The two implementations are held together by the shared parity vectors in
``shared/parity_vectors.json``:

* Rust: ``src/test.rs::parity_vectors_match_contract`` runs every vector through
  the real contract (and the deploy rehearsal runs them through the real WASM
  on Stellar testnet).
* Python: ``console/tests/test_preflight.py`` runs the same vectors through
  ``evaluate_rules`` below.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sorofence_core.policy import (
    DAY_SECONDS,
    DENY_REASONS,
    I128_MAX,
    I128_MIN,
    Decision,
    Policy,
    evaluate_rules,
    remaining_of,
)
from sorofence_core.resources import DATA_ROOT

__all__ = [
    "DAY_SECONDS",
    "I128_MAX",
    "I128_MIN",
    "DENY_REASONS",
    "Policy",
    "Decision",
    "evaluate_rules",
    "remaining_of",
    "load_parity_vectors",
    "run_parity_vectors",
]

_remaining_of = remaining_of

ROOT = DATA_ROOT
PARITY_VECTORS_PATH = ROOT / "shared" / "parity_vectors.json"


EXPECTED_PARITY_TOTAL = 26


def _amount(value: Any, field: str) -> int:
    # The Rust fixture reader requires i128 amounts serialized as JSON strings.
    if isinstance(value, str) and value.removeprefix("-").isascii() and value.removeprefix("-").isdecimal():
        number = int(value)
        if I128_MIN <= number <= I128_MAX:
            return number
    raise ValueError(f"{field} must be a signed i128 decimal string")


def _u64(value: Any, field: str) -> int:
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError(f"{field} must be an unsigned 64-bit integer")
    return value


def _validate_case(case: dict[str, Any]) -> None:
    if type(case["paused"]) is not bool or type(case["registered"]) is not bool:
        raise ValueError("paused and registered must be booleans")
    _u64(case["now"], "now")
    _u64(case["spent_day"], "spent_day")
    for field in ("spent_today", "vault_balance"):
        if _amount(case[field], field) < 0:
            raise ValueError(f"{field} cannot be negative")
    request = case["request"]
    if request["agent"] != "agent" or not isinstance(request["merchant"], str) or not request["merchant"]:
        raise ValueError("expected the shared agent and a merchant label")
    _amount(request["amount"], "amount")
    if not case["registered"] and case["policy"] is not None:
        raise ValueError("unregistered case must have a null policy")
    if case["registered"]:
        policy = case["policy"]
        for field in ("per_tx_limit", "daily_limit"):
            _amount(policy[field], field)
        _u64(policy["expires_at"], "expires_at")
        if type(policy["active"]) is not bool or not isinstance(policy["allowed_merchants"], list):
            raise ValueError("invalid policy fields")
        # The Rust fixture registers expiring policies before advancing the clock.
        if Policy.from_dict(policy).validate(0):
            raise ValueError("invalid registered policy")
    expect = case["expect"]
    if "error" in expect:
        if expect != {"error": "InvalidAmount"}:
            raise ValueError("invalid expected error")
    else:
        if type(expect["approved"]) is not bool or expect["reason"] not in DENY_REASONS:
            raise ValueError("invalid expected decision")
        _amount(expect["spent_today"], "expected spent_today")
        _amount(expect["daily_remaining"], "expected daily_remaining")
        _u64(expect["day"], "expected day")


def load_parity_vectors(path: Path | str | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else PARITY_VECTORS_PATH
    doc = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("vectors"), list):
        raise ValueError("expected a list of policy cases")
    for field, expected in (("version", 1), ("decimals", 7), ("day_seconds", DAY_SECONDS), ("i128_max", str(I128_MAX))):
        value = doc.get(field)
        if type(value) is not type(expected) or value != expected:
            raise ValueError(f"invalid policy fixture metadata: {field}")
    seen: set[str] = set()
    for index, case in enumerate(doc["vectors"], 1):
        name = case.get("id") if isinstance(case, dict) else None
        if not isinstance(name, str) or not name.strip() or name in seen:
            raise ValueError(f"case {index} requires a unique identifier")
        seen.add(name)
        try:
            _validate_case(case)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid policy case {name}: {exc}") from exc
    return doc


def parity_ready(report: dict[str, Any]) -> bool:
    """A subset can be evaluated separately, but cannot certify the checkout."""
    return (
        report["total"] == report["passed"] == EXPECTED_PARITY_TOTAL
        and not report.get("failed")
    )


def run_parity_vectors(path: Path | str | None = None) -> dict[str, Any]:
    """Run every shared parity vector through the Python engine and compare with
    the expected outcome recorded in the file.

    Returns {"total": n, "passed": n, "failed": [{"id", "expected", "actual"}]}.
    """
    try:
        doc = load_parity_vectors(path)
    except (OSError, ValueError) as exc:
        # Keep the console available to report an incomplete installation.
        problem = "unreadable vectors" if isinstance(exc, OSError) else "invalid vectors"
        return {"total": 0, "passed": 0, "failed": [{"id": "parity_vectors", "error": problem}], "results": []}
    passed = 0
    failed: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for vector in doc["vectors"]:
        vid = vector["id"]
        policy_data = vector.get("policy")
        policy = Policy.from_dict(policy_data) if vector.get("registered") and policy_data else None
        request = vector["request"]
        decision = evaluate_rules(
            paused=vector["paused"],
            policy=policy,
            spent_day=int(vector["spent_day"]),
            spent_today=int(vector["spent_today"]),
            vault_balance=int(vector["vault_balance"]),
            now=int(vector["now"]),
            merchant=request["merchant"],
            amount=int(request["amount"]),
        )
        expect = vector["expect"]
        if "error" in expect:
            ok = decision.error == expect["error"]
            actual: dict[str, Any] = {"error": decision.error}
        else:
            ok = (
                decision.error is None
                and decision.approved == expect["approved"]
                and decision.reason == expect["reason"]
                and decision.spent_today == int(expect["spent_today"])
                and decision.daily_remaining == int(expect["daily_remaining"])
                and decision.day == int(expect["day"])
            )
            actual = {
                "approved": decision.approved,
                "reason": decision.reason,
                "spent_today": str(decision.spent_today),
                "daily_remaining": str(decision.daily_remaining),
                "day": decision.day,
            }
        if ok:
            passed += 1
        else:
            failed.append({"id": vid, "expected": expect, "actual": actual})
        results.append({"id": vid, "passed": ok, "decision": actual})

    return {"total": len(doc["vectors"]), "passed": passed, "failed": failed, "results": results}
