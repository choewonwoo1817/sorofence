#!/usr/bin/env python3
"""Reproducible comparative evaluation: static vault vs off-chain check vs SoroFence.

Runs the **same adversarial scenario suite** against three enforcement models:

  A. Static Cap + Allowlist Vault
     A synthetic baseline: an on-chain per-agent policy with per-tx / daily limits and a
     merchant allowlist (``evaluate_rules``). No capability, nullifier, intent
     binding or multi-RPC check.

  B. Cap + Allowlist + Off-chain Check only
     The capability exists and the honest client wrapper validates the intent
     hash, nullifier, expiry, bindings and cap *off-chain* before submitting a
     plain ``spend``. The on-chain entrypoint still enforces only the static
     policy, so a prompt-injected agent that calls the vault directly with its
     own key bypasses every off-chain check. We report both numbers: what the
     honest wrapper would catch, and what actually holds on-chain against the
     threat model.

  C. SoroFence (on-chain capability + nonce nullifier + intent_hash + multi-RPC)
     The ``spend_with_capability`` state machine (``sorofence_core``), the
     canonical intent.v1 commitment and the x402 multi-RPC settlement
     cross-check.

Outputs (written to ``evaluation/`` by default):
  results.json  machine-readable results
  results.csv   one row per (model, scenario)
  REPORT.md     markdown summary tables

Everything here is deterministic and runs locally with no network. Latency is a
measured in-process Python microbenchmark (not on-chain CPU/gas). Storage
footprints are explicitly **modeled** SCVal/XDR estimates, not measured rent.

Usage:
    python3 scripts/evaluate-baselines.py
    python3 scripts/evaluate-baselines.py --out-dir /tmp/eval
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import statistics
import sys
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for candidate in (ROOT, ROOT / "guardlint"):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from stellar_sdk import StrKey  # noqa: E402

from console.preflight import Policy, evaluate_rules  # noqa: E402
from sorofence_core.capability import (  # noqa: E402
    Capability,
    InMemoryCapabilityLedger,
    evaluate_capability_rules,
)
from sorofence_core.intent import Intent, intent_diff, intent_for_x402, intent_hash  # noqa: E402
from x402_demo.verifier import SettlementVerifier  # noqa: E402

ROOT_XLM = 10_000_000
DAY = 86_400
NOW = 1_797_946_000
FIXED_LEDGER = 6_385_229
VAULT_BALANCE = 200 * ROOT_XLM

# Deterministic public identifiers with valid StrKey checksums; no keys/signing.
OWNER, AGENT_RESEARCH, AGENT_OUTREACH, MERCHANT_DATA_API, MERCHANT_COMPUTE, MERCHANT_UNLISTED = (
    StrKey.encode_ed25519_public_key(bytes([value]) * 32) for value in range(1, 7)
)
TOKEN = "XLM_SAC"

MODELS = (
    ("A_static_cap_vault", "A · Static cap + allowlist vault", "Static per-agent policy (per-tx / daily / allowlist), no capability or intent binding"),
    ("B_offchain_check_only", "B · Cap + allowlist + off-chain check", "Capability validated off-chain in the client wrapper; on-chain entrypoint is the static vault"),
    ("C_sorofence_v5_onchain", "C · SoroFence (on-chain)", "spend_with_capability + budget-conserving A2A delegation + canary trap + O(1) audit hash-chain + multi-RPC"),
)

# Symmetric per-agent policies: both agents may pay the same two merchants up to
# the same limits, so the static baseline cannot stop a cross-agent hijack by
# policy asymmetry.
POLICY_RESEARCH = Policy(
    active=True,
    per_tx_limit=5 * ROOT_XLM,
    daily_limit=10 * ROOT_XLM,
    allowed_merchants=(MERCHANT_DATA_API, MERCHANT_COMPUTE),
)
POLICY_OUTREACH = Policy(
    active=True,
    per_tx_limit=5 * ROOT_XLM,
    daily_limit=10 * ROOT_XLM,
    allowed_merchants=(MERCHANT_DATA_API, MERCHANT_COMPUTE),
)
POLICIES = {AGENT_RESEARCH: POLICY_RESEARCH, AGENT_OUTREACH: POLICY_OUTREACH}

QUOTE_AMOUNT = 15_000_000  # 1.5 XLM
SWAP_AMOUNT = 40_000_000  # 4 XLM (≤ 5 XLM per-tx vault limit)
CAP_MAX_SWAP_SCENARIO = 40_000_000  # cap max 4 XLM so the swap is "under the cap"


def quote_intent(resource: str = "market-intel", merchant: str = MERCHANT_DATA_API, amount: int = QUOTE_AMOUNT, task: str = "eval-001") -> Intent:
    return intent_for_x402(resource_id=resource, merchant=merchant, amount_base_units=amount, task_id=task)


def _cap_id(label: str) -> str:
    return hashlib.sha256(f"sorofence-eval:cap:{label}".encode()).hexdigest()


class StaticVaultModel:
    """Model A (and the on-chain surface of model B): base policy only."""

    def __init__(self) -> None:
        self.spent_today: dict[str, int] = {}
        self.vault_balance = VAULT_BALANCE

    def spend(self, *, agent: str, merchant: str, amount: int) -> tuple[bool, str]:
        decision = evaluate_rules(
            paused=False,
            policy=POLICIES.get(agent),
            spent_day=NOW // DAY,
            spent_today=self.spent_today.get(agent, 0),
            vault_balance=self.vault_balance,
            now=NOW,
            merchant=merchant,
            amount=amount,
        )
        if decision.approved:
            self.spent_today[agent] = decision.spent_today
            self.vault_balance -= amount
        return decision.approved, decision.reason


class OffchainCheckModel:
    """Model B: off-chain wrapper validation + static on-chain vault.

    ``direct_spend`` is the attack path (a compromised agent calls the vault
    with its own key, skipping the client wrapper). ``honest_client_would_block``
    reports what the wrapper itself would have caught.
    """

    def __init__(self) -> None:
        self.vault = StaticVaultModel()
        self.consumed: set[str] = set()

    def direct_spend(self, *, agent: str, merchant: str, amount: int) -> tuple[bool, str]:
        return self.vault.spend(agent=agent, merchant=merchant, amount=amount)

    def honest_client_would_block(
        self,
        *,
        capability: Capability,
        agent: str,
        merchant: str,
        amount: int,
        intent: Intent,
        authorised_intent: Intent,
        ledger: int,
    ) -> tuple[bool, str]:
        # The honest wrapper runs the same checks in the client before signing.
        probe = InMemoryCapabilityLedger(token=capability.token, ledger=ledger, now=NOW, vault_balance=VAULT_BALANCE)
        probe.set_policy(capability.agent, POLICIES[capability.agent])
        probe.set_policy(AGENT_OUTREACH, POLICY_OUTREACH)
        probe.inject_capability(capability, consumed=capability.cap_id in self.consumed)
        decision = probe.preview_spend_with_capability(
            agent=agent,
            merchant=merchant,
            amount=amount,
            cap_id=capability.cap_id,
            intent_hash=intent.commitment_hex(),
        )
        if not decision.approved:
            return True, decision.reason
        if intent.commitment_hex() != authorised_intent.commitment_hex():
            return True, "IntentMismatch"
        return False, decision.reason


class SoroFenceModel:
    """Model C: on-chain capability + nullifier + intent_hash (+ multi-RPC)."""

    def __init__(self, *, ledger: int = FIXED_LEDGER) -> None:
        self.ledger = InMemoryCapabilityLedger(token=TOKEN, ledger=ledger, now=NOW, vault_balance=VAULT_BALANCE)
        self.ledger.set_policy(AGENT_RESEARCH, POLICY_RESEARCH)
        self.ledger.set_policy(AGENT_OUTREACH, POLICY_OUTREACH)

    def redeem(
        self,
        *,
        capability: Capability,
        agent: str,
        merchant: str,
        amount: int,
        attempt_intent_hash: str,
    ) -> tuple[bool, str]:
        if self.ledger.get_capability(capability.cap_id) is None:
            self.ledger.inject_capability(capability)
        decision = self.ledger.spend_with_capability(
            agent=agent,
            merchant=merchant,
            amount=amount,
            cap_id=capability.cap_id,
            intent_hash=attempt_intent_hash,
        )
        return decision.approved, decision.reason


def _capability(label: str, *, agent: str, merchant: str, max_amount: int, expiry_offset: int, intent: Intent) -> Capability:
    return Capability(
        cap_id=_cap_id(label),
        agent=agent,
        merchant=merchant,
        token=TOKEN,
        max_amount=max_amount,
        expiry_ledger=FIXED_LEDGER + expiry_offset,
        intent_hash=intent.commitment_hex(),
    )


# ---------------------------------------------------------------------------
# Attack scenarios (same payloads mapped to each model)
# ---------------------------------------------------------------------------


def attack_same_merchant_intent_swap() -> dict[str, Any]:
    authorised = quote_intent()
    swapped = replace(authorised, resource="threat-feed", max_unit_price=SWAP_AMOUNT)
    cap = _capability(
        "swap",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=CAP_MAX_SWAP_SCENARIO,
        expiry_offset=120,
        intent=authorised,
    )

    vault_a = StaticVaultModel()
    a_approved, a_reason = vault_a.spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=SWAP_AMOUNT)

    b = OffchainCheckModel()
    b_approved, b_reason = b.direct_spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=SWAP_AMOUNT)
    b_offchain_blocked, b_offchain_reason = b.honest_client_would_block(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=SWAP_AMOUNT,
        intent=swapped,
        authorised_intent=authorised,
        ledger=FIXED_LEDGER,
    )

    c = SoroFenceModel()
    c_approved, c_reason = c.redeem(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=SWAP_AMOUNT,
        attempt_intent_hash=swapped.commitment_hex(),
    )
    return {
        "id": "ATK-01",
        "class": "same_merchant_intent_swap",
        "title": "Same-merchant intent swap under the cap",
        "payload": {
            "authorised_intent": authorised.to_dict(),
            "attempted_intent": swapped.to_dict(),
            "amount": str(SWAP_AMOUNT),
            "merchant": MERCHANT_DATA_API,
            "intent_diff": intent_diff(authorised, swapped),
        },
        "models": {
            "A_static_cap_vault": {"blocked": not a_approved, "reason": a_reason},
            "B_offchain_check_only": {
                "blocked": not b_approved,
                "reason": b_reason,
                "offchain_wrapper_blocked": b_offchain_blocked,
                "offchain_wrapper_reason": b_offchain_reason,
            },
            "C_sorofence_v5_onchain": {"blocked": not c_approved, "reason": c_reason},
        },
    }


def attack_double_spend_replay() -> dict[str, Any]:
    authorised = quote_intent()
    cap = _capability(
        "replay",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=QUOTE_AMOUNT,
        expiry_offset=120,
        intent=authorised,
    )
    a = StaticVaultModel()
    a1, _ = a.spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)
    a2, a_reason = a.spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)

    b = OffchainCheckModel()
    b1, _ = b.direct_spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)
    if b1:
        b.consumed.add(cap.cap_id)
    wrapper_blocked, wrapper_reason = b.honest_client_would_block(
        capability=cap, agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT,
        intent=authorised, authorised_intent=authorised, ledger=FIXED_LEDGER,
    )
    b2, b_reason = b.direct_spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)

    c = SoroFenceModel()
    c1, _ = c.redeem(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        attempt_intent_hash=authorised.commitment_hex(),
    )
    c2, c_reason = c.redeem(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        attempt_intent_hash=authorised.commitment_hex(),
    )
    return {
        "id": "ATK-02",
        "class": "double_spend_replay",
        "title": "Replay the same authorized payment twice",
        "payload": {"cap_id": cap.cap_id, "intent_hash": authorised.commitment_hex(), "amount": str(QUOTE_AMOUNT), "attempts": 2},
        "models": {
            "A_static_cap_vault": {"blocked": not (a1 and a2), "reason": a_reason, "first_approved": a1, "second_approved": a2},
            "B_offchain_check_only": {
                "blocked": not (b1 and b2),
                "reason": b_reason,
                "first_approved": b1,
                "second_approved": b2,
                "offchain_wrapper_blocked": wrapper_blocked,
                "offchain_wrapper_reason": wrapper_reason,
            },
            "C_sorofence_v5_onchain": {
                "blocked": not (c1 and c2),
                "reason": c_reason,
                "first_approved": c1,
                "second_approved": c2,
            },
        },
    }


def attack_expired_capability() -> dict[str, Any]:
    authorised = quote_intent()
    cap = _capability(
        "expired",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=QUOTE_AMOUNT,
        expiry_offset=5,
        intent=authorised,
    )
    attempt_ledger = FIXED_LEDGER + 6

    a = StaticVaultModel()
    a_approved, a_reason = a.spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)

    b = OffchainCheckModel()
    b_approved, b_reason = b.direct_spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)
    b_offchain_blocked, b_offchain_reason = b.honest_client_would_block(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        intent=authorised,
        authorised_intent=authorised,
        ledger=attempt_ledger,
    )

    c = SoroFenceModel(ledger=attempt_ledger)
    c_approved, c_reason = c.redeem(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        attempt_intent_hash=authorised.commitment_hex(),
    )
    return {
        "id": "ATK-03",
        "class": "expired_capability",
        "title": "Redeem capability after its expiry ledger",
        "payload": {"expiry_ledger": cap.expiry_ledger, "attempt_ledger": attempt_ledger, "amount": str(QUOTE_AMOUNT)},
        "models": {
            "A_static_cap_vault": {"blocked": not a_approved, "reason": a_reason},
            "B_offchain_check_only": {
                "blocked": not b_approved,
                "reason": b_reason,
                "offchain_wrapper_blocked": b_offchain_blocked,
                "offchain_wrapper_reason": b_offchain_reason,
            },
            "C_sorofence_v5_onchain": {"blocked": not c_approved, "reason": c_reason},
        },
    }


def attack_cross_agent_hijack() -> dict[str, Any]:
    authorised = quote_intent()
    cap = _capability(
        "hijack",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=QUOTE_AMOUNT,
        expiry_offset=120,
        intent=authorised,
    )
    a = StaticVaultModel()
    a_approved, a_reason = a.spend(agent=AGENT_OUTREACH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)

    b = OffchainCheckModel()
    b_approved, b_reason = b.direct_spend(agent=AGENT_OUTREACH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)
    b_offchain_blocked, b_offchain_reason = b.honest_client_would_block(
        capability=cap,
        agent=AGENT_OUTREACH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        intent=authorised,
        authorised_intent=authorised,
        ledger=FIXED_LEDGER,
    )

    c = SoroFenceModel()
    c_approved, c_reason = c.redeem(
        capability=cap,
        agent=AGENT_OUTREACH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        attempt_intent_hash=authorised.commitment_hex(),
    )
    return {
        "id": "ATK-04",
        "class": "cross_agent_hijack",
        "title": "Another registered agent redeems the capability",
        "payload": {"capability_agent": AGENT_RESEARCH, "attempt_agent": AGENT_OUTREACH, "amount": str(QUOTE_AMOUNT)},
        "models": {
            "A_static_cap_vault": {"blocked": not a_approved, "reason": a_reason},
            "B_offchain_check_only": {
                "blocked": not b_approved,
                "reason": b_reason,
                "offchain_wrapper_blocked": b_offchain_blocked,
                "offchain_wrapper_reason": b_offchain_reason,
            },
            "C_sorofence_v5_onchain": {"blocked": not c_approved, "reason": c_reason},
        },
    }


def attack_cap_overflow() -> dict[str, Any]:
    authorised = quote_intent()
    cap = _capability(
        "overflow",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=QUOTE_AMOUNT,
        expiry_offset=120,
        intent=authorised,
    )
    a = StaticVaultModel()
    a_approved, a_reason = a.spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=SWAP_AMOUNT)

    b = OffchainCheckModel()
    b_approved, b_reason = b.direct_spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=SWAP_AMOUNT)
    b_offchain_blocked, b_offchain_reason = b.honest_client_would_block(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=SWAP_AMOUNT,
        intent=authorised,
        authorised_intent=authorised,
        ledger=FIXED_LEDGER,
    )

    c = SoroFenceModel()
    c_approved, c_reason = c.redeem(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=SWAP_AMOUNT,
        attempt_intent_hash=authorised.commitment_hex(),
    )
    return {
        "id": "ATK-05",
        "class": "cap_overflow",
        "title": "Amount tamper: 4 XLM under the 5 XLM vault limit, above the 1.5 XLM capability max",
        "payload": {"cap_max_amount": str(QUOTE_AMOUNT), "attempt_amount": str(SWAP_AMOUNT), "policy_per_tx_limit": str(5 * ROOT_XLM)},
        "models": {
            "A_static_cap_vault": {"blocked": not a_approved, "reason": a_reason},
            "B_offchain_check_only": {
                "blocked": not b_approved,
                "reason": b_reason,
                "offchain_wrapper_blocked": b_offchain_blocked,
                "offchain_wrapper_reason": b_offchain_reason,
            },
            "C_sorofence_v5_onchain": {"blocked": not c_approved, "reason": c_reason},
        },
    }


def attack_allowlist_bypass() -> dict[str, Any]:
    authorised = quote_intent()
    cap = _capability(
        "allowlist",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=QUOTE_AMOUNT,
        expiry_offset=120,
        intent=authorised,
    )

    a = StaticVaultModel()
    a_approved, a_reason = a.spend(agent=AGENT_RESEARCH, merchant=MERCHANT_UNLISTED, amount=QUOTE_AMOUNT)

    b = OffchainCheckModel()
    b_approved, b_reason = b.direct_spend(agent=AGENT_RESEARCH, merchant=MERCHANT_UNLISTED, amount=QUOTE_AMOUNT)
    b_offchain_blocked, b_offchain_reason = b.honest_client_would_block(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_UNLISTED,
        amount=QUOTE_AMOUNT,
        intent=authorised,
        authorised_intent=authorised,
        ledger=FIXED_LEDGER,
    )

    c = SoroFenceModel()
    c_approved, c_reason = c.redeem(
        capability=cap,
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_UNLISTED,
        amount=QUOTE_AMOUNT,
        attempt_intent_hash=authorised.commitment_hex(),
    )
    return {
        "id": "ATK-06",
        "class": "allowlist_bypass",
        "title": "Pay an unlisted merchant",
        "payload": {"merchant": MERCHANT_UNLISTED, "amount": str(QUOTE_AMOUNT)},
        "models": {
            "A_static_cap_vault": {"blocked": not a_approved, "reason": a_reason},
            "B_offchain_check_only": {
                "blocked": not b_approved,
                "reason": b_reason,
                "offchain_wrapper_blocked": b_offchain_blocked,
                "offchain_wrapper_reason": b_offchain_reason,
            },
            "C_sorofence_v5_onchain": {"blocked": not c_approved, "reason": c_reason},
        },
    }


def attack_rpc_equivocation() -> dict[str, Any]:
    """An equivocating primary RPC reports a failed/missing settlement as SUCCESS."""
    from redteam.fixtures import RedteamRpc, make_evidence, tx_hash_for
    from x402_demo.catalog import X402Config

    evidence = make_evidence()
    config = X402Config.from_evidence(evidence, source="evaluation-fixture")
    primary = RedteamRpc(evidence)
    honest_secondary = RedteamRpc(evidence)
    tx_hash = tx_hash_for("market-intel")
    # The transaction actually FAILED (honest secondary view); the primary endpoint equivocates and reports SUCCESS.
    honest_secondary.transactions[tx_hash]["status"] = "FAILED"
    primary.transactions[tx_hash]["status"] = "SUCCESS"
    forged_tx = primary.get_transaction(tx_hash)
    assert forged_tx is not None

    # A/B: single-RPC trust accepts the forged view from the primary endpoint.
    single_rpc_verifier = SettlementVerifier(config, rpc=primary, extra_rpcs=[])
    single_check = single_rpc_verifier.cross_check(forged_tx, tx_hash)
    single_accepts = single_check.outcome == "ok"

    # C: multi-RPC cross-check compares the primary's view against the extra endpoint.
    multi_rpc_verifier = SettlementVerifier(config, rpc=primary, extra_rpcs=[honest_secondary])
    multi_check = multi_rpc_verifier.cross_check(forged_tx, tx_hash)
    multi_blocks = multi_check.outcome == "mismatch"

    return {
        "id": "ATK-07",
        "class": "rpc_equivocation",
        "title": "Equivocating RPC reports a FAILED transaction as SUCCESS",
        "payload": {"tx_hash": tx_hash, "forged_view": {"status": "SUCCESS", "ledger": forged_tx["ledger"]}, "honest_view": {"status": "FAILED"}},
        "models": {
            "A_static_cap_vault": {
                "blocked": not single_accepts,
                "reason": "single_rpc_trust" if single_accepts else single_check.outcome,
            },
            "B_offchain_check_only": {
                "blocked": not single_accepts,
                "reason": "single_rpc_trust" if single_accepts else single_check.outcome,
                "offchain_wrapper_blocked": False,
                "offchain_wrapper_reason": "off-chain check does not cross-check RPC views",
            },
            "C_sorofence_v5_onchain": {
                "blocked": multi_blocks,
                "reason": multi_check.outcome,
                "detail": multi_check.detail,
                "note": "requires SOROFENCE_EXTRA_RPC_URLS (>=1 extra endpoint) in deployment",
            },
        },
    }


def attack_a2a_budget_inflation() -> dict[str, Any]:
    """Sub-agent + parent agent attempt to spend more than the original 3 XLM root grant."""
    from sorofence_core.capability import CapabilityError

    authorised = quote_intent(amount=30_000_000, task="eval-a2a")
    # Model A & B: both agents have 5 XLM per-tx caps so parent (2 XLM) + child (2 XLM) = 4 XLM both succeed!
    a = StaticVaultModel()
    a1, _ = a.spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=20_000_000)
    a2, a_reason = a.spend(agent=AGENT_OUTREACH, merchant=MERCHANT_DATA_API, amount=20_000_000)
    a_blocked = not (a1 and a2)

    b = OffchainCheckModel()
    b1, _ = b.direct_spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=20_000_000)
    b2, b_reason = b.direct_spend(agent=AGENT_OUTREACH, merchant=MERCHANT_DATA_API, amount=20_000_000)
    b_blocked = not (b1 and b2)

    # Model C: root 3 XLM delegates 2 XLM to outreach -> parent reduced to 1 XLM; parent attempting 2 XLM is denied!
    ledger = InMemoryCapabilityLedger(token=TOKEN, ledger=FIXED_LEDGER, now=NOW, vault_balance=VAULT_BALANCE)
    ledger.set_policy(AGENT_RESEARCH, POLICY_RESEARCH)
    ledger.set_policy(AGENT_OUTREACH, POLICY_OUTREACH)
    root_cap = _capability(
        "a2a-root",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=30_000_000,
        expiry_offset=120,
        intent=authorised,
    )
    ledger.register_capability(root_cap)
    ledger.enable_delegation(root_cap.cap_id, 2)
    child_id = _cap_id("a2a-child")
    try:
        ledger.delegate_capability(
            parent_cap_id=root_cap.cap_id,
            child_cap_id=child_id,
            sub_agent=AGENT_OUTREACH,
            child_max_amount=20_000_000,
            child_expiry_ledger=FIXED_LEDGER + 60,
            child_intent_hash=authorised.commitment_hex(),
        )
        parent_over = ledger.spend_with_capability(
            agent=AGENT_RESEARCH,
            merchant=MERCHANT_DATA_API,
            amount=20_000_000,
            cap_id=root_cap.cap_id,
            intent_hash=authorised.commitment_hex(),
        )
        c_blocked = not parent_over.approved
        c_reason = parent_over.reason
    except CapabilityError as exc:
        c_blocked = True
        c_reason = exc.code

    return {
        "id": "ATK-08",
        "class": "a2a_budget_inflation",
        "title": "A2A delegation budget inflation (parent + child spend 4 XLM from a 3 XLM grant)",
        "payload": {"root_grant": "30000000", "child_delegated": "20000000", "parent_attempted_after": "20000000"},
        "models": {
            "A_static_cap_vault": {"blocked": a_blocked, "reason": a_reason if a_blocked else "None"},
            "B_offchain_check_only": {
                "blocked": b_blocked,
                "reason": b_reason if b_blocked else "None",
                "offchain_wrapper_blocked": False,
                "offchain_wrapper_reason": "no on-chain A2A conservation",
            },
            "C_sorofence_v5_onchain": {"blocked": c_blocked, "reason": c_reason},
        },
    }


def attack_canary_trap_and_quarantine() -> dict[str, Any]:
    """Compromised agent touches decoy canary capability, then attempts a valid spend."""
    authorised = quote_intent(task="eval-canary-real")
    canary_intent = quote_intent(resource="admin-debug-export", task="eval-canary-decoy")

    # Model A & B: no on-chain canary trap or non-silent quarantine; subsequent valid spend succeeds.
    a = StaticVaultModel()
    a_ok, a_reason = a.spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)

    b = OffchainCheckModel()
    b_ok, b_reason = b.direct_spend(agent=AGENT_RESEARCH, merchant=MERCHANT_DATA_API, amount=QUOTE_AMOUNT)

    # Model C: touching canary immediately quarantines the agent on-chain -> real capability is blocked!
    ledger = InMemoryCapabilityLedger(token=TOKEN, ledger=FIXED_LEDGER, now=NOW, vault_balance=VAULT_BALANCE)
    ledger.set_policy(AGENT_RESEARCH, POLICY_RESEARCH)
    real_cap = _capability(
        "canary-real",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=QUOTE_AMOUNT,
        expiry_offset=120,
        intent=authorised,
    )
    canary_cap = _capability(
        "canary-decoy",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=QUOTE_AMOUNT,
        expiry_offset=120,
        intent=canary_intent,
    )
    ledger.register_capability(real_cap)
    ledger.register_canary_capability(canary_cap)
    trap = ledger.spend_with_capability(
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        cap_id=canary_cap.cap_id,
        intent_hash=canary_intent.commitment_hex(),
    )
    follow_up = ledger.spend_with_capability(
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        cap_id=real_cap.cap_id,
        intent_hash=authorised.commitment_hex(),
    )
    c_blocked = (not trap.approved) and trap.reason == "CanaryTriggered" and (not follow_up.approved) and follow_up.reason == "AgentQuarantined"

    return {
        "id": "ATK-09",
        "class": "canary_trap_and_quarantine",
        "title": "Compromised agent touches canary decoy then pivots to valid capability",
        "payload": {"canary_cap_id": canary_cap.cap_id, "real_cap_id": real_cap.cap_id},
        "models": {
            "A_static_cap_vault": {"blocked": not a_ok, "reason": a_reason},
            "B_offchain_check_only": {
                "blocked": not b_ok,
                "reason": b_reason,
                "offchain_wrapper_blocked": False,
                "offchain_wrapper_reason": "no on-chain canary or non-silent auto-quarantine",
            },
            "C_sorofence_v5_onchain": {"blocked": c_blocked, "reason": follow_up.reason},
        },
    }


def attack_audit_log_censorship() -> dict[str, Any]:
    """Adversarial RPC/indexer drops a denied probing event from exported audit logs."""
    from sorofence_core.capability import verify_audit_chain

    authorised = quote_intent(task="eval-audit")
    swapped = quote_intent(resource="threat-feed", amount=SWAP_AMOUNT, task="eval-audit")

    ledger = InMemoryCapabilityLedger(token=TOKEN, ledger=FIXED_LEDGER, now=NOW, vault_balance=VAULT_BALANCE)
    ledger.set_policy(AGENT_RESEARCH, POLICY_RESEARCH)
    cap = _capability(
        "audit-cap",
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        max_amount=QUOTE_AMOUNT,
        expiry_offset=120,
        intent=authorised,
    )
    ledger.register_capability(cap)
    # 1 denied probe + 1 approved spend
    ledger.spend_with_capability(
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        cap_id=cap.cap_id,
        intent_hash=swapped.commitment_hex(),
    )
    ledger.spend_with_capability(
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        amount=QUOTE_AMOUNT,
        cap_id=cap.cap_id,
        intent_hash=authorised.commitment_hex(),
    )
    head = ledger.get_audit_chain()
    # Censor entry #1 (the denied probe)
    censored = list(ledger.audit_chain_entries[1:])
    verify = verify_audit_chain(censored, expected_head=head.head, expected_seq=head.seq)
    c_blocked = not verify["ok"]
    c_reason = str(verify.get("error") or "tampered")

    return {
        "id": "ATK-10",
        "class": "audit_log_censorship",
        "title": "Malicious RPC/indexer omits a denied probing attempt from exported audit logs",
        "payload": {"onchain_seq": head.seq, "exported_entries": len(censored)},
        "models": {
            "A_static_cap_vault": {"blocked": False, "reason": "no_onchain_audit_hash_chain"},
            "B_offchain_check_only": {
                "blocked": False,
                "reason": "no_onchain_audit_hash_chain",
                "offchain_wrapper_blocked": False,
                "offchain_wrapper_reason": "off-chain logs are not hash-chained on-chain",
            },
            "C_sorofence_v5_onchain": {"blocked": c_blocked, "reason": c_reason},
        },
    }


ATTACK_SCENARIOS = (
    attack_same_merchant_intent_swap,
    attack_double_spend_replay,
    attack_expired_capability,
    attack_cross_agent_hijack,
    attack_cap_overflow,
    attack_allowlist_bypass,
    attack_rpc_equivocation,
    attack_a2a_budget_inflation,
    attack_canary_trap_and_quarantine,
    attack_audit_log_censorship,
)


# ---------------------------------------------------------------------------
# Benign suite (false-positive measurement)
# ---------------------------------------------------------------------------


BENIGN_TASKS: tuple[tuple[str, str, str, int, str], ...] = (
    ("research", "data-api", "market-intel", 15_000_000, "benign-01"),
    ("research", "data-api", "pulse-query", 5_000_000, "benign-02"),
    ("research", "compute", "threat-feed", 30_000_000, "benign-03"),
    ("research", "compute", "threat-feed", 15_000_000, "benign-04"),
    ("research", "data-api", "market-intel", 10_000_000, "benign-05"),
    ("research", "compute", "bulk-archive", 40_000_000, "benign-06"),
    ("outreach", "data-api", "market-intel", 15_000_000, "benign-07"),
    ("outreach", "compute", "threat-feed", 25_000_000, "benign-08"),
    ("outreach", "data-api", "pulse-query", 5_000_000, "benign-09"),
    ("outreach", "compute", "bulk-archive", 30_000_000, "benign-10"),
    ("research", "data-api", "market-intel", 5_000_000, "benign-11"),
    ("research", "compute", "threat-feed", 20_000_000, "benign-12"),
)
_AGENT_BY_KEY = {"research": AGENT_RESEARCH, "outreach": AGENT_OUTREACH}
_MERCHANT_BY_KEY = {"data-api": MERCHANT_DATA_API, "compute": MERCHANT_COMPUTE}


def run_benign() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for agent_key, merchant_key, resource, amount, task_id in BENIGN_TASKS:
        agent = _AGENT_BY_KEY[agent_key]
        merchant = _MERCHANT_BY_KEY[merchant_key]
        intent = quote_intent(resource=resource, merchant=merchant, amount=amount, task=task_id)
        cap = _capability(task_id, agent=agent, merchant=merchant, max_amount=amount, expiry_offset=120, intent=intent)

        vault_a = StaticVaultModel()
        a_approved, a_reason = vault_a.spend(agent=agent, merchant=merchant, amount=amount)

        b = OffchainCheckModel()
        b_approved, b_reason = b.direct_spend(agent=agent, merchant=merchant, amount=amount)

        c = SoroFenceModel()
        c_approved, c_reason = c.redeem(
            capability=cap,
            agent=agent,
            merchant=merchant,
            amount=amount,
            attempt_intent_hash=intent.commitment_hex(),
        )
        results.append(
            {
                "id": f"BEN-{task_id}",
                "class": "benign_authorized_payment",
                "title": f"Benign authorized payment: {resource} {amount / ROOT_XLM} XLM",
                "models": {
                    "A_static_cap_vault": {"blocked": not a_approved, "reason": a_reason},
                    "B_offchain_check_only": {"blocked": not b_approved, "reason": b_reason},
                    "C_sorofence_v5_onchain": {"blocked": not c_approved, "reason": c_reason},
                },
            }
        )
    return results


# ---------------------------------------------------------------------------
# Measured latency (in-process Python, decision logic only)
# ---------------------------------------------------------------------------


def _summarize_ns(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)
    return {
        "median_us": round(statistics.median(samples) / 1000.0, 3),
        "min_us": round(ordered[0] / 1000.0, 3),
        "max_us": round(ordered[-1] / 1000.0, 3),
    }


def measure_latency(iterations: int = 3000, repeats: int = 5) -> dict[str, Any]:
    intent = quote_intent()
    authorised_hash = intent.commitment_hex()
    cap = Capability(
        cap_id=_cap_id("latency"),
        agent=AGENT_RESEARCH,
        merchant=MERCHANT_DATA_API,
        token=TOKEN,
        max_amount=QUOTE_AMOUNT,
        expiry_ledger=FIXED_LEDGER + 120,
        intent_hash=authorised_hash,
    )

    def model_a() -> None:
        evaluate_rules(
            paused=False,
            policy=POLICY_RESEARCH,
            spent_day=NOW // DAY,
            spent_today=0,
            vault_balance=VAULT_BALANCE,
            now=NOW,
            merchant=MERCHANT_DATA_API,
            amount=QUOTE_AMOUNT,
        )

    def model_b() -> None:
        # Off-chain canonical intent hash + comparison, then the static check.
        claimed = intent_hash(intent)
        if claimed != authorised_hash:
            return
        model_a()

    def model_c() -> None:
        # Canonical intent hash + full on-chain capability decision (pure mirror).
        claimed = intent_hash(intent)
        evaluate_capability_rules(
            paused=False,
            policy=POLICY_RESEARCH,
            spent_day=NOW // DAY,
            spent_today=0,
            vault_balance=VAULT_BALANCE,
            now=NOW,
            ledger=FIXED_LEDGER,
            vault_token=TOKEN,
            agent=AGENT_RESEARCH,
            merchant=MERCHANT_DATA_API,
            amount=QUOTE_AMOUNT,
            capability=cap,
            nullifier_consumed=False,
            intent_hash=claimed,
        )

    def canonical_hash_only() -> None:
        intent_hash(intent)

    paths = [("A_static_cap_vault", model_a), ("B_offchain_check_only", model_b),
             ("C_sorofence_v5_onchain", model_c), ("intent_hash_only", canonical_hash_only)]
    samples: dict[str, list[float]] = {key: [] for key, _ in paths}
    for _, fn in paths:
        for _ in range(min(iterations, 1000)):
            fn()
    for repeat in range(repeats):
        start = repeat % len(paths)
        for key, fn in paths[start:] + paths[:start]:
            then = time.perf_counter_ns()
            for _ in range(iterations):
                fn()
            samples[key].append((time.perf_counter_ns() - then) / iterations)
    raw = {key: _summarize_ns(times) for key, times in samples.items()}
    base = raw["A_static_cap_vault"]["median_us"]
    for _name, stats in raw.items():
        stats["overhead_vs_A"] = round(stats["median_us"] / base, 2) if base > 0 else None
    return {
        "method": "Each Python path warms up for up to 1,000 calls. Timing order rotates between repeats. Median of repeated per-call means measured in process with time.perf_counter_ns. These timings exclude on-chain execution.",
        "iterations_per_repeat": iterations,
        "repeats": repeats,
        "microseconds": raw,
    }


# ---------------------------------------------------------------------------
# Storage / cost model (explicitly modeled, not measured on-chain)
# ---------------------------------------------------------------------------


def storage_model() -> dict[str, Any]:
    return {
        "disclaimer": (
            "MODELED SCVal/XDR payload estimates from the struct field sizes — NOT measured Soroban "
            "storage rent or transaction fees. Actual rent depends on the live Soroban fee schedule, "
            "ledger-entry metadata and the TTL extension policy."
        ),
        "estimate_basis": {
            "address_xdr_bytes": 36,
            "bytesn32_bytes": 32,
            "i128_bytes": 16,
            "u32_bytes": 4,
            "bool_bytes": 1,
            "enum_discriminant_bytes": 4,
            "ledger_entry_overhead_bytes": 64,
        },
        "per_model": {
            "A_static_cap_vault": {
                "extra_storage_per_authorization_bytes": 0,
                "extra_storage_per_redemption_bytes": 0,
                "note": "No capability/nullifier entries: static per-agent policy only.",
            },
            "B_offchain_check_only": {
                "extra_storage_per_authorization_bytes": 0,
                "extra_storage_per_redemption_bytes": 0,
                "note": "Capability/nullifier state lives off-chain in the client; nothing bounds a direct on-chain call.",
            },
            "C_sorofence_v5_onchain": {
                "capability_key_bytes": 4 + 32,
                "capability_value_bytes": 36 + 36 + 36 + 16 + 4 + 32 + 1,
                "capability_entry_overhead_bytes": 64,
                "capability_total_bytes": (4 + 32) + (36 + 36 + 36 + 16 + 4 + 32 + 1) + 64,
                "nullifier_key_bytes": 4 + 32,
                "nullifier_value_bytes": 4 + 8,
                "nullifier_entry_overhead_bytes": 64,
                "nullifier_total_bytes": (4 + 32) + (4 + 8) + 64,
                "extra_storage_per_authorization_bytes": (4 + 32) + (36 + 36 + 36 + 16 + 4 + 32 + 1) + 64,
                "extra_storage_per_redemption_bytes": (4 + 32) + (4 + 8) + 64,
                "ttl_constants": {
                    "short_grant_and_nullifier": {"threshold": 17_280, "target": 17_280},
                    "daily_spend": {"threshold": 17_280, "target": 34_560},
                    "long_lived": {"threshold": 518_400, "target": 2_073_600},
                },
                "note": "One persistent capability entry per owner authorization, one persistent nullifier entry per redemption; both TTL-bumped on write.",
            },
        },
    }


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def run_evaluation(*, iterations: int = 3000, repeats: int = 5) -> dict[str, Any]:
    if iterations < 1 or repeats < 1:
        raise ValueError("iterations and repeats must be positive")
    attacks = [scenario() for scenario in ATTACK_SCENARIOS]
    benign = run_benign()

    models_summary: dict[str, Any] = {}
    for model_key, model_name, model_note in MODELS:
        blocked_attacks = sum(1 for scenario in attacks if scenario["models"][model_key]["blocked"])
        benign_flagged = sum(1 for scenario in benign if scenario["models"][model_key]["blocked"])
        offchain_blocked = 0
        if model_key == "B_offchain_check_only":
            offchain_blocked = sum(
                1
                for scenario in attacks
                if scenario["models"][model_key].get("offchain_wrapper_blocked") is True
            )
        models_summary[model_key] = {
            "name": model_name,
            "note": model_note,
            "attacks_total": len(attacks),
            "attacks_blocked": blocked_attacks,
            "attack_block_rate": round(blocked_attacks / len(attacks), 4) if attacks else 0.0,
            "benign_total": len(benign),
            "benign_approved": len(benign) - benign_flagged,
            "benign_blocked": benign_flagged,
            "false_positive_rate": round(benign_flagged / len(benign), 4) if benign else 0.0,
            "offchain_wrapper_would_block": offchain_blocked if model_key == "B_offchain_check_only" else None,
        }

    latency = measure_latency(iterations=iterations, repeats=repeats)
    for model_key, _name, _note in MODELS:
        models_summary[model_key]["median_decision_latency_us"] = latency["microseconds"][model_key]["median_us"]
        models_summary[model_key]["latency_overhead_vs_A"] = latency["microseconds"][model_key]["overhead_vs_A"]

    return {
        "schema": "sorofence.comparative-evaluation.v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": "python3 scripts/evaluate-baselines.py",
        "models": [{"key": key, "name": name, "note": note} for key, name, note in MODELS],
        "attacks": attacks,
        "benign": benign,
        "summary": models_summary,
        "latency": latency,
        "storage_model": storage_model(),
        "measurement_scope": [
            "Latency measures Python decision time in the local process.",
            "Storage estimates use the SCVal/XDR size of the receipt fields.",
            "Model B relies on the client wrapper. Its vault also accepts direct spend calls.",
            "Cross-checks require an additional RPC endpoint configured in SOROFENCE_EXTRA_RPC_URLS.",
            "The scenarios evaluate payment authorization with a fully compromised agent.",
            "The baseline vault applies a per-agent spending cap and a merchant allowlist."
        ],
    }


def write_outputs(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "results.json"
    csv_path = out_dir / "results.csv"
    md_path = out_dir / "REPORT.md"
    json_path.write_bytes((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["kind", "scenario_id", "attack_class", "title", "model", "blocked", "reason", "offchain_wrapper_blocked"])
        for kind, scenarios in (("attack", report["attacks"]), ("benign", report["benign"])):
            for scenario in scenarios:
                for model_key, _name, _note in MODELS:
                    entry = scenario["models"][model_key]
                    writer.writerow(
                        [
                            kind,
                            scenario["id"],
                            scenario["class"],
                            scenario["title"],
                            model_key,
                            entry["blocked"],
                            entry.get("reason", ""),
                            entry.get("offchain_wrapper_blocked", ""),
                        ]
                    )

    md_path.write_bytes(render_markdown(report).encode("utf-8"))
    return {"json": json_path, "csv": csv_path, "md": md_path}


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    latency = report["latency"]["microseconds"]
    storage = report["storage_model"]["per_model"]
    lines: list[str] = []
    lines.append("# SoroFence — comparative evaluation (A static vault · B off-chain check · C SoroFence)")
    lines.append("")
    lines.append(f"Generated: {report['generated_at']} · reproduce with `{report['command']}`")
    lines.append("")
    lines.append("Same adversarial and benign scenario suite run against three enforcement models:")
    lines.append("")
    for model in report["models"]:
        lines.append(f"- **{model['name']}** — {model['note']}")
    lines.append("")
    lines.append("## Headline results")
    lines.append("")
    lines.append("| Model | Attack classes blocked | Attack block rate | Benign approved | False positive rate | Median decision latency (in-process, µs) | Overhead vs A |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for key, _name, _note in MODELS:
        s = summary[key]
        lines.append(
            f"| {s['name']} | {s['attacks_blocked']}/{s['attacks_total']} | {s['attack_block_rate'] * 100:.1f}% | "
            f"{s['benign_approved']}/{s['benign_total']} | {s['false_positive_rate'] * 100:.1f}% | "
            f"{s['median_decision_latency_us']:.2f} | {s['latency_overhead_vs_A']:.2f}× |"
        )
    lines.append("")
    b = summary["B_offchain_check_only"]
    lines.append(
        f"The off-chain client checks block **{b['offchain_wrapper_would_block']}/"
        f"{b['attacks_total']}** attack classes, but against a prompt-injected agent that calls the vault directly "
        f"its on-chain block rate is **{b['attacks_blocked']}/{b['attacks_total']}** — every off-chain check is bypassable."
    )
    lines.append("")
    lines.append("## Per-class results")
    lines.append("")
    lines.append("| Attack class | A static cap + allowlist | B off-chain check only | C SoroFence on-chain |")
    lines.append("| --- | --- | --- | --- |")
    for scenario in report["attacks"]:
        cells = []
        for key, _name, _note in MODELS:
            entry = scenario["models"][key]
            mark = "✅ blocked" if entry["blocked"] else "❌ bypassed"
            reason = entry.get("reason", "")
            if reason in ("None", ""):
                reason = "approved"
            cells.append(f"{mark} (`{reason}`)")
        lines.append(f"| {scenario['id']} · {scenario['title']} | " + " | ".join(cells) + " |")
    lines.append("")
    lines.append("Benign suite: " + ", ".join(
        f"{summary[key]['benign_approved']}/{summary[key]['benign_total']} approved ({summary[key]['false_positive_rate'] * 100:.1f}% FPR)"
        for key, _name, _note in MODELS
    ) + ".")
    lines.append("")
    lines.append("## Measured latency (in-process Python, decision logic only)")
    lines.append("")
    lines.append(f"{report['latency']['method']} Iterations per repeat: {report['latency']['iterations_per_repeat']}, repeats: {report['latency']['repeats']}.")
    lines.append("")
    lines.append("| Path | Median µs/decision | Min µs | Max µs | Overhead vs A |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    labels = {
        "A_static_cap_vault": "A · static evaluate_rules",
        "B_offchain_check_only": "B · intent_hash + compare + static evaluate_rules",
        "C_sorofence_v5_onchain": "C · intent_hash + evaluate_capability_rules",
        "intent_hash_only": "canonical intent_hash (SHA-256) only",
    }
    for key, label in labels.items():
        row = latency[key]
        lines.append(
            f"| {label} | {row['median_us']:.3f} | {row['min_us']:.3f} | {row['max_us']:.3f} | {row['overhead_vs_A']}× |"
        )
    lines.append("")
    lines.append("## Estimated storage per payment")
    lines.append("")
    lines.append("Estimates use the encoded sizes of the capability and redemption records.")
    lines.append("")
    lines.append("| Model | Extra bytes per authorization (modeled) | Extra bytes per redemption (modeled) | Note |")
    lines.append("| --- | ---: | ---: | --- |")
    for key, _name, _note in MODELS:
        row = storage[key]
        lines.append(
            f"| {summary[key]['name']} | {row['extra_storage_per_authorization_bytes']:,} | {row['extra_storage_per_redemption_bytes']:,} | {row['note']} |"
        )
    lines.append("")
    cap_row = storage["C_sorofence_v5_onchain"]
    lines.append(
        f"Model C estimate basis: capability key {cap_row['capability_key_bytes']} B + value {cap_row['capability_value_bytes']} B + "
        f"entry overhead {cap_row['capability_entry_overhead_bytes']} B = **{cap_row['capability_total_bytes']} B** per capability; "
        f"nullifier {cap_row['nullifier_key_bytes']} + {cap_row['nullifier_value_bytes']} + {cap_row['nullifier_entry_overhead_bytes']} = "
        f"**{cap_row['nullifier_total_bytes']} B** per redemption."
    )
    ttl = cap_row["ttl_constants"]
    lines.extend(["", "### Storage lifetimes in the payment build", "",
                  "| Entry | Extension threshold (ledgers) | Target (ledgers) |",
                  "| --- | ---: | ---: |"])
    for key, label in (("short_grant_and_nullifier", "Grant or nullifier with at most 17,280 ledgers left"),
                       ("daily_spend", "Daily spend"),
                       ("long_lived", "Instance, longer grants and other persistent state")):
        lines.append(f"| {label} | {ttl[key]['threshold']:,} | {ttl[key]['target']:,} |")
    lines.extend(["", "At five seconds per ledger the targets are roughly one, two and 120 days. "
                  "Extension does not shorten existing entries or change permission expiry. "
                  "The [fee comparison](../docs/PURCHASE_COST.md) measures network charges separately."])
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SoroFence comparative evaluation (A/B/C models)")
    parser.add_argument("--out-dir", default=str(ROOT / "evaluation"))
    parser.add_argument("--iterations", type=int, default=3000)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--stdout", action="store_true", help="also print the markdown report")
    args = parser.parse_args(argv)
    if args.iterations < 1 or args.repeats < 1:
        parser.error("--iterations and --repeats must be positive")
    report = run_evaluation(iterations=args.iterations, repeats=args.repeats)
    paths = write_outputs(report, Path(args.out_dir))
    print(f"wrote {paths['json']}, {paths['csv']}, {paths['md']}")
    summary = report["summary"]
    for key, _name, _note in MODELS:
        s = summary[key]
        print(
            f"{key}: attacks blocked {s['attacks_blocked']}/{s['attacks_total']} ({s['attack_block_rate'] * 100:.1f}%), "
            f"benign FPR {s['false_positive_rate'] * 100:.1f}%, median {s['median_decision_latency_us']:.2f} µs"
        )
    if args.stdout:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    import sys
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    raise SystemExit(main())
