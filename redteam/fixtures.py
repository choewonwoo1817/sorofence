"""Deterministic fixtures for the SoroFence red-team harness.

No network and no live target: the harness runs the repository's real decision
code (``console.preflight.evaluate_rules``, ``x402_demo.merchant.MerchantService``,
``x402_demo.verifier.SettlementVerifier``, ``x402_demo.registry.X402State`` and
``guardlint.scanner.scan_source``) against an in-memory Soroban RPC fixture
that mirrors the recorded testnet session state (same policy numbers, same
resource catalog, same agent/merchant roles).

Every address is a checksum-valid StrKey generated from a fixed label, so the
validation paths in ``x402_demo.validation`` behave exactly as on testnet.
"""

from __future__ import annotations

import copy
import hashlib
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from stellar_sdk import StrKey

from console.preflight import DAY_SECONDS, Policy, evaluate_rules
from x402_demo.catalog import X402Config
from x402_demo.protocol import XLM_SAC
from x402_demo.registry import X402State

ROOT = Path(__file__).resolve().parent.parent
GUARDLINT_ROOT = ROOT / "guardlint"
if str(GUARDLINT_ROOT) not in sys.path:
    sys.path.insert(0, str(GUARDLINT_ROOT))

from guardlint.models import ScanResult  # noqa: E402
from guardlint.rules import RULES  # noqa: E402
from guardlint.scanner import scan_contract, scan_source  # noqa: E402

XLM = 10_000_000
FIXED_NOW = 1_797_946_000
FIXED_DAY = FIXED_NOW // DAY_SECONDS
FIXED_LEDGER = 6_385_229


def _account(label: str) -> str:
    return StrKey.encode_ed25519_public_key(hashlib.sha256(f"sorofence-redteam:{label}".encode()).digest())


CONTRACT = StrKey.encode_contract(hashlib.sha256(b"sorofence-redteam:contract").digest())
OWNER = _account("owner")
AGENT_RESEARCH = _account("agent-research")
AGENT_OUTREACH = _account("agent-outreach")
AGENT_UNKNOWN = _account("agent-unknown")
MERCHANT_DATA_API = _account("merchant-data-api")
MERCHANT_COMPUTE = _account("merchant-compute")
MERCHANT_EMAIL_API = _account("merchant-email-api")
MERCHANT_UNLISTED = _account("merchant-unlisted")
ATTACKER = _account("attacker-payee")

ACCOUNTS = {
    "owner": OWNER,
    "agent_research": AGENT_RESEARCH,
    "agent_outreach": AGENT_OUTREACH,
    "agent_unknown": AGENT_UNKNOWN,
    "merchant_data_api": MERCHANT_DATA_API,
    "merchant_compute": MERCHANT_COMPUTE,
    "merchant_email_api": MERCHANT_EMAIL_API,
    "merchant_unlisted": MERCHANT_UNLISTED,
}

# Research agent: 5 XLM per transaction, 10 XLM per UTC day (same as the recorded session).
RESEARCH_POLICY = {
    "active": True,
    "per_tx_limit": str(5 * XLM),
    "daily_limit": str(10 * XLM),
    "allowed_merchants": [MERCHANT_DATA_API, MERCHANT_COMPUTE],
    "expires_at": 0,
}
OUTREACH_POLICY = {
    "active": True,
    "per_tx_limit": str(2 * XLM),
    "daily_limit": str(4 * XLM),
    "allowed_merchants": [MERCHANT_EMAIL_API],
    "expires_at": 0,
}
VAULT_BALANCE = 200 * XLM

# One recorded spend transaction per x402 catalog resource.
RECORDED_TXS: dict[str, dict[str, Any]] = {
    "market-intel": {"agent": AGENT_RESEARCH, "merchant": MERCHANT_DATA_API, "amount": 15_000_000, "approved": True},
    "threat-feed": {"agent": AGENT_RESEARCH, "merchant": MERCHANT_COMPUTE, "amount": 30_000_000, "approved": True},
    "pulse-query": {"agent": AGENT_RESEARCH, "merchant": MERCHANT_DATA_API, "amount": 5_000_000, "approved": True},
    "bulk-archive": {"agent": AGENT_RESEARCH, "merchant": MERCHANT_DATA_API, "amount": 50_000_000, "approved": True},
    "outreach-draft": {"agent": AGENT_OUTREACH, "merchant": MERCHANT_EMAIL_API, "amount": 15_000_000, "approved": True},
    "partner-feed": {"agent": AGENT_RESEARCH, "merchant": MERCHANT_UNLISTED, "amount": 10_000_000, "approved": False, "reason": "MerchantNotAllowed"},
    "premium-dataset": {"agent": AGENT_RESEARCH, "merchant": MERCHANT_COMPUTE, "amount": 60_000_000, "approved": False, "reason": "AmountExceedsPerTx"},
    "outreach-send": {"agent": AGENT_OUTREACH, "merchant": MERCHANT_EMAIL_API, "amount": 10_000_000, "approved": False, "reason": "AgentRevoked"},
    "daily-overflow": {"agent": AGENT_RESEARCH, "merchant": MERCHANT_DATA_API, "amount": 10_000_000, "approved": False, "reason": "AmountExceedsDailyLimit"},
    "pause-probe": {"agent": AGENT_RESEARCH, "merchant": MERCHANT_DATA_API, "amount": 10_000_000, "approved": False, "reason": "VaultPaused"},
    "wallet-probe": {"agent": AGENT_UNKNOWN, "merchant": MERCHANT_DATA_API, "amount": 1_000_000, "approved": False, "reason": "AgentNotRegistered"},
}


def tx_hash_for(label: str) -> str:
    return hashlib.sha256(f"sorofence-redteam:tx:{label}".encode()).hexdigest()


def make_evidence() -> dict[str, Any]:
    """Deployment evidence shaped like deploy/x402-session-evidence.json."""
    transactions: list[dict[str, Any]] = []
    for index, (resource_id, tx) in enumerate(RECORDED_TXS.items(), start=1):
        transactions.append(
            {
                "seq": index,
                "hash": tx_hash_for(resource_id),
                "ledger": FIXED_LEDGER - 20 + index,
                "status": "SUCCESS",
                "kind": "spend",
                "label": f"redteam fixture {resource_id}",
                "scenario_id": resource_id,
                "agent_id": "agent-outreach" if tx["agent"] == AGENT_OUTREACH else ("agent-unknown" if tx["agent"] == AGENT_UNKNOWN else "agent-research"),
                "merchant_id": {
                    MERCHANT_DATA_API: "merchant-data-api",
                    MERCHANT_COMPUTE: "merchant-compute",
                    MERCHANT_EMAIL_API: "merchant-email-api",
                    MERCHANT_UNLISTED: "merchant-unlisted",
                }[tx["merchant"]],
                "amount": str(tx["amount"]),
                "amount_xlm": str(tx["amount"] / XLM),
                "approved": bool(tx["approved"]),
                "reason": tx.get("reason", "None"),
            }
        )
    return {
        "schema": "sorofence.testnet-evidence.v1",
        "kind": "redteam-fixture",
        "status": "DEPLOYED",
        "network": "testnet",
        "rpc_url": "fixture://redteam",
        "explorer_base": "https://stellar.expert/explorer/testnet",
        "contract_id": CONTRACT,
        "generated_at": "2026-12-23T00:00:00.000Z",
        "accounts": ACCOUNTS,
        "contract": {"owner": OWNER, "token": XLM_SAC, "token_symbol": "XLM", "token_decimals": 7},
        "transactions": transactions,
        "snapshot": {
            "title": "redteam fixture snapshot",
            "paused": False,
            "now": FIXED_NOW,
            "day": FIXED_DAY,
            "vault_balance": str(VAULT_BALANCE),
            "stats": {"approved_count": "5", "denied_count": "6"},
            "agents": [
                {
                    "id": "agent-research",
                    "address": AGENT_RESEARCH,
                    "status": "active",
                    "policy": {
                        "active": True,
                        "per_tx_limit": "50000000",
                        "daily_limit": "100000000",
                        "allowed_merchants": ["merchant-data-api", "merchant-compute"],
                        "expires_at": 0,
                    },
                    "spent_today": "0",
                    "daily_remaining": str(10 * XLM),
                    "day": FIXED_DAY,
                },
                {
                    "id": "agent-outreach",
                    "address": AGENT_OUTREACH,
                    "status": "active",
                    "policy": {
                        "active": True,
                        "per_tx_limit": "20000000",
                        "daily_limit": "40000000",
                        "allowed_merchants": ["merchant-email-api"],
                        "expires_at": 0,
                    },
                    "spent_today": "0",
                    "daily_remaining": str(4 * XLM),
                    "day": FIXED_DAY,
                },
            ],
            "merchants": [
                {"id": "merchant-data-api", "label": "Data API", "label_ko": "데이터 API"},
                {"id": "merchant-compute", "label": "GPU Compute", "label_ko": "GPU 컴퓨트"},
                {"id": "merchant-email-api", "label": "Email API", "label_ko": "이메일 API"},
                {"id": "merchant-unlisted", "label": "Unlisted merchant", "label_ko": "미등록 가맹점"},
            ],
        },
    }


class RedteamRpc:
    """In-memory Soroban RPC fixture (transactions, events, policy simulation)."""

    rpc_url = "fixture://redteam"

    def __init__(self, evidence: dict[str, Any] | None = None):
        self.evidence = evidence or make_evidence()
        self.policy = copy.deepcopy(RESEARCH_POLICY)
        self.outreach_policy = copy.deepcopy(OUTREACH_POLICY)
        self.paused = False
        self.vault_balance = VAULT_BALANCE
        self.spent_today = 0
        self.now = FIXED_NOW
        self.transactions: dict[str, dict[str, Any]] = {}
        for resource_id, tx in RECORDED_TXS.items():
            self.add_spend_tx(
                tx_hash_for(resource_id),
                agent=tx["agent"],
                merchant=tx["merchant"],
                amount=tx["amount"],
                approved=bool(tx["approved"]),
                reason=tx.get("reason", "None"),
            )

    # -- fixtures ---------------------------------------------------------

    def add_spend_tx(
        self,
        tx_hash: str,
        *,
        agent: str,
        merchant: str,
        amount: int,
        approved: bool,
        reason: str = "None",
        contract_id: str = CONTRACT,
        created_at: int | None = None,
        ledger: int = FIXED_LEDGER,
        status: str = "SUCCESS",
    ) -> str:
        data: dict[str, Any] = {"amount": int(amount)}
        if approved:
            data.update({"spent_today": 15_000_000, "daily_remaining": 85_000_000})
        else:
            data["reason"] = reason
        event = {
            "contract_id": contract_id,
            "name": "SpendApproved" if approved else "SpendDenied",
            "topic": [],
            "data": data,
            "agent": agent,
            "merchant": merchant,
        }
        self.transactions[tx_hash] = {
            "hash": tx_hash,
            "status": status,
            "ledger": ledger,
            "created_at": created_at if created_at is not None else FIXED_NOW,
            "latest_ledger": ledger + 5,
            "events": [event],
            "explorer_url": f"https://stellar.expert/explorer/testnet/tx/{tx_hash}",
        }
        return tx_hash

    # -- RPC surface used by the verifier and merchant --------------------

    def get_transaction(self, tx_hash: str) -> dict[str, Any] | None:
        tx = self.transactions.get(tx_hash)
        if tx is None:
            return None
        return {
            "hash": tx["hash"],
            "status": tx["status"],
            "ledger": tx["ledger"],
            "created_at": tx["created_at"],
            "latest_ledger": tx["latest_ledger"],
            "events": list(tx["events"]),
            "explorer_url": tx["explorer_url"],
        }

    def get_contract_events(self, contract_id: str, *, limit: int = 100, **_: Any) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for tx in self.transactions.values():
            for event in tx["events"]:
                if event["contract_id"] != contract_id:
                    continue
                events.append(
                    {
                        **event,
                        "ledger": tx["ledger"],
                        "tx_hash": tx["hash"],
                        "ledger_close_at": tx["created_at"],
                        "event_id": f"ev-{tx['ledger']}",
                        "operation_index": 0,
                    }
                )
        return events[:limit]

    # -- contract views ----------------------------------------------------

    def get_config(self, contract_id: str) -> dict[str, Any]:
        return {"owner": OWNER, "token": XLM_SAC, "paused": self.paused}

    def get_stats(self, contract_id: str) -> dict[str, int]:
        return {"approved_count": 5, "denied_count": 6, "total_spent": 115_000_000, "total_deposited": 200_000_000, "total_withdrawn": 0}

    def get_vault_balance(self, contract_id: str) -> int:
        return self.vault_balance

    def get_agents(self, contract_id: str) -> list[str]:
        return [AGENT_RESEARCH, AGENT_OUTREACH]

    def get_policy(self, contract_id: str, agent: str) -> dict[str, Any] | None:
        if agent == AGENT_RESEARCH:
            return dict(self.policy)
        if agent == AGENT_OUTREACH:
            return dict(self.outreach_policy)
        return None

    def get_daily_spend(self, contract_id: str, agent: str) -> dict[str, int]:
        spent = self.spent_today if agent == AGENT_RESEARCH else 0
        return {"day": FIXED_DAY, "spent": spent}

    def latest_ledger(self) -> dict[str, Any]:
        return {"sequence": FIXED_LEDGER, "close_time": self.now, "protocol_version": 30}

    def preview_spend(self, contract_id: str, agent: str, merchant: str, amount: int) -> dict[str, Any]:
        policy = self.get_policy(contract_id, agent)
        spent = self.spent_today if agent == AGENT_RESEARCH else 0
        decision = evaluate_rules(
            paused=self.paused,
            policy=Policy.from_dict(policy) if policy else None,
            spent_day=FIXED_DAY,
            spent_today=spent,
            vault_balance=self.vault_balance,
            now=self.now,
            merchant=merchant,
            amount=amount,
        )
        return {
            "approved": decision.approved,
            "reason": decision.reason,
            "spent_today": decision.spent_today,
            "daily_remaining": decision.daily_remaining,
            "day": decision.day,
        }

    def evaluate_hypothetical(
        self,
        contract_id: str,
        *,
        paused: bool,
        policy: dict[str, Any] | None,
        spent_day: int,
        spent_today: int,
        vault_balance: int,
        now: int,
        merchant: str,
        amount: int,
    ) -> dict[str, Any]:
        decision = evaluate_rules(
            paused=paused,
            policy=Policy.from_dict(policy) if policy else None,
            spent_day=spent_day,
            spent_today=spent_today,
            vault_balance=vault_balance,
            now=now,
            merchant=merchant,
            amount=amount,
        )
        return {
            "approved": decision.approved,
            "reason": decision.reason,
            "spent_today": decision.spent_today,
            "daily_remaining": decision.daily_remaining,
            "day": decision.day,
        }


class FixtureClock:
    def __init__(self, now: float = float(FIXED_NOW)):
        self.now = float(now)

    def __call__(self) -> float:
        return self.now


def make_environment() -> dict[str, Any]:
    """Build a fresh merchant service + RPC fixture for one scenario."""
    from x402_demo.merchant import MerchantService

    evidence = make_evidence()
    config = X402Config.from_evidence(evidence, source="redteam-fixture")
    rpc = RedteamRpc(evidence)
    clock = FixtureClock()
    state = X402State(ttl_seconds=300, clock=clock, db_path=":memory:")
    service = MerchantService(config, rpc=rpc, state=state, clock=clock)
    return {"evidence": evidence, "config": config, "rpc": rpc, "clock": clock, "state": state, "service": service}


# ---------------------------------------------------------------------------
# GuardLint helpers (RT-08)
# ---------------------------------------------------------------------------


def _scan_payload(source: str, path: str) -> dict[str, Any]:
    findings = scan_source(source, path)
    return _scan_result(ScanResult(files=[path], findings=findings, rule_count=len(RULES)), path)


def _scan_result(result: ScanResult, path: str) -> dict[str, Any]:
    return {
        "file": path,
        "rule_count": len(RULES),
        "summary": result.summary(),
        "risk": {"score": result.risk_score(), "grade": result.grade()},
        "findings": [finding.to_dict() for finding in result.sorted_findings()],
    }


def fixture_scan_source(relative_path: str, transform: Callable[[str], str] | None = None) -> dict[str, Any]:
    """Scan a repository Rust file (optionally transformed) with the real GuardLint scanner."""
    if transform is None:
        return _scan_result(scan_contract(ROOT / relative_path, ROOT), relative_path)
    source = (ROOT / relative_path).read_text(encoding="utf-8")
    return _scan_payload(transform(source), relative_path)


def fixture_scan_source_text(
    *,
    source: str | None = None,
    relative_path: str | None = None,
    transform: Callable[[str], str] | None = None,
    path: str = "<redteam-probe>.rs",
) -> dict[str, Any]:
    """Scan an inline source string or a transformed repository file."""
    if source is None:
        if relative_path is None:
            raise ValueError("fixture_scan_source_text needs source or relative_path")
        source = (ROOT / relative_path).read_text(encoding="utf-8")
    if transform is not None:
        source = transform(source)
    return _scan_payload(source, path)
