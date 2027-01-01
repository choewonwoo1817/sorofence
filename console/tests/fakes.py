"""Deterministic fakes for x402 and live-RPC console tests (no network)."""

from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any

from stellar_sdk import StrKey

from console.preflight import Policy, evaluate_rules
from x402_demo.catalog import RESOURCE_SPECS, ResourceSpec
from x402_demo.protocol import XLM_SAC
from x402_demo.rpc import RpcError


def _account(label: str) -> str:
    """Deterministic, checksum-valid Stellar account address for tests."""
    return StrKey.encode_ed25519_public_key(hashlib.sha256(f"orbitguard-test:{label}".encode()).digest())


CONTRACT = StrKey.encode_contract(hashlib.sha256(b"orbitguard-test:contract").digest())
OWNER = _account("owner")

AGENT_ADDR = {
    "agent-research": _account("agent-research"),
    "agent-outreach": _account("agent-outreach"),
    "agent-unknown": _account("agent-unknown"),
}
AGENT_ROLE = {"agent-research": "agent_research", "agent-outreach": "agent_outreach", "agent-unknown": "agent_unknown"}
MERCHANT_ADDR = {
    "merchant-data-api": _account("merchant-data-api"),
    "merchant-compute": _account("merchant-compute"),
    "merchant-email-api": _account("merchant-email-api"),
    "merchant-unlisted": _account("merchant-unlisted"),
}
MERCHANT_ROLE = {
    "merchant-data-api": "merchant_data_api",
    "merchant-compute": "merchant_compute",
    "merchant-email-api": "merchant_email_api",
    "merchant-unlisted": "merchant_unlisted",
}

BASE_POLICY = {
    "agent-research": {
        "per_tx_limit": 50_000_000,
        "daily_limit": 100_000_000,
        "allowed_merchants": [MERCHANT_ADDR["merchant-data-api"], MERCHANT_ADDR["merchant-compute"]],
    },
    "agent-outreach": {
        "per_tx_limit": 20_000_000,
        "daily_limit": 40_000_000,
        "allowed_merchants": [MERCHANT_ADDR["merchant-email-api"]],
    },
}


def tx_hash_for(spec: ResourceSpec) -> str:
    return hashlib.sha256(f"orbitguard-x402-test:{spec.id}".encode()).hexdigest()


def pre_state_for(spec: ResourceSpec) -> dict[str, Any]:
    base = BASE_POLICY.get(spec.agent_id)
    if base is None:
        policy = None
    else:
        policy = {
            "active": spec.reason != "AgentRevoked",
            "per_tx_limit": str(base["per_tx_limit"]),
            "daily_limit": str(base["daily_limit"]),
            "allowed_merchants": list(base["allowed_merchants"]),
            "expires_at": 0,
        }
    spent_today = "100000000" if spec.reason == "AmountExceedsDailyLimit" else "0"
    if spec.reason == "AmountExceedsDailyLimit" and spec.agent_id == "agent-outreach":
        spent_today = "40000000"
    return {
        "paused": spec.reason == "VaultPaused",
        "spent_day": 20809,
        "spent_today": spent_today,
        "vault_balance": "200000000",
        "now": 1797945000,
        "policy": policy,
    }


def make_evidence() -> dict[str, Any]:
    accounts = {"owner": OWNER}
    for agent_id, role in AGENT_ROLE.items():
        accounts[role] = AGENT_ADDR[agent_id]
    for merchant_id, role in MERCHANT_ROLE.items():
        accounts[role] = MERCHANT_ADDR[merchant_id]
    transactions: list[dict[str, Any]] = []
    for seq, spec in enumerate(RESOURCE_SPECS, start=1):
        transactions.append(
            {
                "seq": seq,
                "hash": tx_hash_for(spec),
                "ledger": 1000 + seq,
                "status": "SUCCESS",
                "kind": "spend",
                "label": f"test {spec.id}",
                "scenario_id": spec.id,
                "agent_id": spec.agent_id,
                "merchant_id": spec.merchant_id,
                "amount": spec.amount,
                "amount_xlm": spec.amount_xlm,
                "approved": spec.approved,
                "reason": spec.reason,
                "pre_state": pre_state_for(spec),
            }
        )
    return {
        "schema": "orbitguard.testnet-evidence.v1",
        "kind": "test",
        "status": "DEPLOYED",
        "network": "testnet",
        "rpc_url": "https://rpc.test",
        "explorer_base": "https://stellar.expert/explorer/testnet",
        "contract_id": CONTRACT,
        "generated_at": "2026-12-22T14:30:00.000Z",
        "accounts": accounts,
        "contract": {"owner": OWNER, "token": XLM_SAC, "token_symbol": "XLM", "token_decimals": 7},
        "transactions": transactions,
    }


class FakeRpc:
    """In-memory stand-in for SorobanRpcClient."""

    rpc_url = "https://rpc.test"

    def __init__(self, evidence: dict[str, Any], *, fail: bool = False):
        self.evidence = evidence
        self.fail = fail
        self.calls: Counter[str] = Counter()
        self.tx_by_hash = {tx["hash"]: tx for tx in evidence["transactions"]}
        self.spec_by_hash = {tx_hash_for(spec): spec for spec in RESOURCE_SPECS}
        self.missing_hashes: set[str] = set()
        self.failed_hashes: set[str] = set()
        self.created_at_by_hash: dict[str, int] = {}
        self.paused = False
        self.vault_balance = 200_000_000
        self.stats = {
            "approved_count": 5,
            "denied_count": 6,
            "total_spent": 115_000_000,
            "total_deposited": 200_000_000,
            "total_withdrawn": 0,
        }
        self.spent = {"agent-research": 100_000_000, "agent-outreach": 15_000_000}
        self.ledger = {"sequence": 6_385_301, "close_time": 1_797_949_882, "protocol_version": 30}

    def _check(self) -> None:
        if self.fail:
            raise RpcError("simulated RPC outage", retryable=True)

    # -- transaction / events ------------------------------------------------

    def get_transaction(self, tx_hash: str) -> dict[str, Any] | None:
        self.calls["get_transaction"] += 1
        self._check()
        if tx_hash in self.missing_hashes or tx_hash not in self.tx_by_hash:
            return None
        tx = self.tx_by_hash[tx_hash]
        data: dict[str, Any] = {"amount": int(tx["amount"])}
        if tx["approved"]:
            data.update({"spent_today": 15_000_000, "daily_remaining": 85_000_000})
        else:
            data["reason"] = tx["reason"]
        event = {
            "contract_id": tx.get("contract_id", CONTRACT),
            "name": "SpendApproved" if tx["approved"] else "SpendDenied",
            "topic": [],
            "data": data,
            "agent": AGENT_ADDR[tx["agent_id"]],
            "merchant": MERCHANT_ADDR[tx["merchant_id"]],
        }
        return {
            "hash": tx_hash,
            "status": "FAILED" if tx_hash in self.failed_hashes else "SUCCESS",
            "ledger": tx["ledger"],
            "created_at": self.created_at_by_hash.get(tx_hash, 1_797_945_000),
            "latest_ledger": self.ledger["sequence"],
            "events": [event],
            "explorer_url": f"https://stellar.expert/explorer/testnet/tx/{tx_hash}",
        }

    def get_contract_events(
        self, contract_id: str, *, limit: int = 100, spend_agent: str | None = None, **_: Any,
    ) -> list[dict[str, Any]]:
        self.calls["get_contract_events"] += 1
        self._check()
        events = []
        for tx in reversed(self.evidence["transactions"]):
            if spend_agent is not None and AGENT_ADDR[tx["agent_id"]] != spend_agent:
                continue
            events.append(
                {
                    "contract_id": contract_id,
                    "name": "SpendApproved" if tx["approved"] else "SpendDenied",
                    "topic": [],
                    "data": (
                        {"amount": int(tx["amount"]), "spent_today": 15_000_000, "daily_remaining": 85_000_000}
                        if tx["approved"]
                        else {"amount": int(tx["amount"]), "reason": tx["reason"]}
                    ),
                    "agent": AGENT_ADDR[tx["agent_id"]],
                    "merchant": MERCHANT_ADDR[tx["merchant_id"]],
                    "ledger": tx["ledger"],
                    "tx_hash": tx["hash"],
                    "ledger_close_at": 1_797_949_000,
                    "event_id": f"ev-{tx['ledger']}",
                    "operation_index": 0,
                }
            )
        return events[:limit]

    # -- contract views ------------------------------------------------------

    def get_config(self, contract_id: str) -> dict[str, Any]:
        self.calls["get_config"] += 1
        self._check()
        return {"owner": OWNER, "token": XLM_SAC, "paused": self.paused}

    def get_stats(self, contract_id: str) -> dict[str, int]:
        self._check()
        return dict(self.stats)

    def get_vault_balance(self, contract_id: str) -> int:
        self._check()
        return self.vault_balance

    def get_agents(self, contract_id: str) -> list[str]:
        self.calls["get_agents"] += 1
        self._check()
        return [AGENT_ADDR["agent-research"], AGENT_ADDR["agent-outreach"]]

    def get_policy(self, contract_id: str, agent: str) -> dict[str, Any] | None:
        if agent == AGENT_ADDR["agent-research"]:
            base = BASE_POLICY["agent-research"]
            return {
                "active": True,
                "per_tx_limit": base["per_tx_limit"],
                "daily_limit": base["daily_limit"],
                "allowed_merchants": base["allowed_merchants"],
                "expires_at": 0,
            }
        if agent == AGENT_ADDR["agent-outreach"]:
            base = BASE_POLICY["agent-outreach"]
            return {
                "active": False,
                "per_tx_limit": base["per_tx_limit"],
                "daily_limit": base["daily_limit"],
                "allowed_merchants": base["allowed_merchants"],
                "expires_at": 0,
            }
        return None

    def get_daily_spend(self, contract_id: str, agent: str) -> dict[str, int]:
        spent = self.spent.get({AGENT_ADDR["agent-research"]: "agent-research", AGENT_ADDR["agent-outreach"]: "agent-outreach"}.get(agent, ""), 0)
        return {"day": 20809, "spent": spent}

    def latest_ledger(self) -> dict[str, Any]:
        self.calls["latest_ledger"] += 1
        self._check()
        return dict(self.ledger)

    def preview_spend(self, contract_id: str, agent: str, merchant: str, amount: int) -> dict[str, Any]:
        self._check()
        policy = self.get_policy(contract_id, agent)
        spent = self.spent.get({AGENT_ADDR["agent-research"]: "agent-research", AGENT_ADDR["agent-outreach"]: "agent-outreach"}.get(agent, ""), 0)
        pol = Policy.from_dict(policy) if policy else None
        d = evaluate_rules(
            paused=self.paused,
            policy=pol,
            spent_day=20809,
            spent_today=spent,
            vault_balance=self.vault_balance,
            now=self.ledger["close_time"],
            merchant=merchant,
            amount=amount,
        )
        return {"approved": d.approved, "reason": d.reason, "spent_today": d.spent_today, "daily_remaining": d.daily_remaining, "day": d.day}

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
        self.calls["evaluate_hypothetical"] += 1
        self._check()
        pol = Policy.from_dict(policy) if policy else None
        d = evaluate_rules(
            paused=bool(paused),
            policy=pol,
            spent_day=spent_day,
            spent_today=spent_today,
            vault_balance=vault_balance,
            now=now,
            merchant=merchant,
            amount=amount,
        )
        return {"approved": d.approved, "reason": d.reason, "spent_today": d.spent_today, "daily_remaining": d.daily_remaining, "day": d.day}
