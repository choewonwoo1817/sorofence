"""Deterministic simulation of the SoroFence vault for the console demo.

The demo replays ``console/demo_scenario.json`` through the *same* Python
preflight engine (``console/preflight.py``) that mirrors the Soroban contract's
decision rules. Nothing here pretends to be on-chain: every record carries a
``SIM-####`` id and the console labels the mode "Simulation". Real testnet
evidence comes from ``scripts/deploy-testnet.mjs`` and is shown separately.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .policy_diff import format_xlm
from .preflight import DAY_SECONDS, I128_MAX, Decision, Policy, evaluate_rules

ROOT = Path(__file__).resolve().parent.parent
SCENARIO_PATH = ROOT / "console" / "demo_scenario.json"


def _units(value: Any, field_name: str, *, maximum: int = I128_MAX) -> int:
    """Parse exact, non-negative integers from scenario JSON."""
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        value = int(value)
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"{field_name} must be an integer between 0 and {maximum}")
    return value


def _add_identity(aliases: dict[str, str], entry: dict[str, Any]) -> None:
    key = entry["id"]
    address = entry.get("address", key)
    for alias in (key,) if address == key else (key, address):
        if not isinstance(alias, str) or not alias or alias in aliases:
            raise ValueError(f"ambiguous or empty scenario identity: {alias}")
        aliases[alias] = key


@dataclass
class AgentState:
    id: str
    label: str
    label_ko: str
    address: str
    policy: Policy
    spent_day: int = 0
    spent: int = 0


@dataclass
class ScenarioState:
    """Mirror of the contract's storage: paused flag, vault balance, policies,
    per-agent daily buckets and vault stats."""

    scenario: dict[str, Any]
    now: int
    paused: bool = False
    vault_balance: int = 0
    agents: dict[str, AgentState] = field(default_factory=dict)
    merchants: dict[str, dict[str, str]] = field(default_factory=dict)
    stats: dict[str, int] = field(default_factory=dict)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    _seq: int = 0
    _agent_ids: dict[str, str] = field(default_factory=dict)
    _merchant_ids: dict[str, str] = field(default_factory=dict)

    # -- construction -----------------------------------------------------

    @classmethod
    def from_scenario(cls, scenario: dict[str, Any]) -> ScenarioState:
        start = _units(scenario["start_timestamp"], "start_timestamp", maximum=2**64 - 1)
        state = cls(scenario=scenario, now=start)
        state.vault_balance = _units(scenario["vault_deposit"], "vault_deposit")
        decimals = scenario["token"]["decimals"]
        if type(decimals) is not int or not 0 <= decimals <= 38:
            raise ValueError("token decimals must be an integer from 0 to 38")
        state.stats = {
            "approved_count": 0,
            "denied_count": 0,
            "total_spent": 0,
            "total_deposited": state.vault_balance,
            "total_withdrawn": 0,
        }
        for merchant in scenario["merchants"]:
            _add_identity(state._merchant_ids, merchant)
            state.merchants[merchant["id"]] = merchant
        for agent in scenario["agents"]:
            _add_identity(state._agent_ids, agent)
            policy = Policy.from_dict(agent["policy"])
            # A snapshot can begin after an existing policy has expired.
            if error := policy.validate(0):
                raise ValueError(f"invalid policy for {agent['id']}: {error}")
            state.agents[agent["id"]] = AgentState(
                id=agent["id"],
                label=agent["label"],
                label_ko=agent.get("label_ko", agent["label"]),
                address=agent["address"],
                policy=replace(policy, allowed_merchants=tuple(
                    state._merchant_ids.get(m, m) for m in policy.allowed_merchants
                )),
            )
        return state

    # -- contract-equivalent operations -----------------------------------

    def _today(self) -> int:
        return self.now // DAY_SECONDS

    def _spent_today(self, agent_id: str) -> tuple[int, int]:
        agent = self.agents.get(agent_id)
        if agent is None:
            return 0, 0
        today = self._today()
        if agent.spent_day != today:
            return today, 0
        return agent.spent_day, agent.spent

    def preflight(self, agent_id: str, merchant_id: str, amount: int) -> Decision:
        """Read-only evaluation; does not change state (like preview_spend)."""
        agent_id = self._agent_ids.get(agent_id, agent_id)
        merchant_id = self._merchant_ids.get(merchant_id, merchant_id)
        agent = self.agents.get(agent_id)
        spent_day, spent_today = self._spent_today(agent_id)
        return evaluate_rules(
            paused=self.paused,
            policy=agent.policy if agent is not None else None,
            spent_day=spent_day,
            spent_today=spent_today,
            vault_balance=self.vault_balance,
            now=self.now,
            merchant=merchant_id,
            amount=amount,
        )

    def spend(self, agent_id: str, merchant_id: str, amount: int) -> Decision:
        """Apply a spend attempt with the same state effects as contract spend()."""
        decision = self.preflight(agent_id, merchant_id, amount)
        if decision.error is not None:
            return decision  # argument error: nothing is counted or stored
        if decision.approved:
            agent = self.agents[self._agent_ids.get(agent_id, agent_id)]
            agent.spent_day = decision.day
            agent.spent = decision.spent_today
            self.vault_balance -= amount
            self.stats["approved_count"] += 1
            self.stats["total_spent"] += amount
        else:
            self.stats["denied_count"] += 1
        return decision

    def revoke(self, agent_id: str) -> None:
        agent = self.agents.get(self._agent_ids.get(agent_id, agent_id))
        if agent is not None:
            agent.policy = replace(agent.policy, active=False)

    def set_paused(self, paused: bool) -> None:
        if type(paused) is not bool:
            raise ValueError("paused must be a boolean")
        self.paused = paused

    def _validated_steps(self) -> list[dict[str, Any]]:
        """Validate the whole input before changing balances or counters."""
        now = self.now
        steps = []
        for index, raw in enumerate(self.scenario["steps"], 1):
            if not isinstance(raw, dict):
                raise ValueError(f"invalid scenario step {index}")
            step = dict(raw)
            try:
                kind = step["type"]
                if kind == "advance":
                    step["seconds"] = _units(step["seconds"], "seconds", maximum=2**64 - 1 - now)
                    now += step["seconds"]
                elif kind == "pause":
                    if type(step["paused"]) is not bool:
                        raise ValueError("paused must be a boolean")
                elif kind == "revoke":
                    step["agent"] = self._agent_ids[step["agent"]]
                elif kind == "spend":
                    for key, aliases in (("agent", self._agent_ids), ("merchant", self._merchant_ids)):
                        if not isinstance(step[key], str) or not step[key]:
                            raise ValueError(f"expected a nonempty {key}")
                        step[key] = aliases.get(step[key], step[key])
                    step["amount"] = _units(step["amount"], "amount")
                    if not step["amount"]:
                        raise ValueError("InvalidAmount")
                else:
                    raise ValueError(f"unknown step type {kind}")
            except (ValueError, TypeError, KeyError) as exc:
                raise ValueError(f"invalid scenario step {index}: {exc}") from exc
            steps.append(step)
        return steps

    # -- scenario execution -------------------------------------------------

    def replay(self) -> list[dict[str, Any]]:
        """Execute every step of the scenario and return the decision feed."""
        for index, step in enumerate(self._validated_steps(), start=1):
            kind = step["type"]
            if kind == "advance":
                self.now += step["seconds"]
            elif kind == "revoke":
                self.revoke(step["agent"])
            elif kind == "pause":
                self.set_paused(step["paused"])
            elif kind == "spend":
                decision = self.spend(step["agent"], step["merchant"], step["amount"])
                if decision.error:
                    raise ValueError(f"invalid scenario spend at step {index}: {decision.error}")
                self._seq += 1
                agent = self.agents.get(step["agent"])
                merchant = self.merchants.get(step["merchant"], {})
                record = {
                    "seq": self._seq,
                    "sim_tx": f"SIM-{self._seq:04d}",
                    "event": "SpendApproved" if decision.approved else "SpendDenied",
                    "ledger": None,
                    "explorer_url": None,
                    "tx_hash": None,
                    "amount_xlm": format_xlm(step["amount"], self.scenario["token"]["decimals"]),
                    "timestamp": self.now,
                    "day": decision.day,
                    "agent_id": step["agent"],
                    "agent_label": agent.label if agent else self.scenario.get("unregistered_agent_label", "Unregistered"),
                    "agent_label_ko": agent.label_ko if agent else self.scenario.get("unregistered_agent_label_ko", "미등록 지갑"),
                    "merchant_id": step["merchant"],
                    "merchant_label": merchant.get("label", step["merchant"]),
                    "merchant_label_ko": merchant.get("label_ko", step["merchant"]),
                    "amount": str(step["amount"]),
                    "approved": decision.approved,
                    "reason": decision.reason,
                    "error": decision.error,
                    "spent_today": str(decision.spent_today),
                    "daily_remaining": str(decision.daily_remaining),
                    "note": step.get("note", ""),
                    "note_ko": step.get("note_ko", ""),
                    "source": "simulation",
                }
                self.decisions.append(record)
            else:  # pragma: no cover - scenario files are validated by tests
                raise ValueError(f"unknown step type: {kind}")
        return self.decisions

    # -- views ----------------------------------------------------------------

    def agents_view(self) -> list[dict[str, Any]]:
        today = self._today()
        items = []
        for agent in self.agents.values():
            spent_day, spent_today = self._spent_today(agent.id)
            remaining = max(agent.policy.daily_limit - spent_today, 0)
            if not agent.policy.active:
                status = "revoked"
            elif agent.policy.expires_at != 0 and self.now > agent.policy.expires_at:
                status = "expired"
            else:
                status = "active"
            items.append(
                {
                    "id": agent.id,
                    "label": agent.label,
                    "label_ko": agent.label_ko,
                    "address": agent.address,
                    "policy": agent.policy.to_dict(),
                    "merchant_labels": [
                        {
                            "id": m,
                            "label": self.merchants.get(m, {}).get("label", m),
                            "label_ko": self.merchants.get(m, {}).get("label_ko", m),
                        }
                        for m in agent.policy.allowed_merchants
                    ],
                    "spent_today": str(spent_today),
                    "daily_remaining": str(remaining),
                    "day": today,
                    "status": status,
                }
            )
        return items

    def state_view(self) -> dict[str, Any]:
        return {
            "paused": self.paused,
            "now": self.now,
            "day": self._today(),
            "vault_balance": str(self.vault_balance),
            "stats": {k: str(v) for k, v in self.stats.items()},
            "agents": self.agents_view(),
            "merchants": [
                {"id": m["id"], "label": m["label"], "label_ko": m.get("label_ko", m["label"])}
                for m in self.scenario["merchants"]
            ],
        }


def load_scenario(path: Path | str | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else SCENARIO_PATH
    return json.loads(target.read_text(encoding="utf-8"))


def build_demo(scenario_path: Path | str | None = None) -> tuple[ScenarioState, list[dict[str, Any]]]:
    """Create a fresh scenario state, replay it, and return (final state, feed)."""
    scenario = load_scenario(scenario_path)
    state = ScenarioState.from_scenario(scenario)
    feed = state.replay()
    return state, feed


def initial_state(scenario_path: Path | str | None = None) -> ScenarioState:
    """State at the start of the scenario (before any step) for interactive preflight."""
    return ScenarioState.from_scenario(load_scenario(scenario_path))
