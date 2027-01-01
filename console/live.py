"""Live Stellar Testnet reads for the SoroFence console.

Every endpoint here queries Soroban RPC on demand:

  * ``status(contract_id)`` — config, stats, vault balance, agents, policies,
    daily spend (contract view functions simulated through RPC)
  * ``events(contract_id)`` — recent SpendApproved / SpendDenied contract events
    from ``getEvents``
  * ``agent(contract_id, agent)`` — one agent's live policy, daily bucket and
    recent events
  * ``preview(contract_id, agent, merchant, amount)`` — live ``preview_spend``

Results are cached for a few seconds (default 15 s) so a page render does not
fan out into dozens of RPC calls; pass ``force=True`` to bypass the cache.
When RPC is unreachable the response carries ``ok: false`` and, where possible,
the recorded evidence snapshot so the UI can degrade explicitly.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from typing import Any

from x402_demo.catalog import MERCHANT_ROLE_BY_ID, RPC_URL
from x402_demo.rpc import DENY_REASONS, EXPLORER_BASE, ContractCallError, RpcError, SorobanRpcClient
from x402_demo.validation import (
    MAX_ID_LOOKUP_CHARS,
    STRKEY_LENGTH,
    amount_to_units,
    is_valid_account_id,
)

from .evidence import (
    decisions_from_evidence,
    default_live_contract,
    event_reason,
    event_units,
    evidence_for_contract,
    list_deployments,
    state_view_from_evidence,
)

DAY_SECONDS = 86_400
DECIMALS = 7
MAX_CACHE_ENTRIES = 256

ROLE_LABELS = {
    "owner": ("Owner (human)", "소유자(사람)"),
    "agent_research": ("Research Agent", "리서치 에이전트"),
    "agent_outreach": ("Outreach Agent", "아웃리치 에이전트"),
    "agent_unknown": ("Unregistered wallet", "미등록 지갑"),
    "merchant_data_api": ("Data API (x402 endpoint)", "데이터 API (x402 엔드포인트)"),
    "merchant_compute": ("GPU Compute (x402 endpoint)", "GPU 컴퓨트 (x402 엔드포인트)"),
    "merchant_email_api": ("Email API (x402 endpoint)", "이메일 API (x402 엔드포인트)"),
    "merchant_unlisted": ("Unlisted merchant", "미등록 가맹점"),
}
AGENT_ROLE_TO_ID = {
    "agent_research": "agent-research",
    "agent_outreach": "agent-outreach",
    "agent_unknown": "agent-unknown",
}
AGENT_ID_TO_ROLE = {v: k for k, v in AGENT_ROLE_TO_ID.items()}
MERCHANT_ID_TO_ROLE = dict(MERCHANT_ROLE_BY_ID)
MERCHANT_ROLE_TO_ID = {role: merchant_id for merchant_id, role in MERCHANT_ROLE_BY_ID.items()}


def format_units(base_units: int | str, decimals: int = DECIMALS) -> str:
    value = int(base_units)
    factor = 10**decimals
    whole, frac = divmod(abs(value), factor)
    frac_text = str(frac).rjust(decimals, "0").rstrip("0")
    sign = "-" if value < 0 else ""
    return f"{sign}{whole}{'.' + frac_text if frac_text else ''}"


def xlm_to_units(text: str | int | float, decimals: int = DECIMALS) -> int:
    """Parse an XLM decimal with a strict length bound; raises ValidationError (a ValueError)."""
    return amount_to_units(text, decimals=decimals)


class LiveRpcService:
    def __init__(
        self,
        rpc: SorobanRpcClient | None = None,
        *,
        ttl_seconds: float = 15.0,
        max_cache_entries: int = MAX_CACHE_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._rpc = rpc
        self.ttl_seconds = float(ttl_seconds)
        self.max_cache_entries = int(max_cache_entries)
        self._clock = clock
        self._lock = threading.Lock()
        self._forced_at: dict[str, float] = {}
        self._pending: dict[str, Future[dict[str, Any]]] = {}
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}

    @property
    def rpc(self) -> SorobanRpcClient:
        if self._rpc is None:
            self._rpc = SorobanRpcClient()
        return self._rpc

    def close(self) -> None:
        if self._rpc is not None:
            self._rpc.close()
            self._rpc = None

    def _cached(self, key: str, force: bool, fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        # A forced read starts a new generation. Ordinary readers share the
        # newest in-flight call, without holding the cache lock during RPC.
        with self._lock:
            if force:
                now = self._clock()
                # Coalesce rapid manual refreshes, including retries after RPC errors.
                if now - self._forced_at.get(key, float("-inf")) < 5:
                    force = False
                else:
                    if len(self._forced_at) >= max(1, self.max_cache_entries):
                        self._forced_at.pop(next(iter(self._forced_at)))
                    self._forced_at[key] = now
            hit = self._cache.get(key)
            if not force and hit and self._clock() - hit[0] < self.ttl_seconds:
                return hit[1]
            pending = self._pending.get(key)
            owner = force or pending is None
            if owner:
                self._cache.pop(key, None)
                pending = self._pending[key] = Future()
        assert pending is not None
        if not owner:
            return pending.result()

        try:
            payload = fn()
            with self._lock:
                if self._pending.get(key) is pending:
                    if (payload.get("ok") and not payload.get("degraded")
                            and self.max_cache_entries > 0 and self.ttl_seconds > 0):
                        now = self._clock()
                        if len(self._cache) >= self.max_cache_entries:
                            self._cache = {
                                k: entry for k, entry in self._cache.items() if now - entry[0] < self.ttl_seconds
                            }
                        if len(self._cache) >= self.max_cache_entries:
                            oldest = min(self._cache, key=lambda k: self._cache[k][0])
                            del self._cache[oldest]
                        self._cache[key] = (now, payload)
                    del self._pending[key]
        except BaseException as exc:
            with self._lock:
                if self._pending.get(key) is pending:
                    del self._pending[key]
            pending.set_exception(exc)
            raise
        pending.set_result(payload)
        return payload

    # -- evidence helpers -------------------------------------------------

    @staticmethod
    def _accounts_for(contract_id: str | None) -> dict[str, str]:
        evidence = evidence_for_contract(contract_id)
        if not evidence:
            return {}
        return dict(evidence.get("accounts") or {})

    @staticmethod
    def _label(accounts: dict[str, str], address: str) -> dict[str, str]:
        for role, addr in accounts.items():
            if addr == address:
                en, ko = ROLE_LABELS.get(role, (role, role))
                agent_id = AGENT_ROLE_TO_ID.get(role)
                merchant_id = MERCHANT_ROLE_TO_ID.get(role)
                return {
                    "role": role,
                    "id": agent_id or merchant_id or role,
                    "label": en,
                    "label_ko": ko,
                }
        return {
            "role": "unknown",
            "id": address,  # Display labels may be abbreviated. Lookup ids must round-trip.
            "label": address[:8] + "…" + address[-4:],
            "label_ko": address[:8] + "…" + address[-4:],
        }

    def resolve_agent(self, contract_id: str, agent: str) -> str | None:
        if not isinstance(agent, str) or len(agent) > MAX_ID_LOOKUP_CHARS:
            return None
        accounts = self._accounts_for(contract_id)
        if agent in AGENT_ID_TO_ROLE:
            return accounts.get(AGENT_ID_TO_ROLE[agent])
        if agent in accounts:
            return accounts[agent]
        if len(agent) == STRKEY_LENGTH and agent.startswith("G"):
            return agent if is_valid_account_id(agent) else None
        for addr in accounts.values():
            if addr == agent:
                return addr
        return None

    # -- endpoints --------------------------------------------------------

    def status(self, contract_id: str | None = None, *, force: bool = False) -> dict[str, Any]:
        cid = contract_id or default_live_contract()
        if not cid:
            return {"ok": False, "source": "soroban-rpc", "error": "no deployed contract in evidence", "deployments": list_deployments()}

        def fetch() -> dict[str, Any]:
            fetched_at = int(time.time())
            accounts = self._accounts_for(cid)
            try:
                config = self.rpc.get_config(cid)
                stats = self.rpc.get_stats(cid)
                balance = self.rpc.get_vault_balance(cid)
                agent_addrs = self.rpc.get_agents(cid)
                latest = self.rpc.latest_ledger()
                now = int(latest["close_time"] or fetched_at)
                day = now // DAY_SECONDS
                agents: list[dict[str, Any]] = []
                for addr in agent_addrs:
                    policy = self.rpc.get_policy(cid, addr)
                    daily = self.rpc.get_daily_spend(cid, addr)
                    if policy is None:
                        continue
                    spent_today = daily["spent"] if daily["day"] == day else 0
                    remaining = max(policy["daily_limit"] - spent_today, 0)
                    if not policy["active"]:
                        status = "revoked"
                    elif policy["expires_at"] != 0 and now > policy["expires_at"]:
                        status = "expired"
                    else:
                        status = "active"
                    info = self._label(accounts, addr)
                    agents.append(
                        {
                            "id": info["id"],
                            "role": info["role"],
                            "label": info["label"],
                            "label_ko": info["label_ko"],
                            "address": addr,
                            "status": status,
                            "policy": {
                                "active": policy["active"],
                                "per_tx_limit": str(policy["per_tx_limit"]),
                                "daily_limit": str(policy["daily_limit"]),
                                "allowed_merchants": policy["allowed_merchants"],
                                "expires_at": policy["expires_at"],
                            },
                            "merchant_labels": [
                                {
                                    "address": m,
                                    "id": self._label(accounts, m)["id"],
                                    "label": self._label(accounts, m)["label"],
                                    "label_ko": self._label(accounts, m)["label_ko"],
                                }
                                for m in policy["allowed_merchants"]
                            ],
                            "spent_today": str(spent_today),
                            "daily_remaining": str(remaining),
                            "day": day,
                        }
                    )
                return {
                    "ok": True,
                    "source": "soroban-rpc",
                    "rpc_url": RPC_URL if self.rpc.rpc_url == RPC_URL else "custom RPC",
                    "network": "stellar:testnet",
                    "contract_id": cid,
                    "fetched_at": fetched_at,
                    "latest_ledger": latest,
                    "now": now,
                    "day": day,
                    "owner": config["owner"],
                    "token": config["token"],
                    "paused": config["paused"],
                    "vault_balance": str(balance),
                    "stats": {k: str(v) for k, v in stats.items()},
                    "agents": agents,
                    "explorer_url": f"{EXPLORER_BASE}/contract/{cid}",
                }
            except (RpcError, ContractCallError):
                evidence = evidence_for_contract(cid)
                snapshot = state_view_from_evidence(evidence) if evidence else None
                return {
                    "ok": False,
                    "degraded": True,
                    "source": "soroban-rpc",
                    "contract_id": cid,
                    "error": "Vault state unavailable",
                    "fetched_at": fetched_at,
                    "fallback": "evidence-snapshot" if snapshot else None,
                    "snapshot": snapshot,
                    "recorded_at": evidence.get("generated_at") if evidence else None,
                    "explorer_url": f"{EXPLORER_BASE}/contract/{cid}",
                }

        return self._cached(f"status:{cid}", force, fetch)

    def events(
        self,
        contract_id: str | None = None,
        *,
        limit: int = 25,
        agent_address: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        cid = contract_id or default_live_contract()
        if not cid:
            return {"ok": False, "source": "soroban-rpc", "error": "no deployed contract in evidence", "events": []}

        def fetch() -> dict[str, Any]:
            fetched_at = int(time.time())
            accounts = self._accounts_for(cid)
            try:
                raw_events = self.rpc.get_contract_events(
                    cid, limit=limit, spend_only=True, spend_agent=agent_address,
                )
                events: list[dict[str, Any]] = []
                for ev in raw_events:
                    if ev.get("name") not in ("SpendApproved", "SpendDenied"):
                        continue
                    data = ev.get("data") or {}
                    agent_addr = str(ev.get("agent") or "")
                    if agent_address is not None and agent_addr != agent_address:
                        continue
                    merchant_addr = str(ev.get("merchant") or "")
                    agent_info = self._label(accounts, agent_addr)
                    merchant_info = self._label(accounts, merchant_addr)
                    approved = ev.get("name") == "SpendApproved"
                    amount = event_units(data.get("amount"))
                    events.append(
                        {
                            "event": ev.get("name"),
                            "approved": approved,
                            "reason": event_reason(approved, data.get("reason")),
                            "agent": agent_addr,
                            "agent_id": agent_info["id"],
                            "agent_label": agent_info["label"],
                            "agent_label_ko": agent_info["label_ko"],
                            "merchant": merchant_addr,
                            "merchant_id": merchant_info["id"],
                            "merchant_label": merchant_info["label"],
                            "merchant_label_ko": merchant_info["label_ko"],
                            "amount": amount,
                            "amount_xlm": format_units(amount) if amount is not None else None,
                            "spent_today": event_units(data.get("spent_today")),
                            "daily_remaining": event_units(data.get("daily_remaining")),
                            "ledger": ev.get("ledger"),
                            "timestamp": ev.get("ledger_close_at"),
                            "tx_hash": ev.get("tx_hash"),
                            "explorer_url": f"{EXPLORER_BASE}/tx/{ev.get('tx_hash')}" if ev.get("tx_hash") else None,
                        }
                    )
                    if len(events) >= limit:
                        break
                return {
                    "ok": True,
                    "source": "soroban-rpc",
                    "contract_id": cid,
                    "fetched_at": fetched_at,
                    "events": events,
                    "count": len(events),
                }
            except (RpcError, ContractCallError):
                evidence = evidence_for_contract(cid)
                fallback = decisions_from_evidence(evidence) if evidence else []
                if agent_address is not None:
                    fallback = [e for e in fallback if e["agent"] == agent_address]
                sliced = list(reversed(fallback))[:limit]
                return {
                    "ok": False,
                    "degraded": True,
                    "source": "evidence",
                    "contract_id": cid,
                    "error": "Events unavailable",
                    "fetched_at": fetched_at,
                    "events": sliced,
                    "count": len(sliced),
                    "recorded_at": evidence.get("generated_at") if evidence else None,
                }

        # The enclosing agent snapshot already caches its own event results.
        if agent_address is not None:
            return fetch()
        return self._cached(f"events:{cid}:{limit}", force, fetch)

    def agent(self, contract_id: str | None, agent: str, *, force: bool = False) -> dict[str, Any]:
        cid = contract_id or default_live_contract()
        if not cid:
            return {"ok": False, "error": "no deployed contract in evidence"}
        address = self.resolve_agent(cid, agent)
        if not address:
            return {"ok": False, "error": f"unknown agent: {agent}", "code": "unknown_agent"}

        def fetch() -> dict[str, Any]:
            fetched_at = int(time.time())
            accounts = self._accounts_for(cid)
            info = self._label(accounts, address)
            try:
                policy = self.rpc.get_policy(cid, address)
                daily = self.rpc.get_daily_spend(cid, address)
                latest = self.rpc.latest_ledger()
                now = int(latest["close_time"] or fetched_at)
                day = now // DAY_SECONDS
                if policy is None:
                    status = "unregistered"
                    spent_today = 0
                    remaining = 0
                else:
                    spent_today = daily["spent"] if daily["day"] == day else 0
                    remaining = max(policy["daily_limit"] - spent_today, 0)
                    if not policy["active"]:
                        status = "revoked"
                    elif policy["expires_at"] != 0 and now > policy["expires_at"]:
                        status = "expired"
                    else:
                        status = "active"
                events_payload = self.events(cid, limit=10, agent_address=address, force=force)
                return {
                    "ok": True,
                    "source": "soroban-rpc",
                    "contract_id": cid,
                    "fetched_at": fetched_at,
                    "agent": {
                        "id": info["id"],
                        "role": info["role"],
                        "label": info["label"],
                        "label_ko": info["label_ko"],
                        "address": address,
                        "status": status,
                        "policy": (
                            {
                                "active": policy["active"],
                                "per_tx_limit": str(policy["per_tx_limit"]),
                                "daily_limit": str(policy["daily_limit"]),
                                "allowed_merchants": policy["allowed_merchants"],
                                "expires_at": policy["expires_at"],
                            }
                            if policy
                            else None
                        ),
                        "spent_today": str(spent_today),
                        "daily_remaining": str(remaining),
                        "day": day,
                    },
                    "events": events_payload["events"],
                    "degraded": not events_payload["ok"],
                    "events_source": events_payload["source"],
                    "events_recorded_at": events_payload.get("recorded_at"),
                    "events_error": events_payload.get("error"),
                    "latest_ledger": latest,
                }
            except (RpcError, ContractCallError):
                return {"ok": False, "degraded": True, "source": "soroban-rpc", "contract_id": cid, "error": "Agent policy unavailable", "fetched_at": fetched_at}

        return self._cached(f"agent:{cid}:{address}", force, fetch)

    def preview(
        self,
        contract_id: str | None,
        agent: str,
        merchant: str,
        amount_xlm: str,
    ) -> dict[str, Any]:
        cid = contract_id or default_live_contract()
        if not cid:
            return {"ok": False, "error": "no deployed contract in evidence"}
        accounts = self._accounts_for(cid)
        agent_address = self.resolve_agent(cid, agent)
        if not agent_address:
            return {"ok": False, "error": f"unknown agent: {agent}", "code": "unknown_agent"}
        merchant_address = None
        if len(merchant) > MAX_ID_LOOKUP_CHARS:
            return {"ok": False, "error": "merchant must be an address or a short identifier", "code": "invalid_merchant"}
        if len(merchant) == STRKEY_LENGTH and merchant.startswith("G"):
            merchant_address = merchant if is_valid_account_id(merchant) else None
        else:
            role = MERCHANT_ID_TO_ROLE.get(merchant)
            merchant_address = accounts.get(role) if role else None
        if not merchant_address:
            return {"ok": False, "error": f"unknown merchant: {merchant}", "code": "unknown_merchant"}
        try:
            amount = xlm_to_units(amount_xlm)
        except ValueError as exc:
            return {"ok": False, "error": str(exc), "code": "invalid_amount"}
        if amount <= 0:
            return {"ok": False, "error": "amount must be greater than zero", "code": "invalid_amount"}
        try:
            receipt = self.rpc.preview_spend(cid, agent_address, merchant_address, amount)
        except (RpcError, ContractCallError):
            return {"ok": False, "error": "Spending preview unavailable", "source": "soroban-rpc", "contract_id": cid}
        return {
            "ok": True,
            "source": "soroban-rpc",
            "authority": "on-chain preview_spend (simulationTransaction, no state change)",
            "contract_id": cid,
            "agent": agent_address,
            "merchant": merchant_address,
            "amount": str(amount),
            "amount_xlm": format_units(amount),
            "receipt": {
                **receipt,
                "spent_today_stroops": str(receipt["spent_today"]),
                "daily_remaining_stroops": str(receipt["daily_remaining"]),
            },
            "deny_reasons": list(DENY_REASONS),
        }
