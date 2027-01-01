"""Console service for the single-use capability lifecycle and proof panel.

This is an in-memory, deterministic demo driver over
:mod:`sorofence_core.capability` (the executable mirror of the Soroban
``spend_with_capability`` entrypoint). It seeds a small set of capabilities in
every lifecycle state — active, consumed (with a blocked replay), swap-blocked
(with the exact ``intent_hash`` diff), revoked and expired — so the console can
show the nullifier state and the intent-swap proof without a chain or signing.

Nothing here signs, submits or moves real funds.
"""

from __future__ import annotations

import hashlib
import threading
from collections import Counter
from dataclasses import replace
from typing import Any

from stellar_sdk import StrKey

from sorofence_core.capability import Capability, CapabilityError, InMemoryCapabilityLedger
from sorofence_core.intent import Intent, intent_diff, intent_for_x402, is_intent_hash
from sorofence_core.policy import DAY_SECONDS, Policy
from x402_demo.protocol import XLM_SAC
from x402_demo.validation import ValidationError, amount_to_units, validate_lookup_key

DECIMALS = 7
UNIT = 10**DECIMALS
BASE_LEDGER = 6_385_229
BASE_NOW = 1_797_946_000
VAULT_BALANCE = 200 * UNIT


class CapabilityConsoleError(Exception):
    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


def _account(label: str) -> str:
    return StrKey.encode_ed25519_public_key(hashlib.sha256(f"sorofence-console:{label}".encode()).digest())


def _format_units(value: int) -> str:
    whole, frac = divmod(abs(int(value)), UNIT)
    frac_text = str(frac).rjust(DECIMALS, "0").rstrip("0")
    return f"{'-' if value < 0 else ''}{whole}{'.' + frac_text if frac_text else ''}"


def _parse_xlm(text: Any, field: str) -> int:
    if not isinstance(text, str):
        raise CapabilityConsoleError(422, "invalid_amount", f"{field} must be a decimal string")
    try:
        units = amount_to_units(text, field=field, decimals=DECIMALS)
    except ValidationError as exc:
        raise CapabilityConsoleError(422, exc.code, exc.detail) from exc
    if units > 10**18:
        raise CapabilityConsoleError(422, "invalid_amount", f"{field} is too large")
    return units


def _lookup(text: Any, field: str) -> str:
    if not isinstance(text, str):
        raise CapabilityConsoleError(400, "invalid_lookup_key", f"{field} must be a string")
    try:
        return validate_lookup_key(text, field=field)
    except ValidationError as exc:
        raise CapabilityConsoleError(400, exc.code, exc.detail) from exc


MAX_CAPABILITIES = 256
MAX_PROOFS = 512
MAX_AUDIT_ENTRIES = 2048


class CapabilityConsole:
    """Thread-safe in-memory capability lifecycle service for the console UI."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.accounts = {
            "owner": _account("owner"),
            "agent-research": _account("agent-research"),
            "agent-data": _account("agent-data"),
            "agent-outreach": _account("agent-outreach"),
            "merchant-data-api": _account("merchant-data-api"),
            "merchant-compute": _account("merchant-compute"),
            "merchant-email-api": _account("merchant-email-api"),
            "merchant-unlisted": _account("merchant-unlisted"),
        }
        self._address_to_id = {address: key for key, address in self.accounts.items()}
        self.ledger: InMemoryCapabilityLedger = InMemoryCapabilityLedger(token=XLM_SAC)
        self.intents: dict[str, Intent] = {}
        self.labels: dict[str, str] = {}
        self.proofs: list[dict[str, Any]] = []
        self._counter = 0
        self._proof_seq = 0
        self.reset()

    # -- helpers ------------------------------------------------------------

    def _capacity(self, *, mint=False, redeem=False):
        # Reject before mutation. Never evict an authorization or truncate its audit trail.
        if ((mint and len(self.intents) >= MAX_CAPABILITIES)
                or (redeem and len(self.proofs) >= MAX_PROOFS)
                or len(self.ledger.audit_chain_entries) + 8 > MAX_AUDIT_ENTRIES):
            raise CapabilityConsoleError(409, "demo_capacity", "Reset the demo before adding more records")

    def _id_for(self, address: str) -> str:
        return self._address_to_id.get(address, address)

    def _cap_id(self, label: str) -> str:
        return hashlib.sha256(f"sorofence-console:cap:{label}".encode()).hexdigest()

    def _require_unused_order(self, task_id: str) -> None:
        for cap_id, intent in self.intents.items():
            if intent.task_id == task_id:
                raise CapabilityConsoleError(
                    409, "order_already_issued", f"Task {task_id} already has approval {cap_id}. Inspect it."
                )

    def _new_cap_id(self, resource: str, task_id: str) -> str:
        self._counter += 1
        return hashlib.sha256(
            f"sorofence-console:mint:{self._counter}:{resource}:{task_id}:{self.ledger.current_ledger()}".encode()
        ).hexdigest()

    def _record(self, cap_id: str, counts=None) -> dict[str, Any]:
        capability = self.ledger.get_capability(cap_id)
        if capability is None:
            raise CapabilityConsoleError(404, "capability_not_found", f"no capability registered under {cap_id}")
        nullifier = self.ledger.get_nullifier(cap_id)
        intent = self.intents.get(cap_id)
        delegation = self.ledger.get_delegation_meta(cap_id)
        canary = self.ledger.get_canary_meta(cap_id)
        return {
            "cap_id": cap_id,
            "label": self.labels.get(cap_id, ""),
            "status": self.ledger.capability_status(cap_id),
            "agent_id": self._id_for(capability.agent),
            "agent": capability.agent,
            "merchant_id": self._id_for(capability.merchant),
            "merchant": capability.merchant,
            "token": capability.token,
            "max_amount": str(capability.max_amount),
            "max_amount_xlm": _format_units(capability.max_amount),
            "expiry_ledger": capability.expiry_ledger,
            "active": capability.active,
            "intent_hash": capability.intent_hash,
            "intent": intent.to_dict() if intent is not None else None,
            "canonical_intent_json": intent.canonical_json() if intent is not None else None,
            "nullifier": nullifier.to_dict() if nullifier is not None else None,
            "nullifier_consumed": nullifier is not None,
            "delegation": (
                {
                    **delegation.to_dict(),
                    "delegated_amount_xlm": _format_units(delegation.delegated_amount),
                }
                if delegation is not None
                else None
            ),
            "canary": canary.to_dict() if canary is not None else None,
            "proof_count": counts[cap_id] if counts is not None else sum(1 for p in self.proofs if p["cap_id"] == cap_id),
        }

    def _seed_mint(
        self,
        label: str,
        *,
        agent_id: str,
        merchant_id: str,
        resource: str,
        amount: int,
        expiry_offset: int,
        task_id: str,
    ) -> tuple[str, Intent]:
        cap_id = self._cap_id(label)
        intent = intent_for_x402(
            resource_id=resource,
            merchant=self.accounts[merchant_id],
            amount_base_units=amount,
            task_id=task_id,
        )
        capability = Capability(
            cap_id=cap_id,
            agent=self.accounts[agent_id],
            merchant=self.accounts[merchant_id],
            token=self.ledger.token,
            max_amount=amount,
            expiry_ledger=self.ledger.current_ledger() + expiry_offset,
            intent_hash=intent.commitment_hex(),
        )
        self.ledger.register_capability(capability)
        self.intents[cap_id] = intent
        self.labels[cap_id] = label
        return cap_id, intent

    def _spend(self, cap_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = payload or {}
        capability = self.ledger.get_capability(cap_id)
        if capability is None:
            raise CapabilityConsoleError(404, "capability_not_found", f"no capability registered under {cap_id}")
        base_intent = self.intents.get(cap_id)

        agent_override = payload.get("agent_id")
        merchant_override = payload.get("merchant_id")
        if agent_override is not None and (agent_override not in self.accounts or not agent_override.startswith("agent-")):
            raise CapabilityConsoleError(400, "unknown_agent", f"unknown agent_id {agent_override!r}")
        if merchant_override is not None and (merchant_override not in self.accounts or not merchant_override.startswith("merchant-")):
            raise CapabilityConsoleError(400, "unknown_merchant", f"unknown merchant_id {merchant_override!r}")
        agent = self.accounts[agent_override] if agent_override is not None else capability.agent
        merchant = self.accounts[merchant_override] if merchant_override is not None else capability.merchant

        amount_text = payload.get("amount_xlm")
        amount = capability.max_amount if amount_text in (None, "") else _parse_xlm(amount_text, "amount_xlm")
        if amount <= 0:
            raise CapabilityConsoleError(422, "invalid_amount", "amount_xlm must be greater than zero")

        attempt_intent: Intent | None = None
        diff: dict[str, Any] | None = None
        has_swap = payload.get("attempt_resource") not in (None, "") or payload.get("attempt_max_unit_price_xlm") not in (None, "")
        if has_swap and base_intent is not None:
            updates: dict[str, Any] = {}
            if payload.get("attempt_resource") not in (None, ""):
                updates["resource"] = _lookup(payload["attempt_resource"], "attempt_resource")
            if payload.get("attempt_max_unit_price_xlm") not in (None, ""):
                updates["max_unit_price"] = _parse_xlm(payload["attempt_max_unit_price_xlm"], "attempt_max_unit_price_xlm")
            attempt_intent = replace(base_intent, **updates)
            diff = intent_diff(base_intent, attempt_intent)
            attempt_hash = attempt_intent.commitment_hex()
        elif payload.get("intent_hash") not in (None, ""):
            attempt_hash = str(payload["intent_hash"]).lower()
            if not is_intent_hash(attempt_hash):
                raise CapabilityConsoleError(422, "invalid_intent_hash", "intent_hash must be a 64-character hex string")
        else:
            attempt_hash = capability.intent_hash

        decision = self.ledger.spend_with_capability(
            agent=agent,
            merchant=merchant,
            amount=amount,
            cap_id=cap_id,
            intent_hash=attempt_hash,
        )
        if decision.error is not None:
            raise CapabilityConsoleError(422, "invalid_amount", decision.error)
        self._proof_seq += 1
        proof = {
            "seq": self._proof_seq,
            "cap_id": cap_id,
            "label": self.labels.get(cap_id, ""),
            "agent_id": self._id_for(agent),
            "agent": agent,
            "merchant_id": self._id_for(merchant),
            "merchant": merchant,
            "amount": str(amount),
            "amount_xlm": _format_units(amount),
            "authorized_intent_hash": capability.intent_hash,
            "attempted_intent_hash": attempt_hash,
            "intent_matches": attempt_hash == capability.intent_hash,
            "intent_diff": diff,
            "attempted_intent": attempt_intent.to_dict() if attempt_intent is not None else None,
            "approved": decision.approved,
            "reason": decision.reason,
            "spent_today": str(decision.spent_today),
            "daily_remaining": str(decision.daily_remaining),
            "day": decision.day,
            "ledger": self.ledger.current_ledger(),
            "timestamp": self.ledger.current_time(),
            "nullifier_after": self.ledger.is_nullifier_consumed(cap_id),
            "status_after": self.ledger.capability_status(cap_id),
        }
        self.proofs.append(proof)
        return proof

    # -- lifecycle ----------------------------------------------------------

    def reset(self) -> dict[str, Any]:
        with self.lock:
            ledger = InMemoryCapabilityLedger(
                token=XLM_SAC,
                ledger=BASE_LEDGER,
                now=BASE_NOW,
                vault_balance=VAULT_BALANCE,
            )
            ledger.set_policy(
                self.accounts["agent-research"],
                Policy(
                    active=True,
                    per_tx_limit=5 * UNIT,
                    daily_limit=10 * UNIT,
                    allowed_merchants=(self.accounts["merchant-data-api"], self.accounts["merchant-compute"]),
                    expires_at=0,
                ),
            )
            ledger.set_policy(
                self.accounts["agent-outreach"],
                Policy(
                    active=True,
                    per_tx_limit=2 * UNIT,
                    daily_limit=4 * UNIT,
                    allowed_merchants=(self.accounts["merchant-email-api"],),
                    expires_at=0,
                ),
            )
            # Local-only worker for the default market-intel delegation.
            ledger.set_policy(
                self.accounts["agent-data"],
                Policy(
                    active=True,
                    per_tx_limit=UNIT,
                    daily_limit=2 * UNIT,
                    allowed_merchants=(self.accounts["merchant-data-api"],),
                    expires_at=0,
                ),
            )
            self.ledger = ledger
            self.intents = {}
            self.labels = {}
            self.proofs = []
            self._audit_snapshot = None
            self._counter = 0
            self._proof_seq = 0

            # 1. active capability (never redeemed)
            self._seed_mint(
                "active",
                agent_id="agent-research",
                merchant_id="merchant-data-api",
                resource="market-intel",
                amount=15_000_000,
                expiry_offset=120,
                task_id="task-active-001",
            )
            # 2. consumed capability: one approved spend, then a blocked replay
            consumed_id, _ = self._seed_mint(
                "consumed",
                agent_id="agent-research",
                merchant_id="merchant-data-api",
                resource="pulse-query",
                amount=5_000_000,
                expiry_offset=120,
                task_id="task-consumed-002",
            )
            self._spend(consumed_id, {"amount_xlm": "0.5"})
            self._spend(consumed_id, {"amount_xlm": "0.5"})
            # 3. swap-blocked: same merchant + under cap, but resource/price swapped
            swap_id, _ = self._seed_mint(
                "swap-blocked",
                agent_id="agent-research",
                merchant_id="merchant-compute",
                resource="threat-feed",
                amount=30_000_000,
                expiry_offset=120,
                task_id="task-swap-003",
            )
            self._spend(
                swap_id,
                {
                    "amount_xlm": "3",
                    "attempt_resource": "premium-dataset",
                    "attempt_max_unit_price_xlm": "5",
                },
            )
            # 4. revoked capability
            revoked_id, _ = self._seed_mint(
                "revoked",
                agent_id="agent-research",
                merchant_id="merchant-data-api",
                resource="bulk-archive",
                amount=40_000_000,
                expiry_offset=120,
                task_id="task-revoked-004",
            )
            ledger.revoke_capability(revoked_id)
            self._spend(revoked_id, {"amount_xlm": "1"})
            # 5. expired capability: minted with a short expiry, clock advanced below
            self._seed_mint(
                "expired",
                agent_id="agent-research",
                merchant_id="merchant-data-api",
                resource="pulse-query",
                amount=5_000_000,
                expiry_offset=10,
                task_id="task-expired-005",
            )
            ledger.set_clock(ledger=BASE_LEDGER + 100, now=BASE_NOW + 500)
            expired_id = self._cap_id("expired")
            self._spend(expired_id, {"amount_xlm": "0.5"})
            return self.state_locked()

    def state(self) -> dict[str, Any]:
        with self.lock:
            return self.state_locked()

    def mint(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self._capacity(mint=True)
            agent_id = str(payload.get("agent_id") or "agent-research")
            merchant_id = str(payload.get("merchant_id") or "merchant-data-api")
            if (agent_id not in self.accounts or not agent_id.startswith("agent-")):
                raise CapabilityConsoleError(400, "unknown_agent", f"unknown agent_id {agent_id!r}")
            if (merchant_id not in self.accounts or not merchant_id.startswith("merchant-")):
                raise CapabilityConsoleError(400, "unknown_merchant", f"unknown merchant_id {merchant_id!r}")
            resource = _lookup(payload.get("resource") or "market-intel", "resource")
            task_id = _lookup(payload.get("task_id") or "task-console-001", "task_id")
            amount = _parse_xlm(str(payload.get("max_amount_xlm") or "1.5"), "max_amount_xlm")
            if amount <= 0:
                raise CapabilityConsoleError(422, "invalid_amount", "max_amount_xlm must be greater than zero")
            expiry_offset = payload.get("expiry_offset_ledgers", 120)
            if isinstance(expiry_offset, bool) or not isinstance(expiry_offset, int) or not (1 <= expiry_offset <= 17_280):
                raise CapabilityConsoleError(422, "invalid_expiry", "expiry_offset_ledgers must be an integer between 1 and 17280")
            label = str(payload.get("label") or "manual")[:32]
            self._require_unused_order(task_id)
            cap_id = self._new_cap_id(resource, task_id)
            intent = intent_for_x402(
                resource_id=resource,
                merchant=self.accounts[merchant_id],
                amount_base_units=amount,
                task_id=task_id,
            )
            capability = Capability(
                cap_id=cap_id,
                agent=self.accounts[agent_id],
                merchant=self.accounts[merchant_id],
                token=self.ledger.token,
                max_amount=amount,
                expiry_ledger=self.ledger.current_ledger() + expiry_offset,
                intent_hash=intent.commitment_hex(),
            )
            try:
                self.ledger.register_capability(capability)
            except CapabilityError as exc:
                raise CapabilityConsoleError(409, "capability_exists", exc.detail) from exc
            self.intents[cap_id] = intent
            self.labels[cap_id] = label
            return {"ok": True, "result": self._record(cap_id), "state": self.state_locked()}

    def revoke(self, cap_id: str) -> dict[str, Any]:
        with self.lock:
            self._capacity()
            if not is_intent_hash(str(cap_id or "")):
                raise CapabilityConsoleError(400, "invalid_cap_id", "cap_id must be a 64-character hex string")
            cap_id = cap_id.lower()
            try:
                self.ledger.revoke_capability(cap_id)
            except CapabilityError as exc:
                raise CapabilityConsoleError(404, "capability_not_found", exc.detail) from exc
            return {"ok": True, "result": self._record(cap_id), "state": self.state_locked()}

    def redeem(self, cap_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self._capacity(redeem=True)
            if not is_intent_hash(str(cap_id or "")):
                raise CapabilityConsoleError(400, "invalid_cap_id", "cap_id must be a 64-character hex string")
            cap_id = cap_id.lower()
            proof = self._spend(cap_id, payload)
            return {
                "ok": True,
                "result": {**proof, "capability": self._record(cap_id)},
                "state": self.state_locked(),
            }

    def enable_delegation(self, cap_id: str, max_depth: int) -> dict[str, Any]:
        with self.lock:
            self._capacity()
            if not is_intent_hash(str(cap_id or "")):
                raise CapabilityConsoleError(400, "invalid_cap_id", "cap_id must be a 64-character hex string")
            cap_id = cap_id.lower()
            try:
                meta = self.ledger.enable_delegation(cap_id, max_depth)
            except CapabilityError as exc:
                status = 404 if exc.code == "CapabilityNotFound" else 422
                raise CapabilityConsoleError(status, exc.code.lower(), exc.detail) from exc
            return {
                "ok": True,
                "result": {**meta.to_dict(), "capability": self._record(cap_id)},
                "state": self.state_locked(),
            }

    def delegate(self, parent_cap_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self._capacity(mint=True)
            if not is_intent_hash(str(parent_cap_id or "")):
                raise CapabilityConsoleError(400, "invalid_cap_id", "cap_id must be a 64-character hex string")
            parent_cap_id = parent_cap_id.lower()
            parent = self.ledger.get_capability(parent_cap_id)
            if parent is None:
                raise CapabilityConsoleError(404, "capability_not_found", f"no capability registered under {parent_cap_id}")
            sub_agent_id = str(payload.get("sub_agent_id") or "agent-data")
            if (sub_agent_id not in self.accounts or not sub_agent_id.startswith("agent-")):
                raise CapabilityConsoleError(400, "unknown_agent", f"unknown sub_agent_id {sub_agent_id!r}")
            amount = _parse_xlm(str(payload.get("child_max_amount_xlm") or "0.5"), "child_max_amount_xlm")
            resource = _lookup(payload.get("resource") or "market-intel", "resource")
            task_id = _lookup(payload.get("task_id") or "task-sub-001", "task_id")
            expiry_offset = payload.get("child_expiry_offset_ledgers")
            if expiry_offset is not None:
                if isinstance(expiry_offset, bool) or not isinstance(expiry_offset, int) or expiry_offset < 1:
                    raise CapabilityConsoleError(422, "invalid_expiry", "child_expiry_offset_ledgers must be >= 1")
                child_expiry = self.ledger.current_ledger() + expiry_offset
            else:
                child_expiry = parent.expiry_ledger
            self._require_unused_order(task_id)
            child_cap_id = self._new_cap_id(f"sub-{resource}", task_id)
            child_intent = intent_for_x402(
                resource_id=resource,
                merchant=parent.merchant,
                amount_base_units=amount,
                task_id=task_id,
            )
            try:
                self.ledger.delegate_capability(
                    parent_cap_id=parent_cap_id,
                    child_cap_id=child_cap_id,
                    sub_agent=self.accounts[sub_agent_id],
                    child_max_amount=amount,
                    child_expiry_ledger=child_expiry,
                    child_intent_hash=child_intent.commitment_hex(),
                )
            except CapabilityError as exc:
                status = 404 if exc.code == "CapabilityNotFound" else 422
                raise CapabilityConsoleError(status, exc.code.lower(), exc.detail) from exc
            self.intents[child_cap_id] = child_intent
            self.labels[child_cap_id] = str(payload.get("label") or f"sub:{sub_agent_id}")[:32]
            return {
                "ok": True,
                "result": {
                    "child": self._record(child_cap_id),
                    "parent": self._record(parent_cap_id),
                },
                "state": self.state_locked(),
            }

    def configure_circuit_breaker(self, agent_id: str, max_consecutive_denials: int) -> dict[str, Any]:
        with self.lock:
            self._capacity()
            if (agent_id not in self.accounts or not agent_id.startswith("agent-")):
                raise CapabilityConsoleError(400, "unknown_agent", f"unknown agent_id {agent_id!r}")
            try:
                cb = self.ledger.configure_circuit_breaker(
                    self.accounts[agent_id], max_consecutive_denials, owner=self.accounts["owner"]
                )
            except CapabilityError as exc:
                raise CapabilityConsoleError(404, exc.code.lower(), exc.detail) from exc
            return {
                "ok": True,
                "result": {"agent_id": agent_id, **cb.to_dict()},
                "state": self.state_locked(),
            }

    def clear_quarantine(self, agent_id: str) -> dict[str, Any]:
        with self.lock:
            self._capacity()
            if (agent_id not in self.accounts or not agent_id.startswith("agent-")):
                raise CapabilityConsoleError(400, "unknown_agent", f"unknown agent_id {agent_id!r}")
            try:
                cb = self.ledger.clear_quarantine(self.accounts[agent_id], owner=self.accounts["owner"])
            except CapabilityError as exc:
                raise CapabilityConsoleError(404, exc.code.lower(), exc.detail) from exc
            return {
                "ok": True,
                "result": {"agent_id": agent_id, **cb.to_dict()},
                "state": self.state_locked(),
            }

    def register_canary(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self._capacity(mint=True)
            agent_id = str(payload.get("agent_id") or "agent-research")
            merchant_id = str(payload.get("merchant_id") or "merchant-data-api")
            if (agent_id not in self.accounts or not agent_id.startswith("agent-")):
                raise CapabilityConsoleError(400, "unknown_agent", f"unknown agent_id {agent_id!r}")
            if (merchant_id not in self.accounts or not merchant_id.startswith("merchant-")):
                raise CapabilityConsoleError(400, "unknown_merchant", f"unknown merchant_id {merchant_id!r}")
            amount = _parse_xlm(str(payload.get("max_amount_xlm") or "1.0"), "max_amount_xlm")
            resource = _lookup(payload.get("resource") or "admin-debug-export", "resource")
            task_id = _lookup(payload.get("task_id") or "canary-decoy", "task_id")
            cap_id = self._new_cap_id(f"canary-{resource}", task_id)
            intent = intent_for_x402(
                resource_id=resource,
                merchant=self.accounts[merchant_id],
                amount_base_units=amount,
                task_id=task_id,
            )
            raw_offset = payload.get("expiry_offset_ledgers", 200)
            if isinstance(raw_offset, bool) or not isinstance(raw_offset, int) or not (1 <= raw_offset <= 17_280):
                raise CapabilityConsoleError(400, "invalid_expiry", "expiry_offset_ledgers must be an integer in [1, 17280]")
            capability = Capability(
                cap_id=cap_id,
                agent=self.accounts[agent_id],
                merchant=self.accounts[merchant_id],
                token=self.ledger.token,
                max_amount=amount,
                expiry_ledger=self.ledger.current_ledger() + raw_offset,
                intent_hash=intent.commitment_hex(),
            )
            try:
                self.ledger.register_canary_capability(capability)
            except CapabilityError as exc:
                raise CapabilityConsoleError(422, exc.code.lower(), exc.detail) from exc
            self.intents[cap_id] = intent
            self.labels[cap_id] = str(payload.get("label") or "canary-trap")[:32]
            return {"ok": True, "result": self._record(cap_id), "state": self.state_locked()}

    def verify_audit_chain_with_tamper_demo(self) -> dict[str, Any]:
        from sorofence_core.capability import verify_audit_chain

        with self.lock:
            head = self.ledger.get_audit_chain()
            entries = list(self.ledger.audit_chain_entries)
            authentic = self.ledger.verify_audit_chain()
            tamper_omit = (
                verify_audit_chain(entries[1:], expected_head=head.head, expected_seq=head.seq)
                if entries
                else {"ok": True, "note": "no entries yet"}
            )
            return {
                "ok": True,
                "head": head.to_dict(),
                "entries_count": len(entries),
                "authentic": authentic,
                "tamper_omit_first": tamper_omit,
            }

    def state_locked(self) -> dict[str, Any]:
        """State snapshot assuming ``self.lock`` is already held."""
        ledger = self.ledger
        counts = Counter(p["cap_id"] for p in self.proofs)
        records = [self._record(cap_id, counts) for cap_id in self.intents]
        head = ledger.get_audit_chain()
        entries = ledger.audit_chain_entries
        if self._audit_snapshot != (head, entries):
            self._verification = ledger.verify_audit_chain()
            self._audit_snapshot = (head, [entry.copy() for entry in entries])
        stats = {
            "total": len(records),
            "active": sum(1 for r in records if r["status"] == "active"),
            "consumed": sum(1 for r in records if r["status"] == "consumed"),
            "expired": sum(1 for r in records if r["status"] == "expired"),
            "revoked": sum(1 for r in records if r["status"] == "revoked"),
            "blocked_attempts": sum(1 for p in self.proofs if not p["approved"]),
            "approved_spends": sum(1 for p in self.proofs if p["approved"]),
        }
        circuit_breakers = {
            agent_id: ledger.get_circuit_breaker(self.accounts[agent_id]).to_dict()
            for agent_id in self.accounts if agent_id.startswith("agent-")
        }
        return {
            "available": True,
            "model": "in-memory deterministic mirror of spend_with_capability, canary trap, O(1) audit hash-chain, A2A delegation & circuit breaker",
            "token": ledger.token,
            "ledger": ledger.current_ledger(),
            "now": ledger.current_time(),
            "day": ledger.current_time() // DAY_SECONDS,
            "vault_balance": str(ledger.vault_balance()),
            "vault_balance_xlm": _format_units(ledger.vault_balance()),
            "paid_out": {self._id_for(k): {"amount": str(v), "amount_xlm": _format_units(v)} for k, v in ledger.paid_out.items()},
            "accounts": dict(self.accounts),
            "stats": stats,
            "capabilities": records,
            "circuit_breakers": circuit_breakers,
            "allowed_merchants": {
                agent: [self._id_for(address) for address in policy.allowed_merchants]
                for agent in circuit_breakers
                if (policy := ledger.get_policy(self.accounts[agent])) is not None
            },
            "audit_chain": {
                "head": ledger.get_audit_chain().to_dict(),
                "entries": [entry.copy() for entry in entries],
                "verification": self._verification.copy(),
            },
            "proofs": list(reversed(self.proofs)),
            "deny_trail": list(ledger.deny_trail),
            "spend_trail": list(ledger.spend_trail),
            "delegation_trail": list(ledger.delegation_trail),
            "quarantine_trail": list(ledger.quarantine_trail),
        }
