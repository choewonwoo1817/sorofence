"""Single-use capability + nonce nullifier + intent commitment state machine.

This module is the executable reference semantics of the runtime enforcement
layer. It mirrors the base capability rules in
``contracts/orbitguard-policy/src/policy.rs``. The deployed entrypoint in
``settlement.rs`` also consults configured Merkle roots and the external
registry. The in-memory adapter does not load those optional services.

* ``Capability`` — owner-registered, single-use, intent-bound authorization for
  one agent to pay one merchant up to ``max_amount`` before ``expiry_ledger``.
* Nonce nullifier — consuming a capability writes ``ConsumedNullifier(cap_id)``
  to persistent storage; a second redemption returns ``CapabilityReplayed``.
* Intent commitment — ``intent_hash`` must equal the registered commitment
  (see :mod:`sorofence_core.intent`), otherwise ``IntentMismatch``.
* Base policy — the capability never widens the vault policy: the allowlist,
  per-transaction limit, daily limit and vault balance are still enforced.

For the exact order of checks, see evaluate_capability_rules below.
Expiry is inclusive. An invalid amount returns an error before policy checks.

Denials are returned as a normal decision (never a silent revert) and recorded
in the adapter's deny trail so they stay auditable. The shared parity vectors
in ``shared/capability_parity_vectors.json`` hold this module and the Rust
contract to identical outcomes (run by ``tests/python/test_framework_core.py``
and, in CI, ``contracts/orbitguard-policy/src/test.rs``).
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from sorofence_core.resources import DATA_ROOT

from .intent import is_intent_hash
from .merkle import address_to_xdr_bytes
from .policy import DAY_SECONDS, I128_MAX, I128_MIN, Decision, Policy, _integer, remaining_of, valid_spend_amount

ROOT = DATA_ROOT
CAPABILITY_PARITY_VECTORS_PATH = ROOT / "shared" / "capability_parity_vectors.json"

# A capability spend returns the same receipt shape as the base policy.
CapabilityDecision = Decision

# Deny reasons in the same order as the Rust DenyReason enum (codes 0..25).
CAPABILITY_DENY_REASONS = (
    "None",  # 0
    "VaultPaused",  # 1
    "AgentNotRegistered",  # 2
    "AgentRevoked",  # 3
    "PolicyExpired",  # 4
    "MerchantNotAllowed",  # 5
    "AmountExceedsPerTx",  # 6
    "AmountExceedsDailyLimit",  # 7
    "VaultInsufficient",  # 8
    "CapabilityNotFound",  # 9
    "CapabilityRevoked",  # 10
    "CapabilityExpired",  # 11
    "CapabilityReplayed",  # 12
    "IntentMismatch",  # 13
    "CapabilityAgentMismatch",  # 14
    "CapabilityMerchantMismatch",  # 15
    "CapabilityTokenMismatch",  # 16
    "CapabilityAmountExceeds",  # 17
    "AgentQuarantined",  # 18
    "CapabilityParentRevoked",  # 19
    "CanaryTriggered",  # 20
    "MerkleProofInvalid",  # 21
    "CosignerRequired",  # 22
    "CosignerExpired",  # 23
    "CosignerReplayed",  # 24
    "ImmuneBlocked",  # 25
)
REASON_CODES = {reason: code for code, reason in enumerate(CAPABILITY_DENY_REASONS)}

MAX_DELEGATION_DEPTH = 3

# Audit hash-chain event kinds (must match contracts/orbitguard-policy/src/lib.rs).
AUDIT_KIND_SPEND_APPROVED = 1
AUDIT_KIND_SPEND_DENIED = 2
AUDIT_KIND_CANARY_TRIGGERED = 3
AUDIT_KIND_AUTO_QUARANTINED = 4
AUDIT_KIND_QUARANTINE_CLEARED = 5
AUDIT_KIND_CAPABILITY_DELEGATED = 6
AUDIT_KIND_GUARDIAN_ACTION = 7
ZERO_HASH_HEX = "0" * 64


class CapabilityError(Exception):
    """Typed capability error, mirroring the Rust ``Error`` enum names."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code = code
        self.detail = detail or code


@dataclass(frozen=True)
class Capability:
    """Owner-registered, single-use, intent-bound authorization."""

    cap_id: str
    agent: str
    merchant: str
    token: str
    max_amount: int
    expiry_ledger: int
    intent_hash: str
    active: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Capability:
        active = data.get("active", True)
        if type(active) is not bool:
            raise ValueError("active must be a boolean")
        for key in ("cap_id", "agent", "merchant", "token", "intent_hash"):
            if not isinstance(data[key], str):
                raise ValueError(f"{key} must be a string")
        return cls(
            cap_id=data["cap_id"],
            agent=data["agent"],
            merchant=data["merchant"],
            token=data["token"],
            max_amount=_integer(data["max_amount"], "max_amount"),
            expiry_ledger=_integer(data["expiry_ledger"], "expiry_ledger"),
            intent_hash=data["intent_hash"].lower(),
            active=active,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "cap_id": self.cap_id,
            "agent": self.agent,
            "merchant": self.merchant,
            "token": self.token,
            "max_amount": str(self.max_amount),
            "expiry_ledger": self.expiry_ledger,
            "intent_hash": self.intent_hash,
            "active": self.active,
        }

    def validate(self, *, ledger: int, vault_token: str) -> str | None:
        """Validate at registration time; returns a Rust Error name or None."""
        if type(self.active) is not bool or not isinstance(self.cap_id, str) or len(self.cap_id) > 128:
            return "InvalidCapability"
        if not all(isinstance(v, str) and v.strip() for v in (self.cap_id, self.agent, self.merchant, self.token)):
            return "InvalidCapability"
        if not valid_spend_amount(self.max_amount):
            return "InvalidCapability"
        if type(self.expiry_ledger) is not int or not ledger < self.expiry_ledger < 2**32:
            return "InvalidCapability"
        if self.token != vault_token:
            return "InvalidCapability"
        if not is_intent_hash(self.intent_hash):
            return "InvalidCapability"
        return None


@dataclass(frozen=True)
class ConsumedNullifier:
    cap_id: str
    consumed_ledger: int
    consumed_at: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "cap_id": self.cap_id,
            "consumed_ledger": self.consumed_ledger,
            "consumed_at": self.consumed_at,
        }


@dataclass(frozen=True)
class CircuitBreakerState:
    """Autonomous on-chain circuit breaker state for one agent."""

    max_consecutive_denials: int = 0
    consecutive_denials: int = 0
    total_denials: int = 0
    quarantined: bool = False
    quarantined_at: int = 0
    last_deny_reason: str = "None"

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_consecutive_denials": self.max_consecutive_denials,
            "consecutive_denials": self.consecutive_denials,
            "total_denials": self.total_denials,
            "quarantined": self.quarantined,
            "quarantined_at": self.quarantined_at,
            "last_deny_reason": self.last_deny_reason,
        }


@dataclass(frozen=True)
class DelegationMeta:
    """A2A sub-delegation lineage and budget-conservation metadata."""

    parent_cap_id: str | None = None
    depth: int = 0
    max_depth: int = 0
    delegated_amount: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_cap_id": self.parent_cap_id,
            "depth": self.depth,
            "max_depth": self.max_depth,
            "delegated_amount": str(self.delegated_amount),
        }


@dataclass(frozen=True)
class CanaryMeta:
    """On-chain canary (honeypot) capability trap metadata."""

    agent: str
    triggered: bool = False
    triggered_at: int = 0
    triggered_ledger: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "triggered": self.triggered,
            "triggered_at": self.triggered_at,
            "triggered_ledger": self.triggered_ledger,
        }


@dataclass(frozen=True)
class AuditChainHead:
    """O(1) rolling SHA-256 cryptographic audit hash-chain head."""

    seq: int = 0
    head: str = ZERO_HASH_HEX
    last_ledger: int = 0
    last_timestamp: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "head": self.head,
            "last_ledger": self.last_ledger,
            "last_timestamp": self.last_timestamp,
        }


def _address_xdr_hash(address: str) -> bytes:
    """Hash a Stellar Address identically to Soroban ``env.crypto().sha256(&addr.to_xdr(env))``."""
    return hashlib.sha256(address_to_xdr_bytes(address)).digest()


def _cap_key(cap_id: str) -> str:
    """Hex encodes a BytesN<32>. Keep offline labels case-sensitive."""
    return cap_id.lower() if is_intent_hash(cap_id) else cap_id


def _cap_id_bytes32(cap_id: str) -> bytes:
    """Convert a 64-hex cap_id to 32 raw bytes (or SHA-256 of offline label)."""
    if is_intent_hash(cap_id):
        return bytes.fromhex(cap_id)
    return hashlib.sha256(cap_id.encode("utf-8")).digest()


def compute_audit_head(
    *,
    prev_head: str,
    seq: int,
    ledger: int,
    timestamp: int,
    event_kind: int,
    reason: str | int,
    amount: int,
    cap_id: str,
    agent: str,
    merchant: str,
) -> str:
    """Exact 183-byte SHA-256 transition mirroring ``OrbitGuardPolicy::advance_audit_chain``."""
    if (any(type(n) is not int for n in (seq, ledger, timestamp, event_kind, amount))
            or type(reason) not in (int, str)):
        raise ValueError("invalid audit field type")
    if not is_intent_hash(prev_head):
        raise ValueError("expected 32-byte previous head")
    reason_code = reason if isinstance(reason, int) else REASON_CODES[reason]
    preimage = bytearray()
    preimage.extend(b"SF_AUDIT_V1")
    preimage.extend(bytes.fromhex(prev_head))
    preimage.extend(struct.pack(">QIQII", seq, ledger, timestamp, event_kind, reason_code))
    preimage.extend(int(amount).to_bytes(16, byteorder="big", signed=True))
    preimage.extend(_cap_id_bytes32(cap_id))
    preimage.extend(_address_xdr_hash(agent))
    preimage.extend(_address_xdr_hash(merchant))
    return hashlib.sha256(bytes(preimage)).hexdigest()


def verify_audit_chain(
    entries: list[dict[str, Any]],
    *,
    expected_head: str | None = None,
    expected_seq: int | None = None,
) -> dict[str, Any]:
    """Cryptographically verify an exported audit hash-chain against an on-chain head.

    Detects any dropped entry, reordered entry, altered amount, altered reason,
    or forged head without needing a full Stellar light client.
    """
    cur_head = ZERO_HASH_HEX
    cur_seq = 0
    def invalid():
        return {"ok": False, "verified_entries": cur_seq, "error": "invalid_entry",
                "detail": "Invalid audit fields or expected head", "computed_head": cur_head}

    if (not isinstance(entries, list) or (expected_seq is not None and type(expected_seq) is not int)
            or (expected_head is not None and not isinstance(expected_head, str))):
        return invalid()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return invalid()
        if any(type(entry.get(k)) is not int for k in ("seq", "ledger", "timestamp", "event_kind")):
            return invalid()
        if any(not isinstance(entry.get(k), str) for k in ("agent", "merchant", "prev_head", "new_head")):
            return invalid()
        if (type(entry.get("reason")) not in (str, int) or type(entry.get("amount")) not in (str, int)
                or not isinstance(entry.get("cap_id", ZERO_HASH_HEX), str)):
            return invalid()
        seq = entry["seq"]
        if seq != cur_seq + 1:
            return {
                "ok": False,
                "verified_entries": idx,
                "error": "sequence_gap",
                "detail": f"entry {idx} has seq={seq}, expected {cur_seq + 1}",
                "computed_head": cur_head,
            }
        prev_claimed = str(entry["prev_head"]).lower()
        if prev_claimed != cur_head:
            return {
                "ok": False,
                "verified_entries": idx,
                "error": "prev_head_mismatch",
                "detail": f"entry seq={seq} prev_head does not link to prior head",
                "computed_head": cur_head,
            }
        try:
            recomputed = compute_audit_head(
                prev_head=cur_head,
                seq=seq,
                ledger=int(entry["ledger"]),
                timestamp=int(entry["timestamp"]),
                event_kind=int(entry["event_kind"]),
                reason=entry["reason"],
                amount=_integer(entry["amount"], "amount"),
                cap_id=str(entry.get("cap_id", ZERO_HASH_HEX)),
                agent=str(entry["agent"]),
                merchant=str(entry["merchant"]),
            )
        except (KeyError, ValueError, TypeError, OverflowError, struct.error):
            return invalid()
        claimed = str(entry["new_head"]).lower()
        if recomputed != claimed:
            return {
                "ok": False,
                "verified_entries": idx,
                "error": "hash_mismatch",
                "detail": f"entry seq={seq} tampered: recomputed {recomputed[:16]} != claimed {claimed[:16]}",
                "computed_head": recomputed,
            }
        cur_head = recomputed
        cur_seq = seq

    if expected_seq is not None and cur_seq != int(expected_seq):
        return {
            "ok": False,
            "verified_entries": len(entries),
            "error": "head_seq_mismatch",
            "detail": f"chain ended at seq={cur_seq}, on-chain seq={expected_seq}",
            "computed_head": cur_head,
        }
    if expected_head is not None and cur_head != expected_head.lower():
        return {
            "ok": False,
            "verified_entries": len(entries),
            "error": "head_hash_mismatch",
            "detail": f"computed head {cur_head[:16]} != on-chain head {expected_head.lower()[:16]}",
            "computed_head": cur_head,
        }
    return {
        "ok": True,
        "verified_entries": len(entries),
        "seq": cur_seq,
        "computed_head": cur_head,
    }


def evaluate_capability_rules(
    *,
    paused: bool,
    policy: Policy | None,
    spent_day: int,
    spent_today: int,
    vault_balance: int,
    now: int,
    ledger: int,
    vault_token: str,
    agent: str,
    merchant: str,
    amount: int,
    capability: Capability | None,
    nullifier_consumed: bool,
    intent_hash: str,
    quarantined: bool = False,
    parent_revoked: bool = False,
    is_canary: bool = False,
) -> Decision:
    """Pure capability decision function (mirror of ``evaluate_capability_rules``)."""
    today = now // DAY_SECONDS
    if not valid_spend_amount(amount):
        return Decision(False, "InvalidAmount", 0, 0, today, error="InvalidAmount")
    if paused:
        return Decision(False, "VaultPaused", 0, 0, today)
    if policy is None:
        return Decision(False, "AgentNotRegistered", 0, 0, today)

    spent = spent_today if spent_day == today else 0
    remaining = remaining_of(policy.daily_limit, spent)

    def deny(reason: str) -> Decision:
        return Decision(False, reason, spent, remaining, today)

    if not policy.active:
        return deny("AgentRevoked")
    if quarantined:
        return deny("AgentQuarantined")
    if policy.expires_at != 0 and now > policy.expires_at:
        return deny("PolicyExpired")
    if capability is None:
        return deny("CapabilityNotFound")
    if not capability.active:
        return deny("CapabilityRevoked")
    if parent_revoked:
        return deny("CapabilityParentRevoked")
    if capability.agent != agent:
        return deny("CapabilityAgentMismatch")
    if ledger > capability.expiry_ledger:
        return deny("CapabilityExpired")
    if is_canary:
        return deny("CanaryTriggered")
    if capability.merchant != merchant:
        return deny("CapabilityMerchantMismatch")
    if capability.token != vault_token:
        return deny("CapabilityTokenMismatch")
    if nullifier_consumed:
        return deny("CapabilityReplayed")
    if capability.intent_hash.lower() != intent_hash.lower():
        return deny("IntentMismatch")
    if amount > capability.max_amount:
        return deny("CapabilityAmountExceeds")
    if merchant not in policy.allowed_merchants:
        return deny("MerchantNotAllowed")
    if amount > policy.per_tx_limit:
        return deny("AmountExceedsPerTx")
    projected = spent + amount
    if projected > (1 << 127) - 1:
        return deny("AmountExceedsDailyLimit")
    if projected > policy.daily_limit:
        return deny("AmountExceedsDailyLimit")
    if vault_balance < amount:
        return deny("VaultInsufficient")
    return Decision(True, "None", projected, remaining_of(policy.daily_limit, projected), today)


@runtime_checkable
class CapabilityLedger(Protocol):
    """Adapter interface for the runtime enforcement layer.

    Any runtime (a Soroban contract, an EVM contract, an in-memory simulator, a
    test double) that implements these nine reads plus an atomic
    :meth:`consume_nullifier` can reuse :func:`redeem_capability` unchanged.
    """

    @property
    def token(self) -> str: ...

    @property
    def is_paused(self) -> bool: ...

    def current_ledger(self) -> int: ...

    def current_time(self) -> int: ...

    def vault_balance(self) -> int: ...

    def get_policy(self, agent: str) -> Policy | None: ...

    def get_daily_spend(self, agent: str) -> tuple[int, int]: ...

    def get_capability(self, cap_id: str) -> Capability | None: ...

    def is_nullifier_consumed(self, cap_id: str) -> bool: ...

    def consume_nullifier(self, cap_id: str) -> ConsumedNullifier: ...


def redeem_capability(
    ledger: CapabilityLedger,
    *,
    agent: str,
    merchant: str,
    amount: int,
    cap_id: str,
    intent_hash: str,
) -> Decision:
    """Run the full capability decision and consume the nullifier on approval.

    The nullifier is consumed **before** the adapter's value transfer (the
    Soroban contract writes it before calling the token contract), so a
    re-entrant or concurrent second redemption can never observe an unused
    nullifier. The real adapter must make the consume + transfer atomic; this
    function only calls :meth:`CapabilityLedger.consume_nullifier` on approval.
    """
    decision = _preview_capability(
        ledger, agent=agent, merchant=merchant, amount=amount, cap_id=cap_id, intent_hash=intent_hash
    )
    if decision.approved:
        ledger.consume_nullifier(cap_id)
    return decision


def _preview_capability(
    ledger: CapabilityLedger,
    *,
    agent: str,
    merchant: str,
    amount: int,
    cap_id: str,
    intent_hash: str,
) -> Decision:
    now = ledger.current_time()
    capability = ledger.get_capability(cap_id)
    spent_day, spent_today = ledger.get_daily_spend(agent)
    quarantined = False
    if hasattr(ledger, "is_agent_quarantined"):
        quarantined = bool(ledger.is_agent_quarantined(agent))
    parent_revoked = False
    if hasattr(ledger, "has_revoked_ancestor"):
        parent_revoked = bool(ledger.has_revoked_ancestor(cap_id))
    is_canary = False
    if hasattr(ledger, "is_canary_capability"):
        is_canary = bool(ledger.is_canary_capability(cap_id))
    return evaluate_capability_rules(
        paused=ledger.is_paused,
        policy=ledger.get_policy(agent),
        spent_day=spent_day,
        spent_today=spent_today,
        vault_balance=ledger.vault_balance(),
        now=now,
        ledger=ledger.current_ledger(),
        vault_token=ledger.token,
        agent=agent,
        merchant=merchant,
        amount=amount,
        capability=capability,
        nullifier_consumed=ledger.is_nullifier_consumed(cap_id),
        intent_hash=intent_hash,
        quarantined=quarantined,
        parent_revoked=parent_revoked,
        is_canary=is_canary,
    )


@dataclass
class _Bucket:
    day: int
    spent: int


class InMemoryCapabilityLedger:
    """Reference adapter implementing :class:`CapabilityLedger`.

    It also models the vault token balance, the per-merchant payouts and the
    append-only deny/consume trail, so red-team scenarios, the comparative
    evaluation and console demos can run the exact same state machine without
    a chain.
    """

    def __init__(
        self,
        *,
        token: str = "XLM_SAC",
        contract_id: str = "vault",
        paused: bool = False,
        ledger: int = 0,
        now: int = 0,
        vault_balance: int = 0,
    ):
        self._token = token
        self.contract_id = contract_id
        self._paused = paused
        self._ledger = 0
        self._now = 0
        self.set_clock(ledger=ledger, now=now)
        self._vault_balance = int(vault_balance)
        self._policies: dict[str, Policy] = {}
        self._buckets: dict[str, _Bucket] = {}
        self._capabilities: dict[str, Capability] = {}
        self._nullifiers: dict[str, ConsumedNullifier] = {}
        self._circuit_breakers: dict[str, CircuitBreakerState] = {}
        self._delegations: dict[str, DelegationMeta] = {}
        self._canaries: dict[str, CanaryMeta] = {}
        self._guardian: str | None = None
        self._audit_chain = AuditChainHead()
        self.paid_out: dict[str, int] = {}
        self.deny_trail: list[dict[str, Any]] = []
        self.spend_trail: list[dict[str, Any]] = []
        self.delegation_trail: list[dict[str, Any]] = []
        self.quarantine_trail: list[dict[str, Any]] = []
        self.audit_chain_entries: list[dict[str, Any]] = []

    # -- adapter surface ---------------------------------------------------

    @property
    def token(self) -> str:
        return self._token

    @property
    def is_paused(self) -> bool:
        return self._paused

    def set_paused(self, paused: bool) -> None:
        self._paused = bool(paused)

    def set_clock(self, *, ledger: int | None = None, now: int | None = None) -> None:
        if ledger is not None and (type(ledger) is not int or not 0 <= ledger < 2**32):
            raise ValueError("ledger must fit u32")
        if now is not None and (type(now) is not int or not 0 <= now < 2**64):
            raise ValueError("now must fit u64")
        if ledger is not None:
            self._ledger = ledger
        if now is not None:
            self._now = now

    def current_ledger(self) -> int:
        return self._ledger

    def current_time(self) -> int:
        return self._now

    def vault_balance(self) -> int:
        return self._vault_balance

    def set_vault_balance(self, amount: int) -> None:
        self._vault_balance = int(amount)

    def set_policy(self, agent: str, policy: Policy | dict[str, Any] | None) -> None:
        if policy is None:
            self._policies.pop(agent, None)
            return
        self._policies[agent] = policy if isinstance(policy, Policy) else Policy.from_dict(policy)

    def get_policy(self, agent: str) -> Policy | None:
        return self._policies.get(agent)

    def set_daily_bucket(self, agent: str, day: int, spent: int) -> None:
        self._buckets[agent] = _Bucket(day=int(day), spent=int(spent))

    def get_daily_spend(self, agent: str) -> tuple[int, int]:
        bucket = self._buckets.get(agent)
        return (bucket.day, bucket.spent) if bucket is not None else (0, 0)

    def get_capability(self, cap_id: str) -> Capability | None:
        return self._capabilities.get(_cap_key(cap_id))

    def is_nullifier_consumed(self, cap_id: str) -> bool:
        return _cap_key(cap_id) in self._nullifiers

    def get_nullifier(self, cap_id: str) -> ConsumedNullifier | None:
        return self._nullifiers.get(_cap_key(cap_id))

    def consume_nullifier(self, cap_id: str) -> ConsumedNullifier:
        cap_id = _cap_key(cap_id)
        if cap_id in self._nullifiers:
            raise CapabilityError("CapabilityReplayed", cap_id)
        consumed = ConsumedNullifier(
            cap_id=cap_id,
            consumed_ledger=self._ledger,
            consumed_at=self._now,
        )
        self._nullifiers[cap_id] = consumed
        return consumed

    # -- owner operations ---------------------------------------------------

    def register_capability(self, capability: Capability) -> Capability:
        error = capability.validate(ledger=self._ledger, vault_token=self._token)
        if error is not None:
            raise CapabilityError(error, f"invalid capability {capability.cap_id!r}")
        capability = replace(capability, cap_id=_cap_key(capability.cap_id))
        if capability.cap_id in self._capabilities or capability.cap_id in self._nullifiers:
            raise CapabilityError("CapabilityAlreadyExists", capability.cap_id)
        self._capabilities[capability.cap_id] = capability
        return capability

    def register_canary_capability(self, capability: Capability) -> Capability:
        """Register a decoy canary (honeypot) capability that immediately quarantines on touch."""
        cap = self.register_capability(capability)
        self._canaries[cap.cap_id] = CanaryMeta(agent=cap.agent)
        return cap

    def is_canary_capability(self, cap_id: str) -> bool:
        return _cap_key(cap_id) in self._canaries

    def get_canary_meta(self, cap_id: str) -> CanaryMeta | None:
        return self._canaries.get(_cap_key(cap_id))

    def get_audit_chain(self) -> AuditChainHead:
        return self._audit_chain

    def verify_audit_chain(self) -> dict[str, Any]:
        return verify_audit_chain(
            self.audit_chain_entries,
            expected_head=self._audit_chain.head,
            expected_seq=self._audit_chain.seq,
        )

    def set_guardian(self, guardian: str | None) -> None:
        self._guardian = guardian

    def get_guardian(self) -> str | None:
        return self._guardian

    def guardian_pause(self, *, caller: str) -> None:
        if self._guardian is None or caller != self._guardian:
            raise CapabilityError("GuardianNotAuthorized", caller)
        self._advance_audit_chain(
            event_kind=AUDIT_KIND_GUARDIAN_ACTION,
            reason="VaultPaused",
            amount=0,
            cap_id=ZERO_HASH_HEX,
            agent=caller,
            merchant=self.contract_id,
        )
        self._paused = True

    def guardian_quarantine(self, *, caller: str, agent: str) -> CircuitBreakerState:
        if self._guardian is None or caller != self._guardian:
            raise CapabilityError("GuardianNotAuthorized", caller)
        if agent not in self._policies:
            raise CapabilityError("AgentNotFound", agent)
        prev = self._circuit_breakers.get(agent, CircuitBreakerState())
        state = replace(prev, quarantined=True, quarantined_at=self._now, last_deny_reason="AgentQuarantined")
        self._advance_audit_chain(
            event_kind=AUDIT_KIND_GUARDIAN_ACTION,
            reason="AgentQuarantined",
            amount=0,
            cap_id=ZERO_HASH_HEX,
            agent=agent,
            merchant=caller,
        )
        self._circuit_breakers[agent] = state
        return state

    def _advance_audit_chain(
        self,
        *,
        event_kind: int,
        reason: str,
        amount: int,
        cap_id: str,
        agent: str,
        merchant: str,
    ) -> AuditChainHead:
        next_seq = self._audit_chain.seq + 1
        prev_head = self._audit_chain.head
        new_head = compute_audit_head(
            prev_head=prev_head,
            seq=next_seq,
            ledger=self._ledger,
            timestamp=self._now,
            event_kind=event_kind,
            reason=reason,
            amount=amount,
            cap_id=cap_id,
            agent=agent,
            merchant=merchant,
        )
        self._audit_chain = AuditChainHead(
            seq=next_seq,
            head=new_head,
            last_ledger=self._ledger,
            last_timestamp=self._now,
        )
        self.audit_chain_entries.append(
            {
                "seq": next_seq,
                "prev_head": prev_head,
                "new_head": new_head,
                "event_kind": event_kind,
                "reason": reason,
                "amount": str(amount),
                "cap_id": cap_id,
                "agent": agent,
                "merchant": merchant,
                "ledger": self._ledger,
                "timestamp": self._now,
            }
        )
        return self._audit_chain

    def revoke_capability(self, cap_id: str) -> Capability:
        cap_id = _cap_key(cap_id)
        existing = self._capabilities.get(cap_id)
        if existing is None:
            raise CapabilityError("CapabilityNotFound", cap_id)
        revoked = replace(existing, active=False)
        self._capabilities[cap_id] = revoked
        return revoked

    def configure_circuit_breaker(self, agent: str, max_consecutive_denials: int, *, owner: str = "owner") -> CircuitBreakerState:
        if agent not in self._policies:
            raise CapabilityError("AgentNotFound", agent)
        if type(max_consecutive_denials) is not int or not 0 <= max_consecutive_denials < 2**32:
            raise ValueError("max_consecutive_denials must fit u32")
        threshold = max_consecutive_denials
        prev = self._circuit_breakers.get(agent, CircuitBreakerState())
        if threshold == 0:
            state = CircuitBreakerState(
                max_consecutive_denials=0,
                consecutive_denials=0,
                total_denials=prev.total_denials,
                quarantined=False,
                quarantined_at=0,
                last_deny_reason=prev.last_deny_reason,
            )
        else:
            state = replace(prev, max_consecutive_denials=threshold)
        if threshold == 0 and prev.quarantined:
            self.clear_quarantine(agent, owner=owner)
        self._circuit_breakers[agent] = state
        return state

    def clear_quarantine(self, agent: str, *, owner: str = "owner") -> CircuitBreakerState:
        if agent not in self._policies:
            raise CapabilityError("AgentNotFound", agent)
        prev = self._circuit_breakers.get(agent, CircuitBreakerState())
        state = replace(prev, consecutive_denials=0, quarantined=False, quarantined_at=0)
        self._advance_audit_chain(
            event_kind=AUDIT_KIND_QUARANTINE_CLEARED,
            reason="None",
            amount=0,
            cap_id=ZERO_HASH_HEX,
            agent=agent,
            merchant=owner,
        )
        self._circuit_breakers[agent] = state
        self.quarantine_trail.append(
            {"kind": "AgentQuarantineCleared", "agent": agent, "ledger": self._ledger, "timestamp": self._now}
        )
        return state

    def get_circuit_breaker(self, agent: str) -> CircuitBreakerState:
        return self._circuit_breakers.get(agent, CircuitBreakerState())

    def get_delegation_meta(self, cap_id: str) -> DelegationMeta | None:
        return self._delegations.get(_cap_key(cap_id))

    def is_agent_quarantined(self, agent: str) -> bool:
        return self.get_circuit_breaker(agent).quarantined

    def has_revoked_ancestor(self, cap_id: str) -> bool:
        return self._lineage_denied(cap_id)

    def _agent_can_receive_delegation(self, agent: str) -> bool:
        policy = self._policies.get(agent)
        return bool(policy and policy.active and
                    (policy.expires_at == 0 or self._now <= policy.expires_at) and
                    not self.is_agent_quarantined(agent))

    def _lineage_denied(self, cap_id: str, forbidden_agent: str | None = None) -> bool:
        current = _cap_key(cap_id)
        for _ in range(MAX_DELEGATION_DEPTH):
            meta = self._delegations.get(current)
            if meta is None or meta.parent_cap_id is None:
                return False
            parent = self._capabilities.get(meta.parent_cap_id)
            if (parent is None or not parent.active or
                    not self._agent_can_receive_delegation(parent.agent) or
                    parent.agent == forbidden_agent):
                return True
            current = meta.parent_cap_id
        return False

    def enable_delegation(self, cap_id: str, max_depth: int) -> DelegationMeta:
        cap_id = _cap_key(cap_id)
        depth_limit = max_depth
        if type(depth_limit) is not int or not 0 <= depth_limit <= MAX_DELEGATION_DEPTH:
            raise CapabilityError("DelegationDepthExceeded", f"max_depth must be 0..{MAX_DELEGATION_DEPTH}")
        if cap_id not in self._capabilities:
            raise CapabilityError("CapabilityNotFound", cap_id)
        if cap_id in self._canaries:
            raise CapabilityError("CanaryDelegationForbidden", cap_id)
        existing = self._delegations.get(cap_id)
        if existing is not None:
            if depth_limit < existing.depth:
                raise CapabilityError("DelegationDepthExceeded", f"max_depth {depth_limit} < depth {existing.depth}")
            meta = replace(existing, max_depth=depth_limit)
        else:
            meta = DelegationMeta(parent_cap_id=None, depth=0, max_depth=depth_limit, delegated_amount=0)
        self._delegations[cap_id] = meta
        return meta

    def delegate_capability(
        self,
        *,
        parent_cap_id: str,
        child_cap_id: str,
        sub_agent: str,
        child_max_amount: int,
        child_expiry_ledger: int,
        child_intent_hash: str,
    ) -> Capability:
        parent_cap_id = _cap_key(parent_cap_id)
        child_cap_id = _cap_key(child_cap_id)
        parent = self._capabilities.get(parent_cap_id)
        if parent is None:
            raise CapabilityError("CapabilityNotFound", parent_cap_id)
        if parent_cap_id in self._canaries:
            raise CapabilityError("CanaryDelegationForbidden", parent_cap_id)
        if (
            self._paused
            or not parent.active
            or self.is_nullifier_consumed(parent_cap_id)
            or self._ledger > parent.expiry_ledger
            or self.get_circuit_breaker(parent.agent).quarantined
            or self.has_revoked_ancestor(parent_cap_id)
            or not self._agent_can_receive_delegation(parent.agent)
        ):
            raise CapabilityError("DelegationNotAllowed", parent_cap_id)
        parent_meta = self._delegations.get(parent_cap_id)
        if parent_meta is None:
            raise CapabilityError("DelegationNotAllowed", f"delegation not enabled on {parent_cap_id}")
        if parent_meta.depth >= parent_meta.max_depth or parent_meta.depth >= MAX_DELEGATION_DEPTH:
            raise CapabilityError("DelegationDepthExceeded", parent_cap_id)
        if sub_agent == parent.agent or self._lineage_denied(parent_cap_id, sub_agent):
            raise CapabilityError("SelfDelegationNotAllowed", sub_agent)
        if not self._agent_can_receive_delegation(sub_agent):
            raise CapabilityError("DelegationNotAllowed", sub_agent)
        child = Capability(
            cap_id=child_cap_id,
            agent=sub_agent,
            merchant=parent.merchant,
            token=parent.token,
            max_amount=child_max_amount,
            expiry_ledger=child_expiry_ledger,
            intent_hash=child_intent_hash,
            active=True,
        )
        if child.validate(ledger=self._ledger, vault_token=self._token):
            raise CapabilityError("InvalidCapability", child_cap_id)
        child = replace(child, intent_hash=child.intent_hash.lower())
        if child_max_amount > parent.max_amount or child_expiry_ledger > parent.expiry_ledger:
            raise CapabilityError("DelegationExceedsParent", child_cap_id)
        if child_cap_id in self._capabilities or self.is_nullifier_consumed(child_cap_id):
            raise CapabilityError("CapabilityAlreadyExists", child_cap_id)

        updated_parent = replace(parent, max_amount=parent.max_amount - child_max_amount)
        updated_meta = replace(parent_meta, delegated_amount=parent_meta.delegated_amount + child_max_amount)
        self._advance_audit_chain(
            event_kind=AUDIT_KIND_CAPABILITY_DELEGATED,
            reason="None",
            amount=child_max_amount,
            cap_id=child_cap_id,
            agent=sub_agent,
            merchant=parent.merchant,
        )
        self._capabilities[parent_cap_id] = updated_parent
        self._delegations[parent_cap_id] = updated_meta

        child_meta = DelegationMeta(
            parent_cap_id=parent_cap_id,
            depth=parent_meta.depth + 1,
            max_depth=parent_meta.max_depth,
            delegated_amount=0,
        )
        self._capabilities[child_cap_id] = child
        self._delegations[child_cap_id] = child_meta
        self.delegation_trail.append(
            {
                "kind": "CapabilityDelegated",
                "parent_cap_id": parent_cap_id,
                "child_cap_id": child_cap_id,
                "parent_agent": parent.agent,
                "sub_agent": sub_agent,
                "merchant": parent.merchant,
                "child_max_amount": str(child_max_amount),
                "parent_remaining_amount": str(updated_parent.max_amount),
                "child_expiry_ledger": child_expiry_ledger,
                "depth": child_meta.depth,
                "child_intent_hash": child.intent_hash,
                "ledger": self._ledger,
                "timestamp": self._now,
            }
        )
        return child

    def _record_cb_denial(self, agent: str, reason: str) -> bool:
        if reason in ("VaultPaused", "AgentNotRegistered", "AgentQuarantined"):
            return False
        state = self._circuit_breakers.get(agent)
        if state is None or state.max_consecutive_denials == 0 or state.quarantined:
            return False
        streak = state.consecutive_denials + 1
        tripped = streak >= state.max_consecutive_denials
        updated = CircuitBreakerState(
            max_consecutive_denials=state.max_consecutive_denials,
            consecutive_denials=streak,
            total_denials=state.total_denials + 1,
            quarantined=tripped,
            quarantined_at=self._now if tripped else 0,
            last_deny_reason=reason,
        )
        self._circuit_breakers[agent] = updated
        if tripped:
            self.quarantine_trail.append(
                {
                    "kind": "AgentAutoQuarantined",
                    "agent": agent,
                    "consecutive_denials": streak,
                    "last_reason": reason,
                    "quarantined_at": self._now,
                    "ledger": self._ledger,
                }
            )
        return tripped

    def _trigger_canary_quarantine(self, cap_id: str, agent: str) -> None:
        meta = self._canaries.get(cap_id)
        if meta is not None:
            self._canaries[cap_id] = CanaryMeta(
                agent=meta.agent,
                triggered=True,
                triggered_at=self._now,
                triggered_ledger=self._ledger,
            )
        prev = self._circuit_breakers.get(agent, CircuitBreakerState())
        updated = CircuitBreakerState(
            max_consecutive_denials=prev.max_consecutive_denials,
            consecutive_denials=prev.consecutive_denials + 1,
            total_denials=prev.total_denials + 1,
            quarantined=True,
            quarantined_at=self._now,
            last_deny_reason="CanaryTriggered",
        )
        self._circuit_breakers[agent] = updated
        self.quarantine_trail.append(
            {
                "kind": "CanaryTrapTriggered",
                "cap_id": cap_id,
                "agent": agent,
                "last_reason": "CanaryTriggered",
                "quarantined_at": self._now,
                "ledger": self._ledger,
            }
        )

    def _reset_cb_streak(self, agent: str) -> None:
        state = self._circuit_breakers.get(agent)
        if state is None or state.consecutive_denials == 0:
            return
        self._circuit_breakers[agent] = replace(state, consecutive_denials=0)

    def inject_capability(self, capability: Capability, *, consumed: bool = False) -> None:
        """Test/demo hook: place a capability (and optional nullifier) directly.

        Bypasses registration validation so red-team fixtures and parity vectors
        can model a capability that was registered under different rules (e.g.
        a token mismatch that registration would normally reject).
        """
        capability = replace(capability, cap_id=_cap_key(capability.cap_id))
        self._capabilities[capability.cap_id] = capability
        if consumed:
            self._nullifiers[capability.cap_id] = ConsumedNullifier(
                cap_id=capability.cap_id,
                consumed_ledger=self._ledger - 1,
                consumed_at=self._now - 5,
            )

    # -- agent operations ---------------------------------------------------

    def preview_spend_with_capability(
        self, *, agent: str, merchant: str, amount: int, cap_id: str, intent_hash: str
    ) -> Decision:
        return _preview_capability(
            self, agent=agent, merchant=merchant, amount=amount, cap_id=cap_id, intent_hash=intent_hash
        )

    def spend_with_capability(
        self, *, agent: str, merchant: str, amount: int, cap_id: str, intent_hash: str
    ) -> Decision:
        cap_id = _cap_key(cap_id)
        decision = self.preview_spend_with_capability(
            agent=agent, merchant=merchant, amount=amount, cap_id=cap_id, intent_hash=intent_hash
        )
        if decision.error is not None:
            return decision
        # Encode before changing balances, nullifiers or quarantine state.
        address_to_xdr_bytes(agent)
        address_to_xdr_bytes(merchant)
        cap_id.encode("utf-8")
        entry = {
            "cap_id": cap_id,
            "agent": agent,
            "merchant": merchant,
            "amount": str(amount),
            "intent_hash": intent_hash.lower(),
            "reason": decision.reason,
            "ledger": self._ledger,
            "timestamp": self._now,
        }
        if not decision.approved:
            if decision.reason == "CanaryTriggered":
                self._trigger_canary_quarantine(cap_id, agent)
                audit_kind = AUDIT_KIND_CANARY_TRIGGERED
            else:
                tripped = self._record_cb_denial(agent, decision.reason)
                audit_kind = AUDIT_KIND_AUTO_QUARANTINED if tripped else AUDIT_KIND_SPEND_DENIED
            self._advance_audit_chain(
                event_kind=audit_kind,
                reason=decision.reason,
                amount=amount,
                cap_id=cap_id,
                agent=agent,
                merchant=merchant,
            )
            self.deny_trail.append({"kind": "CapabilityDenied", **entry})
            return decision

        # State writes before the value transfer, mirroring the contract.
        self._reset_cb_streak(agent)
        self.consume_nullifier(cap_id)
        self._buckets[agent] = _Bucket(day=decision.day, spent=decision.spent_today)
        self._vault_balance -= amount
        self.paid_out[merchant] = self.paid_out.get(merchant, 0) + amount
        self._advance_audit_chain(
            event_kind=AUDIT_KIND_SPEND_APPROVED,
            reason="None",
            amount=amount,
            cap_id=cap_id,
            agent=agent,
            merchant=merchant,
        )
        self.spend_trail.append({"kind": "CapabilitySpent", **entry})
        return decision

    # -- views --------------------------------------------------------------

    def capability_status(self, cap_id: str) -> str:
        cap_id = _cap_key(cap_id)
        cap = self._capabilities.get(cap_id)
        if cap is None:
            return "missing"
        if not cap.active:
            return "revoked"
        if cap_id in self._canaries:
            if self._canaries[cap_id].triggered:
                return "canary_triggered"
            return "expired" if self._ledger > cap.expiry_ledger else "canary_armed"
        if self.has_revoked_ancestor(cap_id):
            return "parent_revoked"
        if self.is_nullifier_consumed(cap_id):
            return "consumed"
        if self._ledger > cap.expiry_ledger:
            return "expired"
        return "active"

    def state_snapshot(self) -> dict[str, Any]:
        return {
            "token": self._token,
            "paused": self._paused,
            "ledger": self._ledger,
            "now": self._now,
            "day": self._now // DAY_SECONDS,
            "vault_balance": str(self._vault_balance),
            "capabilities": [
                {
                    **cap.to_dict(),
                    "status": self.capability_status(cap_id),
                    "nullifier": (self._nullifiers.get(cap_id).to_dict() if cap_id in self._nullifiers else None),
                    "delegation": (
                        self._delegations[cap_id].to_dict() if cap_id in self._delegations else None
                    ),
                    "canary": self._canaries[cap_id].to_dict() if cap_id in self._canaries else None,
                }
                for cap_id, cap in self._capabilities.items()
            ],
            "circuit_breakers": {
                agent: cb.to_dict() for agent, cb in self._circuit_breakers.items()
            },
            "audit_chain": {
                "head": self._audit_chain.to_dict(),
                "entries": [entry.copy() for entry in self.audit_chain_entries],
                "verification": self.verify_audit_chain(),
            },
            "guardian": self._guardian,
            "deny_trail": [entry.copy() for entry in self.deny_trail],
            "spend_trail": [entry.copy() for entry in self.spend_trail],
            "delegation_trail": [entry.copy() for entry in self.delegation_trail],
            "quarantine_trail": [entry.copy() for entry in self.quarantine_trail],
            "paid_out": {merchant: str(amount) for merchant, amount in self.paid_out.items()},
        }


def _parse_int(value: Any) -> int:
    """The Rust test reads token amounts as decimal i128 strings."""
    if isinstance(value, str):
        digits = value.removeprefix("-")
        if digits.isascii() and digits.isdecimal():
            number = int(value)
            if I128_MIN <= number <= I128_MAX:
                return number
    raise ValueError("expected an i128 decimal string")


def _check_vector(vector: dict[str, Any]) -> None:
    def uint(value: Any, bits: int = 64) -> None:
        if type(value) is not int or not 0 <= value < 1 << bits:
            raise ValueError(f"expected u{bits}")

    for key in ("paused", "registered", "capability_registered", "nullifier_consumed"):
        if type(vector[key]) is not bool:
            raise ValueError(f"expected a boolean for {key}")
    uint(vector["now"])
    uint(vector["spent_day"])
    uint(vector["ledger"], 32)
    if vector.get("vault_token", "vault_token") != "vault_token":
        raise ValueError("unexpected vault token")
    if min(_parse_int(vector["spent_today"]), _parse_int(vector["vault_balance"])) < 0:
        raise ValueError("negative opening balance")
    addresses = {"agent", "other_agent", "owner", "merchant_a", "merchant_b", "other_token"}
    if vector["registered"]:
        policy = vector["policy"]
        _parse_int(policy["per_tx_limit"])
        _parse_int(policy["daily_limit"])
        uint(policy["expires_at"])
        if type(policy["active"]) is not bool or Policy.from_dict(policy).validate(0):
            raise ValueError("invalid policy")
        if not set(policy["allowed_merchants"]) <= addresses:
            raise ValueError("unknown policy address")
    request = vector["request"]
    _parse_int(request["amount"])
    records = [request]
    if vector["capability_registered"]:
        cap = vector["capability"]
        _parse_int(cap["max_amount"])
        uint(cap["expiry_ledger"], 32)
        if type(cap["active"]) is not bool or cap["token"] not in ("vault_token", "other_token"):
            raise ValueError("invalid capability")
        records.append(cap)
    for record in records:
        if record["agent"] not in addresses or record["merchant"] not in addresses:
            raise ValueError("unknown address")
        if not isinstance(record["cap_id"], str) or not is_intent_hash(record["intent_hash"]):
            raise ValueError("invalid capability ID or intent")
    expect = vector["expect"]
    if "error" in expect:
        if expect != {"error": "InvalidAmount"}:
            raise ValueError("invalid expected error")
    else:
        uint(expect["day"])
        if type(expect["approved"]) is not bool or type(expect["nullifier_after"]) is not bool:
            raise ValueError("invalid receipt flags")
        _parse_int(expect["spent_today"])
        _parse_int(expect["daily_remaining"])
        if expect["reason"] not in CAPABILITY_DENY_REASONS:
            raise ValueError("invalid reason")


def _load_capability_cases(target: Path) -> list[dict[str, Any]]:
    doc = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("vectors"), list) or not doc["vectors"]:
        raise ValueError("invalid capability case list")
    if type(doc.get("version")) is not int or doc["version"] != 1:
        raise ValueError("invalid capability fixture version")
    if type(doc.get("day_seconds")) is not int or doc["day_seconds"] != DAY_SECONDS:
        raise ValueError("invalid day length")
    seen = set()
    for index, vector in enumerate(doc["vectors"], 1):
        name = vector.get("id") if isinstance(vector, dict) else None
        if not isinstance(name, str) or not name.strip() or name in seen:
            raise ValueError(f"case {index} requires a unique identifier")
        seen.add(name)
        try:
            _check_vector(vector)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid capability case {name}: {exc}") from exc
    return doc["vectors"]


def run_capability_parity_vectors(path: Path | str | None = None) -> dict[str, Any]:
    """Run every shared capability parity vector through the Python state machine.

    Returns ``{"total", "passed", "failed": [...], "results": [...]}``.
    """
    target = Path(path) if path is not None else CAPABILITY_PARITY_VECTORS_PATH
    try:
        cases = _load_capability_cases(target)
    except (ValueError, OSError) as exc:
        issue = "unreadable vectors" if isinstance(exc, OSError) else str(exc)
        return {"total": 0, "passed": 0, "failed": [{"id": "capability_parity_vectors", "error": issue}], "results": []}
    passed = 0
    failed: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for vector in cases:
        vid = vector["id"]
        now = vector["now"]
        ledger = vector["ledger"]
        request = vector["request"]

        # The offline adapter indexes token/agent labels as plain strings. The
        # Rust parity test maps the same labels to real addresses.
        opening = _parse_int(vector["vault_balance"])
        amount = _parse_int(request["amount"])
        adapter = InMemoryCapabilityLedger(
            token=str(vector.get("vault_token", "vault_token")),
            paused=vector["paused"],
            ledger=ledger,
            now=now,
            vault_balance=opening,
        )
        policy_data = vector.get("policy")
        if vector.get("registered") and policy_data:
            adapter.set_policy("agent", Policy.from_dict(policy_data))
        spent_today = _parse_int(vector["spent_today"])
        if spent_today != 0:
            adapter.set_daily_bucket("agent", vector["spent_day"], spent_today)

        cap_data = vector.get("capability")
        if vector.get("capability_registered") and cap_data:
            cap = Capability.from_dict(cap_data)
            # Inject directly: registration validation is covered by unit tests,
            # the parity vectors isolate the spend decision.
            adapter.inject_capability(cap, consumed=vector["nullifier_consumed"])

        consumed_before = adapter.is_nullifier_consumed(request["cap_id"])
        decision = adapter.spend_with_capability(
            agent=request["agent"],
            merchant=request["merchant"],
            amount=amount,
            cap_id=request["cap_id"],
            intent_hash=request["intent_hash"],
        )
        expect = vector["expect"]
        if "error" in expect:
            ok = decision.error == expect["error"]
            actual: dict[str, Any] = {"error": decision.error}
        else:
            nullifier_after = adapter.is_nullifier_consumed(request["cap_id"])
            ok = (
                decision.error is None
                and decision.approved == expect["approved"]
                and decision.reason == expect["reason"]
                and decision.spent_today == _parse_int(expect["spent_today"])
                and decision.daily_remaining == _parse_int(expect["daily_remaining"])
                and decision.day == expect["day"]
                and nullifier_after == expect["nullifier_after"]
            )
            actual = {
                "approved": decision.approved,
                "reason": decision.reason,
                "spent_today": str(decision.spent_today),
                "daily_remaining": str(decision.daily_remaining),
                "day": decision.day,
                "nullifier_after": nullifier_after,
            }
        paid = amount if expect.get("approved") else 0
        if (adapter.vault_balance() != opening - paid
                or adapter.paid_out != ({request["merchant"]: paid} if paid else {})):
            ok = False
            actual["balance_mismatch"] = True
        if "error" in expect and adapter.is_nullifier_consumed(request["cap_id"]) != consumed_before:
            ok = False
            actual["nullifier_changed"] = True
        if ok:
            passed += 1
        else:
            failed.append({"id": vid, "expected": expect, "actual": actual})
        results.append({"id": vid, "passed": ok, "decision": actual})

    return {"total": len(cases), "passed": passed, "failed": failed, "results": results}
