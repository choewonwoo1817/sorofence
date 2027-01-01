"""Pure base-policy decision function (mirror of the Soroban contract).

This is the canonical Python home of the rules implemented in
``contracts/orbitguard-policy/src/policy.rs::evaluate_rules``. ``console.preflight``
re-exports these names for continuity; the shared parity vectors in
``shared/parity_vectors.json`` hold both implementations to the contract.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

DAY_SECONDS = 86_400
I128_MAX = (1 << 127) - 1
I128_MIN = -(1 << 127)

# Deny reasons, in the same order/precedence as the Rust DenyReason enum.
DENY_REASONS = (
    "None",
    "VaultPaused",
    "AgentNotRegistered",
    "AgentRevoked",
    "PolicyExpired",
    "MerchantNotAllowed",
    "AmountExceedsPerTx",
    "AmountExceedsDailyLimit",
    "VaultInsufficient",
)


def _integer(value: Any, name: str) -> int:
    """Parse serialized contract integers without truncation or boolean coercion."""
    if type(value) is int:
        return value
    if isinstance(value, str):
        digits = value.removeprefix("-")
        if digits.isascii() and digits.isdecimal():
            return int(value)
    raise ValueError(f"{name} must be a base-10 integer")


@dataclass(frozen=True)
class Policy:
    """Mirror of the contract's Policy struct (amounts are token base units)."""

    active: bool
    per_tx_limit: int
    daily_limit: int
    allowed_merchants: tuple[str, ...]
    expires_at: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        active = data.get("active", True)
        merchants = data.get("allowed_merchants", [])
        if not isinstance(active, bool):
            raise ValueError("active must be a boolean")
        if not isinstance(merchants, (list, tuple)) or not all(isinstance(m, str) for m in merchants):
            raise ValueError("allowed_merchants must be a list of strings")
        return cls(
            active=active,
            per_tx_limit=_integer(data["per_tx_limit"], "per_tx_limit"),
            daily_limit=_integer(data["daily_limit"], "daily_limit"),
            allowed_merchants=tuple(merchants),
            expires_at=_integer(data.get("expires_at", 0), "expires_at"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "per_tx_limit": str(self.per_tx_limit),
            "daily_limit": str(self.daily_limit),
            "allowed_merchants": list(self.allowed_merchants),
            "expires_at": self.expires_at,
        }

    def validate(self, now: int) -> str | None:
        """Mirror of validate_policy; returns an Error name or None."""
        if self.per_tx_limit <= 0:
            return "InvalidPolicy"
        if not self.per_tx_limit <= self.daily_limit <= I128_MAX:
            return "InvalidPolicy"
        if len(self.allowed_merchants) > 32:
            return "TooManyMerchants"
        if self.expires_at != 0 and not now < self.expires_at < (1 << 64):
            return "InvalidPolicy"
        return None


@dataclass(frozen=True)
class Decision:
    """Result of a preflight evaluation (mirrors the contract's SpendReceipt)."""

    approved: bool
    reason: str
    spent_today: int
    daily_remaining: int
    day: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "reason": self.reason,
            "spent_today": str(self.spent_today),
            "daily_remaining": str(self.daily_remaining),
            "day": self.day,
            "error": self.error,
        }


def remaining_of(daily_limit: int, spent: int) -> int:
    """Never-negative remainder, same as remaining_of() in the contract."""
    remaining = daily_limit - spent
    return remaining if remaining > 0 else 0


_remaining_of = remaining_of  # backwards-compatible private alias


def valid_spend_amount(amount: object) -> bool:
    """Payment amounts are positive integer token base units in the Soroban i128 range."""
    return type(amount) is int and 0 < amount <= I128_MAX


def evaluate_rules(
    *,
    paused: bool,
    policy: Policy | None,
    spent_day: int,
    spent_today: int,
    vault_balance: int,
    now: int,
    merchant: str,
    amount: int,
) -> Decision:
    """Pure decision function — exact mirror of the contract's evaluate_rules.

    Check precedence (the first failing check decides the reason):
      1. vault paused
      2. agent not registered
      3. agent revoked (active == false)
      4. policy expired (expires_at != 0 and now > expires_at)
      5. merchant not in allowlist
      6. amount > per-transaction limit
      7. amount + spent today > daily limit (also on i128 overflow)
      8. vault balance < amount
    """
    today = now // DAY_SECONDS
    if not valid_spend_amount(amount):
        return Decision(False, "InvalidAmount", 0, 0, today, error="InvalidAmount")
    if paused:
        return Decision(False, "VaultPaused", 0, 0, today)
    if policy is None:
        return Decision(False, "AgentNotRegistered", 0, 0, today)

    spent = spent_today if spent_day == today else 0
    remaining = remaining_of(policy.daily_limit, spent)
    if not policy.active:
        return Decision(False, "AgentRevoked", spent, remaining, today)
    if policy.expires_at != 0 and now > policy.expires_at:
        return Decision(False, "PolicyExpired", spent, remaining, today)
    if merchant not in policy.allowed_merchants:
        return Decision(False, "MerchantNotAllowed", spent, remaining, today)
    if amount > policy.per_tx_limit:
        return Decision(False, "AmountExceedsPerTx", spent, remaining, today)
    projected = spent + amount
    if projected > I128_MAX:
        return Decision(False, "AmountExceedsDailyLimit", spent, remaining, today)
    if projected > policy.daily_limit:
        return Decision(False, "AmountExceedsDailyLimit", spent, remaining, today)
    if vault_balance < amount:
        return Decision(False, "VaultInsufficient", spent, remaining, today)
    return Decision(True, "None", projected, remaining_of(policy.daily_limit, projected), today)
