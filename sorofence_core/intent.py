"""Canonical intent commitment (SHA-256 over deterministic canonical JSON).

A capability binds the authority to act to *exact intent*: which merchant, which
resource, which action, how many units, at what maximum unit price, in which
currency, for which task. The commitment is::

    intent_hash = SHA-256(canonical_json({
        action, currency, max_unit_price, merchant, qty, resource, task_id
    }))

Canonicalisation rules (version ``intent.v1``):

* exactly the seven fields above, no extra/unknown fields (fail closed);
* JSON object with keys sorted lexicographically, separators ``,`` and ``:``
  with no whitespace, UTF-8 without ASCII escaping (``ensure_ascii=False``);
* ``merchant``, ``resource``, ``action``, ``currency``, ``task_id`` are
  non-empty strings kept verbatim (no case-folding, no Unicode normalisation —
  callers must normalise upstream if they want Unicode-insensitive matching);
* ``qty`` and ``max_unit_price`` are integers (``bool`` rejected); ``qty`` must
  be positive, ``max_unit_price`` non-negative token base units. Each field
  must fit a signed 128-bit integer, matching the Node SDK.

The hash is computed off-chain by the client and passed to the Soroban
contract as ``BytesN<32>``; ``spend_with_capability`` compares it byte-for-byte
with the value registered in the capability. Any swap of merchant, resource,
action, quantity or price yields a different ``intent_hash`` and is rejected
with ``IntentMismatch`` even when the merchant is allowlisted and the amount is
below every spending cap.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from .policy import I128_MAX

INTENT_FIELDS = ("merchant", "resource", "action", "qty", "max_unit_price", "currency", "task_id")
_STRING_FIELDS = ("merchant", "resource", "action", "currency", "task_id")
SORTED_FIELDS = tuple(sorted(INTENT_FIELDS))


class IntentError(ValueError):
    """The intent object is malformed or fails canonicalisation."""


def _require_str(data: dict[str, Any], field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str):
        raise IntentError(f"intent field {field!r} must be a string")
    if not value.strip():
        raise IntentError(f"intent field {field!r} must be non-empty")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise IntentError(f"intent field {field!r} contains invalid UTF-8 / lone surrogate") from exc
    return value


def _require_int(data: dict[str, Any], field: str, *, minimum: int) -> int:
    value = data.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        raise IntentError(f"intent field {field!r} must be an integer")
    if value > I128_MAX:
        raise IntentError(f"intent field {field!r} must fit a signed 128-bit integer")
    if value < minimum:
        raise IntentError(f"intent field {field!r} must be >= {minimum}")
    return value


def normalize_intent(data: dict[str, Any] | Intent) -> dict[str, Any]:
    """Validate an intent dict and return the canonical seven-field mapping."""
    if isinstance(data, Intent):
        data = data.to_dict()
    if not isinstance(data, dict):
        raise IntentError("intent must be an object")
    if not all(isinstance(key, str) for key in data):
        raise IntentError("intent field names must be strings")
    unknown = sorted(set(data) - set(INTENT_FIELDS))
    if unknown:
        raise IntentError(f"unexpected intent field(s): {', '.join(unknown)}")
    missing = [field for field in INTENT_FIELDS if field not in data]
    if missing:
        raise IntentError(f"missing intent field(s): {', '.join(missing)}")
    normalized: dict[str, Any] = {}
    for field in _STRING_FIELDS:
        normalized[field] = _require_str(data, field)
    normalized["qty"] = _require_int(data, "qty", minimum=1)
    normalized["max_unit_price"] = _require_int(data, "max_unit_price", minimum=0)
    return normalized


def canonical_intent_json(intent: dict[str, Any] | Intent) -> str:
    """Deterministic canonical JSON string for an intent."""
    normalized = normalize_intent(intent)
    ordered = {field: normalized[field] for field in SORTED_FIELDS}
    return json.dumps(ordered, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def intent_hash_bytes(intent: dict[str, Any] | Intent) -> bytes:
    """32-byte SHA-256 commitment to the canonical intent."""
    return hashlib.sha256(canonical_intent_json(intent).encode("utf-8")).digest()


def intent_hash(intent: dict[str, Any] | Intent) -> str:
    """Lowercase 64-hex SHA-256 commitment to the canonical intent."""
    return intent_hash_bytes(intent).hex()


@dataclass(frozen=True)
class Intent:
    """Typed view of one canonical payment/action intent."""

    merchant: str
    resource: str
    action: str
    qty: int
    max_unit_price: int
    currency: str
    task_id: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Intent:
        normalized = normalize_intent(data)
        return cls(**{field: normalized[field] for field in SORTED_FIELDS})

    def to_dict(self) -> dict[str, Any]:
        return {field: getattr(self, field) for field in SORTED_FIELDS}

    def canonical_json(self) -> str:
        return canonical_intent_json(self)

    def commitment_bytes(self) -> bytes:
        return intent_hash_bytes(self)

    def commitment_hex(self) -> str:
        return intent_hash(self)


def is_intent_hash(value: Any) -> bool:
    """Accept a 64-character hexadecimal commitment in either case."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdefABCDEF" for ch in value)


def verify_intent_hash(intent: dict[str, Any] | Intent, claimed: str) -> bool:
    """Constant-time comparison of a claimed hash with the canonical intent hash."""
    if not is_intent_hash(claimed):
        return False
    return hmac.compare_digest(intent_hash(intent), claimed.lower())


def intent_diff(expected: dict[str, Any] | Intent, actual: dict[str, Any] | Intent) -> dict[str, Any]:
    """Field-by-field proof that two intents differ (for consoles and audit logs).

    Returns ``{"matches": bool, "expected_hash", "actual_hash", "fields": [...]}``
    where each entry of ``fields`` is a changed field with its expected/actual
    values.
    """
    exp = normalize_intent(expected)
    act = normalize_intent(actual)
    exp_hash = intent_hash(exp)
    act_hash = intent_hash(act)
    changed: list[dict[str, Any]] = []
    for field in INTENT_FIELDS:
        if exp[field] != act[field]:
            changed.append({"field": field, "expected": exp[field], "actual": act[field]})
    return {
        "matches": exp_hash == act_hash,
        "expected_hash": exp_hash,
        "actual_hash": act_hash,
        "fields": changed,
    }


def intent_for_x402(
    *,
    resource_id: str,
    merchant: str,
    amount_base_units: int,
    task_id: str,
    currency: str = "XLM",
    action: str = "x402.purchase",
    qty: int = 1,
) -> Intent:
    """Convenience constructor for an x402 resource purchase intent.

    ``max_unit_price`` is the quoted amount in token base units (7 decimals for
    XLM on Stellar); ``qty`` defaults to 1 and ``task_id`` usually carries the
    x402 challenge nonce or the agent task id.
    """
    return Intent.from_dict({
        "merchant": merchant,
        "resource": resource_id,
        "action": action,
        "qty": qty,
        "max_unit_price": amount_base_units,
        "currency": currency,
        "task_id": task_id,
    })
