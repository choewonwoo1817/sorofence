"""Input validation shared by the console API, the x402 merchant and the middleware.

Stellar StrKey identifiers carry a CRC16 checksum, so a typo, truncated id or
arbitrary string is rejected at the HTTP boundary before it is sent to Soroban
RPC. All limits below are explicit so request handlers never hand unbounded
user input to the SDK or the RPC client.
"""

from __future__ import annotations

import re
from typing import Any

# Stellar StrKey lengths: G... account ids and C... contract ids are 56 chars.
STRKEY_LENGTH = 56
MAX_ID_LOOKUP_CHARS = 64
MAX_AMOUNT_TEXT_LENGTH = 32
MAX_RESOURCE_KEY_CHARS = 80
MAX_ALIAS_CHARS = 32

AMOUNT_PATTERN = re.compile(r"^-?[0-9]{1,18}(?:\.[0-9]{1,7})?\Z")
TX_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}\Z")
ALIAS_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}\Z")
RESOURCE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}\Z")
# Challenge nonces are 32 lowercase hex chars (secrets.token_hex(16)); accept a
# slightly wider URL-safe token alphabet for clients that bring their own nonce.
NONCE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")


class ValidationError(ValueError):
    """Invalid client input; ``code`` is intended for the structured error payload."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def is_valid_contract_id(value: Any) -> bool:
    from stellar_sdk import StrKey

    return (
        isinstance(value, str)
        and len(value) == STRKEY_LENGTH
        and value.startswith("C")
        and StrKey.is_valid_contract(value)
    )


def is_valid_account_id(value: Any) -> bool:
    from stellar_sdk import StrKey

    return (
        isinstance(value, str)
        and len(value) == STRKEY_LENGTH
        and value.startswith("G")
        and StrKey.is_valid_ed25519_public_key(value)
    )


def validate_contract_id(value: Any, *, field: str = "contract_id") -> str:
    if not is_valid_contract_id(value):
        raise ValidationError("invalid_contract_id", f"{field} must be a valid Stellar contract address (C..., 56 chars)")
    return value


def validate_account_id(value: Any, *, field: str = "account_id") -> str:
    if not is_valid_account_id(value):
        raise ValidationError("invalid_account_id", f"{field} must be a valid Stellar account address (G..., 56 chars)")
    return value


def is_valid_alias(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= MAX_ALIAS_CHARS and bool(ALIAS_PATTERN.match(value))


def validate_lookup_key(value: Any, *, field: str = "agent") -> str:
    """Validate an agent/merchant selector: a Stellar account id (G...) or a short alias."""
    if not isinstance(value, str) or len(value) > MAX_ID_LOOKUP_CHARS:
        raise ValidationError("invalid_lookup_key", f"{field} must be an account address or a short identifier")
    if len(value) == STRKEY_LENGTH:
        if not is_valid_account_id(value):
            raise ValidationError("invalid_lookup_key", f"{field} is not a valid Stellar account address")
        return value
    if not is_valid_alias(value):
        raise ValidationError("invalid_lookup_key", f"{field} must match [a-z0-9-] and be at most {MAX_ALIAS_CHARS} chars")
    return value


def normalize_tx_hash(value: Any) -> str:
    """Return the lowercase 64-hex transaction hash; raise ValidationError otherwise."""
    if not isinstance(value, str):
        raise ValidationError("invalid_tx_hash", "tx_hash must be a 64-character hexadecimal transaction hash")
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) != 64 or not TX_HASH_PATTERN.match(text):
        raise ValidationError("invalid_tx_hash", "tx_hash must be a 64-character hexadecimal transaction hash")
    return text


def validate_amount_text(value: Any, *, field: str = "amount") -> str:
    """Validate the plain decimal representation shared with the browser."""
    text = str(value).strip() if value is not None else ""
    if not text or len(text) > MAX_AMOUNT_TEXT_LENGTH or not AMOUNT_PATTERN.match(text):
        raise ValidationError(
            "invalid_amount",
            f"{field} must be a decimal number with at most 18 integer and 7 fractional digits",
        )
    return text


def amount_to_units(value: Any, *, field: str = "amount", decimals: int = 7, signed: bool = False) -> int:
    """Convert plain decimal input without depending on the caller's Decimal context."""
    text = validate_amount_text(value, field=field)
    if type(decimals) is not int or not 0 <= decimals <= 38:
        raise ValidationError("invalid_amount", "Token decimals must be an integer between 0 and 38")
    whole, _, fraction = text.removeprefix("-").partition(".")
    if fraction[decimals:].strip("0"):
        raise ValidationError("invalid_amount", f"{field} has more than {decimals} decimal places")
    units = int(whole + fraction[:decimals].ljust(decimals, "0"))
    if text.startswith("-") and units:
        if not signed:
            raise ValidationError("invalid_amount", f"{field} must be non-negative")
        return -units
    return units


def validate_resource_id(value: Any) -> str:
    if not isinstance(value, str) or len(value) > MAX_RESOURCE_KEY_CHARS or not RESOURCE_ID_PATTERN.match(value):
        raise ValidationError("invalid_resource_id", "resource id must match [a-z0-9-] and be at most 40 chars")
    return value


def validate_nonce(value: Any, *, field: str = "nonce") -> str:
    """Bound a payment nonce before it reaches the registry lookup."""
    if not isinstance(value, str) or not NONCE_PATTERN.match(value):
        raise ValidationError("invalid_nonce", f"{field} must be 1-128 characters of [A-Za-z0-9_-]")
    return value
