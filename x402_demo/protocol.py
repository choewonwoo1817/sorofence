"""Wire types for the x402 v2 HTTP transport.

References:
  * x402 v2 HTTP transport: specs/transports-v2/http.md
    (PAYMENT-REQUIRED / PAYMENT-SIGNATURE / PAYMENT-RESPONSE headers, base64 JSON)
  * x402 `exact` scheme on Stellar: specs/schemes/exact/scheme_exact_stellar.md
    (CAIP-2 network ``stellar:testnet``, atomic-unit amounts, SEP-41 asset id)

SoroFence uses ``PaymentPayload.payload.txHash`` to identify a settled payment.
The vault supports ordinary spending and a capability bound to an approved
order. The standard x402 headers carry the challenge and response. The wire
keys ``extra`` and ``extensions.orbitguard`` carry the vault-specific fields.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from collections.abc import Mapping
from typing import Any

from .validation import ValidationError, is_valid_account_id, normalize_tx_hash, validate_nonce

MAX_HEADER_BYTES = 8192

X402_VERSION = 2
SCHEME = "exact"
NETWORK = "stellar:testnet"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
ASSET_SYMBOL = "XLM"
ASSET_DECIMALS = 7
# Native XLM Stellar Asset Contract on testnet (SEP-41 asset id used by x402).
XLM_SAC = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"

HEADER_REQUIRED = "PAYMENT-REQUIRED"  # server -> client, base64 PaymentRequired
HEADER_SIGNATURE = "PAYMENT-SIGNATURE"  # client -> server, base64 PaymentPayload
HEADER_RESPONSE = "PAYMENT-RESPONSE"  # server -> client, base64 SettlementResponse

# v1 and convenience aliases accepted on input / mirrored on output.
LEGACY_PAYMENT = "X-PAYMENT"
LEGACY_RESPONSE = "X-PAYMENT-RESPONSE"
HEADER_TX = "X-Payment-Tx"
HEADER_PROOF = "X-Payment-Proof"
HEADER_NONCE = "X-Payment-Nonce"
HEADER_AGENT = "X-Payment-Agent"

EXPOSE_HEADERS = f"{HEADER_REQUIRED}, {HEADER_RESPONSE}, {LEGACY_RESPONSE}"
ALLOW_HEADERS = (
    f"{HEADER_SIGNATURE}, {LEGACY_PAYMENT}, {HEADER_PROOF}, {HEADER_TX}, "
    f"{HEADER_NONCE}, {HEADER_AGENT}, Content-Type"
)


class ProtocolError(ValueError):
    """Raised when a payment header cannot be decoded."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def encode_header(obj: Mapping[str, Any]) -> str:
    """Serialize a protocol object into a base64 header value."""
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def decode_header(value: str) -> dict[str, Any]:
    """Decode a base64 JSON header value into a dict."""
    if not isinstance(value, str):
        raise ProtocolError("invalid_payment_payload", "header value must be text")
    text = value.strip()
    if not text:
        raise ProtocolError("invalid_payment_payload", "empty header value")
    if len(text) > MAX_HEADER_BYTES:
        raise ProtocolError("invalid_payment_payload", "header value exceeds 8 KiB")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError("invalid_payment_payload", "header is not valid base64") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("invalid_payment_payload", "header is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ProtocolError("invalid_payment_payload", "header JSON must be an object")
    return data


def build_requirement(
    *,
    amount: str,
    pay_to: str,
    contract_id: str,
    nonce: str,
    expires_at: int,
    merchant_id: str,
    max_timeout_seconds: int = 300,
) -> dict[str, Any]:
    """PaymentRequirements entry for one paid resource."""
    return {
        "scheme": SCHEME,
        "network": NETWORK,
        "amount": str(amount),
        "asset": XLM_SAC,
        "payTo": pay_to,
        "maxTimeoutSeconds": int(max_timeout_seconds),
        "extra": {
            "areFeesSponsored": False,
            "assetSymbol": ASSET_SYMBOL,
            "assetDecimals": ASSET_DECIMALS,
            "contract_id": contract_id,
            "merchant_id": merchant_id,
            "nonce": nonce,
            "expires_at": int(expires_at),
            "settlement": "orbitguard-policy-vault",
            "soroban_method": "spend(agent, merchant, amount)",
        },
    }


def build_payment_required(
    *,
    resource_url: str,
    resource_id: str,
    description: str,
    requirement: dict[str, Any],
    error: str | None = "PAYMENT-SIGNATURE header is required",
) -> dict[str, Any]:
    """PaymentRequired object (x402 v2, section 5.1)."""
    extra = requirement.get("extra", {})
    return {
        "x402Version": X402_VERSION,
        "error": error,
        "resource": {
            "url": resource_url,
            "description": description,
            "mimeType": "application/json",
            "serviceName": "SoroFence x402 merchants",
            "tags": ["x402", "stellar", "orbitguard", resource_id],
        },
        "accepts": [requirement],
        "extensions": {
            "orbitguard": {
                "contract_id": extra.get("contract_id"),
                "merchant_id": extra.get("merchant_id"),
                "merchant": requirement.get("payTo"),
                "nonce": extra.get("nonce"),
                "expires_at": extra.get("expires_at"),
                "required_event": "SpendApproved",
                "denied_event": "SpendDenied",
                "verify": "Soroban RPC getTransaction + contract events",
            }
        },
    }


def build_payment_payload(
    *,
    resource_url: str,
    description: str,
    requirement: dict[str, Any],
    tx_hash: str,
    agent: str,
) -> dict[str, Any]:
    """PaymentPayload for a SoroFence vault payment."""
    extra = requirement.get("extra", {})
    return {
        "x402Version": X402_VERSION,
        "resource": {
            "url": resource_url,
            "description": description,
            "mimeType": "application/json",
        },
        "accepted": requirement,
        "payload": {
            "txHash": tx_hash,
            "agent": agent,
            "nonce": extra.get("nonce"),
            "settlement": "orbitguard-policy-vault",
        },
    }


def build_settlement_response(
    *,
    success: bool,
    transaction: str = "",
    payer: str | None = None,
    error_reason: str | None = None,
) -> dict[str, Any]:
    """SettlementResponse object carried in PAYMENT-RESPONSE."""
    body: dict[str, Any] = {
        "success": bool(success),
        "transaction": transaction or "",
        "network": NETWORK,
        "payer": payer or "",
    }
    if not success and error_reason:
        body["errorReason"] = error_reason
    return body


class PaymentHeaders(dict):
    """Normalized payment proof extracted from request headers."""

    @property
    def tx_hash(self) -> str:
        return self.get("tx_hash", "")

    @property
    def nonce(self) -> str:
        return self.get("nonce", "")

    @property
    def agent(self) -> str | None:
        return self.get("agent")

    @property
    def accepted(self) -> dict[str, Any] | None:
        return self.get("accepted")

    @property
    def source(self) -> str:
        return self.get("source", "")


def _header(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive header lookup over any mapping."""
    if name in headers:
        return headers[name]
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _clean_hash(value: Any) -> str:
    try:
        return normalize_tx_hash(value)
    except ValidationError as exc:
        raise ProtocolError("invalid_payment_payload", "txHash must be a 64-character hex transaction hash") from exc


def _require_nonce(value: Any) -> str:
    """Payment nonces must be short URL-safe tokens (bounds the registry lookup)."""
    if not isinstance(value, str) or not value:
        raise ProtocolError("invalid_payment_payload", "payment nonce must be a non-empty string")
    try:
        return validate_nonce(value)
    except ValidationError as exc:
        raise ProtocolError("invalid_payment_payload", exc.detail) from exc


def _require_agent(value: Any) -> str:
    """The payer agent address is mandatory: it is compared with the event agent on-chain."""
    if not isinstance(value, str) or not value:
        raise ProtocolError("invalid_payment_payload", "payload.agent is required")
    try:
        if not is_valid_account_id(value):
            raise ProtocolError("invalid_payment_payload", "payload.agent must be a valid Stellar account address")
    except ValidationError as exc:
        raise ProtocolError("invalid_payment_payload", "payload.agent must be a valid Stellar account address") from exc
    return value


def extract_payment_proof(headers: Mapping[str, str]) -> PaymentHeaders | None:
    """Read the payment proof from request headers.

    Accepted, in priority order:
      1. PAYMENT-SIGNATURE (x402 v2, base64 PaymentPayload)
      2. X-PAYMENT (x402 v1 alias, base64 PaymentPayload)
      3. X-Payment-Proof (base64 JSON: PaymentPayload or {txHash, nonce, agent})
      4. X-Payment-Tx (raw 64-hex tx hash) + X-Payment-Nonce + X-Payment-Agent

    Every form must name the payer agent (``payload.agent`` or, for the raw
    ``X-Payment-Tx`` form, the ``X-Payment-Agent`` header); the verifier compares
    it with the ``agent`` recorded in the on-chain SpendApproved/SpendDenied event.

    Returns None when no payment header is present. Raises ProtocolError when a
    header is present but malformed.
    """
    sig = _header(headers, HEADER_SIGNATURE)
    src = "PAYMENT-SIGNATURE"
    if sig is None:
        sig = _header(headers, LEGACY_PAYMENT)
        src = "X-PAYMENT"
    if sig is not None:
        obj = decode_header(sig)
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
        tx_hash = payload.get("txHash") or payload.get("tx_hash") or payload.get("transaction")
        if not tx_hash:
            raise ProtocolError("invalid_payment_payload", "payload.txHash is required")
        raw_accepted = obj.get("accepted")
        if raw_accepted is not None and not isinstance(raw_accepted, dict):
            raise ProtocolError("invalid_payment_payload", "accepted must be an object")
        accepted = raw_accepted
        raw_extra = accepted.get("extra") if isinstance(accepted, dict) else None
        extra = raw_extra if isinstance(raw_extra, dict) else {}
        nonce = payload.get("nonce") or extra.get("nonce") or _header(headers, HEADER_NONCE)
        if not nonce:
            raise ProtocolError("invalid_payment_payload", "payment nonce is required")
        agent = _require_agent(payload.get("agent"))
        return PaymentHeaders(
            tx_hash=_clean_hash(tx_hash),
            nonce=_require_nonce(nonce),
            agent=agent,
            accepted=accepted,
            source=src,
        )

    proof = _header(headers, HEADER_PROOF)
    if proof is not None:
        obj = decode_header(proof)
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
        tx_hash = payload.get("txHash") or payload.get("tx_hash") or payload.get("transaction")
        if not tx_hash:
            raise ProtocolError("invalid_payment_payload", "payment proof has no txHash")
        raw_accepted = obj.get("accepted")
        if raw_accepted is not None and not isinstance(raw_accepted, dict):
            raise ProtocolError("invalid_payment_payload", "accepted must be an object")
        accepted = raw_accepted
        raw_extra = accepted.get("extra") if isinstance(accepted, dict) else None
        extra = raw_extra if isinstance(raw_extra, dict) else {}
        nonce = payload.get("nonce") or extra.get("nonce") or _header(headers, HEADER_NONCE)
        if not nonce:
            raise ProtocolError("invalid_payment_payload", "payment proof has no nonce")
        agent = _require_agent(payload.get("agent") or obj.get("agent") or _header(headers, HEADER_AGENT))
        return PaymentHeaders(
            tx_hash=_clean_hash(tx_hash),
            nonce=_require_nonce(nonce),
            agent=agent,
            accepted=accepted,
            source="X-Payment-Proof",
        )

    tx_header = _header(headers, HEADER_TX)
    if tx_header is not None:
        nonce = _header(headers, HEADER_NONCE)
        if not nonce:
            raise ProtocolError("invalid_payment_payload", "X-Payment-Tx requires X-Payment-Nonce")
        agent = _require_agent(_header(headers, HEADER_AGENT))
        return PaymentHeaders(
            tx_hash=_clean_hash(tx_header),
            nonce=_require_nonce(nonce),
            agent=agent,
            accepted=None,
            source="X-Payment-Tx",
        )

    return None


def now_seconds() -> int:
    return int(time.time())
