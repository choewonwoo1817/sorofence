"""On-chain verification of a SoroFence x402 settlement transaction.

Given a settlement tx hash presented by a client, the verifier reads the
transaction and its contract events from Soroban RPC. For vault payments it checks:

  1. the transaction exists and its status is SUCCESS
  2. the configured vault emitted SpendApproved or SpendDenied
  3. the settlement transaction closed inside the challenge window
     (``issued_at .. expires_at + MAX_CLOCK_SKEW_SECONDS``)
  4. the event merchant equals the requirement's ``payTo``
  5. the event amount equals the requirement's ``amount`` (atomic units)
  6. the requirement's asset equals the vault token (native XLM SAC)
  7. the payload's mandatory ``agent`` equals the event's ``agent``

An order-bound challenge also requires a matching CapabilitySpent event.
SpendDenied maps to HTTP 403 with the contract's reason. For other challenges,
``exact_transfer`` checks a direct token transfer and ``auto`` can check a
transfer when there are no vault spend events. The merchant checks nonce
and transaction reuse in ``registry.X402State``.

Optional multi-RPC cross-check (``SOROFENCE_EXTRA_RPC_URLS``): when one or more
comma-separated Soroban RPC URLs are configured, every settlement transaction is
re-read from each extra endpoint and its ``status``, ``ledger`` and
``created_at`` and normalized payment events are compared with the primary endpoint's answer. Any disagreement
returns ``402 rpc_mismatch`` (and an unreachable extra endpoint returns
``503 rpc_unavailable``) instead of trusting a single possibly-split RPC view.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sorofence_core.settings import setting

from .catalog import BoundResource, X402Config
from .protocol import XLM_SAC, PaymentHeaders
from .rpc import ContractCallError, RpcError, SorobanRpcClient

logger = logging.getLogger(__name__)

EXTRA_RPC_ENV = "SOROFENCE_EXTRA_RPC_URLS"

# The challenge is valid from issue to expiry; the settlement transaction's
# ledger close time (``created_at``) must fall inside that window, allowing a
# small skew for ledger/RPC clock drift.
MAX_CLOCK_SKEW_SECONDS = 60

POLICY_ERROR_REASON = {
    "VaultPaused": "policy_vault_paused",
    "AgentNotRegistered": "policy_agent_not_registered",
    "AgentRevoked": "policy_agent_revoked",
    "PolicyExpired": "policy_expired",
    "MerchantNotAllowed": "policy_merchant_not_allowed",
    "AmountExceedsPerTx": "policy_amount_exceeds_per_tx",
    "AmountExceedsDailyLimit": "policy_amount_exceeds_daily_limit",
    "VaultInsufficient": "policy_vault_insufficient",
    # single-use capability / intent-binding denials (deterministic, never silent)
    "CapabilityNotFound": "policy_capability_not_found",
    "CapabilityRevoked": "policy_capability_revoked",
    "CapabilityExpired": "policy_capability_expired",
    "CapabilityReplayed": "policy_capability_replayed",
    "IntentMismatch": "policy_intent_mismatch",
    "CapabilityAgentMismatch": "policy_capability_agent_mismatch",
    "CapabilityMerchantMismatch": "policy_capability_merchant_mismatch",
    "CapabilityTokenMismatch": "policy_capability_token_mismatch",
    "CapabilityAmountExceeds": "policy_capability_amount_exceeds",
    # autonomous circuit breaker & cascading A2A delegation denials
    "AgentQuarantined": "policy_agent_quarantined",
    "CapabilityParentRevoked": "policy_capability_parent_revoked",
    # on-chain canary trap
    "CanaryTriggered": "policy_canary_triggered",
    # Merkle-Blind private allowlist & Tier-2 semantic firewall co-signer
    "MerkleProofInvalid": "policy_merkle_proof_invalid",
    "CosignerRequired": "policy_cosigner_required",
    "CosignerExpired": "policy_cosigner_expired",
    "CosignerReplayed": "policy_cosigner_replayed",
    "ImmuneBlocked": "policy_immune_blocked",
}


FAILURE_HTTP = {
    "tx_not_found": 402,
    "tx_failed": 402,
    "rpc_unavailable": 503,
    "rpc_mismatch": 402,
    "no_policy_event": 402,
    "event_contract_mismatch": 402,
    "merchant_mismatch": 402,
    "amount_mismatch": 402,
    "asset_mismatch": 402,
    "agent_mismatch": 402,
    "tx_time_mismatch": 402,
    "requirement_mismatch": 402,
    "capability_mismatch": 402,
    "intent_mismatch": 402,
    "policy_denied": 403,
}


@dataclass
class VerificationOutcome:
    ok: bool
    code: str
    http_status: int
    detail: str
    error_reason: str | None = None
    checks: list[dict[str, Any]] = field(default_factory=list)
    receipt: dict[str, Any] | None = None
    tx: dict[str, Any] | None = None
    event: dict[str, Any] | None = None
    denied_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "code": self.code,
            "http_status": self.http_status,
            "error_reason": self.error_reason,
            "detail": self.detail,
            "denied_reason": self.denied_reason,
            "checks": self.checks,
            "receipt": self.receipt,
            "tx": self.tx,
            "event": self.event,
        }


def short_addr(value: str | None) -> str:
    text = str(value or "")
    if len(text) <= 14:
        return text or "—"
    return f"{text[:6]}…{text[-6:]}"


def parse_extra_rpc_urls(raw: str | None, *, primary_url: str | None = None) -> list[str]:
    """Parse ``SOROFENCE_EXTRA_RPC_URLS`` (comma-separated http/https RPC endpoints).

    Empty entries are ignored and the primary endpoint is dropped if repeated.
    A malformed entry raises ``ValueError`` so a typo cannot silently disable the
    cross-check.
    """
    urls: list[str] = []
    primary = (primary_url or "").rstrip("/")
    for part in (raw or "").split(","):
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in part):
            raise ValueError("Invalid extra RPC URL")
        url = part.strip(" ")
        if not url:
            continue
        if not url.startswith(("http://", "https://")) or len(url) > 512:
            raise ValueError(f"{EXTRA_RPC_ENV} entries must be http(s) URLs of at most 512 chars")
        parsed = urlsplit(url)
        host = (parsed.hostname or "").rstrip(".")
        if (not host or parsed.username is not None or parsed.fragment or parsed.port == 0
                or any(ch.isspace() or ch == chr(92) for ch in url)):
            raise ValueError("Invalid extra RPC URL")
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            tld = host.rsplit(".", 1)[-1]
            if ("." not in host or len(host) > 253
                    or tld in {"localhost", "local", "internal", "arpa", "lan", "home", "corp", "onion"}
                    or not re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}", tld)
                    or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                           for label in host.split("."))):
                raise ValueError("Expected a public RPC hostname") from None
        else:
            if (not addr.is_global or addr.is_multicast
                    or (addr.version == 6 and (addr.ipv4_mapped is not None
                        or addr in ipaddress.IPv6Network("64:ff9b::/96")
                        or addr in ipaddress.IPv6Network("64:ff9b:1::/48")))):
                raise ValueError("Expected a public RPC address")
        norm_url = url.rstrip("/")
        if norm_url == primary or any(u.rstrip("/") == norm_url for u in urls):
            continue
        urls.append(url)
    return urls


@dataclass(frozen=True)
class CrossCheck:
    """Result of comparing the primary RPC transaction view with the extra RPCs."""

    outcome: str  # "ok" | "mismatch" | "unavailable"
    detail: str
    mismatches: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()


def _normalize_events_for_crosscheck(tx: dict[str, Any]) -> tuple[tuple[str, ...], ...]:
    """Normalize payment events for comparison across RPC providers."""
    events = tx.get("events")
    if not isinstance(events, list):
        return ()
    norm: list[tuple[str, ...]] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        name = str(ev.get("name") or "")
        if name not in ("SpendApproved", "SpendDenied", "CapabilitySpent", "CapabilityDenied", "transfer"):
            continue
        data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        amt = _event_amount(ev)
        norm.append(
            (
                name,
                str(ev.get("contract_id") or ""),
                str(ev.get("agent") or ev.get("from") or ""),
                str(ev.get("merchant") or ev.get("to") or ""),
                "" if amt is None else str(amt),
                str(data.get("reason_code") if "reason_code" in data else data.get("reason") or ""),
                str(ev.get("cap_id") or ""),
                str(data.get("intent_hash") or "").lower(),
                str(data.get("consumed_ledger") or ""),
            )
        )
    norm.sort()
    return tuple(norm)


def _tx_view(tx: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": str(tx.get("status") or ""),
        "ledger": int(tx.get("ledger") or 0),
        "created_at": int(tx.get("created_at") or 0),
        "events": _normalize_events_for_crosscheck(tx),
    }


def _event_amount(event: dict[str, Any]) -> int | None:
    """The integer ``data.amount`` of a decoded spend event, or None when malformed."""
    data = event.get("data")
    if not isinstance(data, dict):
        return None
    raw = data.get("amount")
    if type(raw) is int:
        return raw
    if isinstance(raw, str) and 0 < len(raw) <= 39 and raw.isascii() and raw.isdecimal():
        return int(raw)
    return None


def format_units(base_units: int | str, decimals: int = 7) -> str:
    value = int(base_units)
    factor = 10**decimals
    whole, frac = divmod(abs(value), factor)
    frac_text = str(frac).rjust(decimals, "0").rstrip("0")
    sign = "-" if value < 0 else ""
    return f"{sign}{whole}{'.' + frac_text if frac_text else ''}"


class SettlementVerifier:
    def __init__(
        self,
        config: X402Config,
        rpc: SorobanRpcClient,
        *,
        extra_rpcs: list[SorobanRpcClient] | None = None,
        extra_rpc_urls: list[str] | None = None,
        settlement_mode: str | None = None,
    ):
        self.config = config
        self.rpc = rpc
        self._token_cache: dict[str, str] = {}
        mode = (settlement_mode or setting("X402_SETTLEMENT_MODE", "vault")).strip().lower()
        if mode not in ("vault", "exact_transfer", "auto"):
            raise ValueError(f"unsupported settlement_mode {mode!r}; expected vault, exact_transfer or auto")
        self.settlement_mode = mode
        if extra_rpcs is not None:
            self.extra_rpcs: list[SorobanRpcClient] = list(extra_rpcs)
        else:
            urls = extra_rpc_urls if extra_rpc_urls is not None else parse_extra_rpc_urls(
                setting("EXTRA_RPC_URLS"), primary_url=getattr(rpc, "rpc_url", None)
            )
            self.extra_rpcs = [SorobanRpcClient(url) for url in urls]

    @property
    def extra_rpc_urls(self) -> list[str]:
        return [str(getattr(client, "rpc_url", "")) for client in self.extra_rpcs]

    def cross_check(self, tx: dict[str, Any], tx_hash: str) -> CrossCheck:
        """Compare transaction metadata and payment events across every extra RPC."""
        if not self.extra_rpcs:
            return CrossCheck("ok", "no extra RPC endpoints configured")
        primary = _tx_view(tx)
        mismatches: list[str] = []
        unavailable: list[str] = []
        # These diagnostics are included in public merchant responses.
        for index, client in enumerate(self.extra_rpcs, 1):
            endpoint = f"extra RPC #{index}"
            try:
                other = client.get_transaction(tx_hash)
            except RpcError:
                unavailable.append(f"{endpoint} unavailable")
                continue
            if other is None:
                mismatches.append(f"{endpoint} did not find the transaction")
                continue
            view = _tx_view(other)
            if view != primary:
                diff = ", ".join(key for key in primary if primary[key] != view[key])
                mismatches.append(f"{endpoint} differs on {diff}")
        if mismatches:
            return CrossCheck(
                "mismatch",
                f"{len(mismatches)}/{len(self.extra_rpcs)} extra RPC(s) disagree: " + "; ".join(mismatches),
                mismatches=tuple(mismatches),
                unavailable=tuple(unavailable),
            )
        if unavailable:
            return CrossCheck(
                "unavailable",
                f"{len(unavailable)}/{len(self.extra_rpcs)} extra RPC(s) unreachable: " + "; ".join(unavailable),
                unavailable=tuple(unavailable),
            )
        agreement = (
            f"{len(self.extra_rpcs)}/{len(self.extra_rpcs)} extra RPC(s) agree "
            f"(status {primary['status']}, ledger {primary['ledger']}, created_at {primary['created_at']})"
        )
        return CrossCheck("ok", agreement)

    def _vault_token(self, contract_id: str) -> str | None:
        """Token contract held by the vault (from evidence, confirmed by RPC if absent).

        A transport/endpoint failure raises :class:`RpcError` so the caller can
        report ``503 rpc_unavailable`` rather than a misleading ``asset_mismatch``.
        """
        expected = self.config.token if contract_id == self.config.contract_id else None
        if not self.extra_rpcs and (expected or contract_id in self._token_cache):
            return expected or self._token_cache[contract_id]
        try:
            token = self.rpc.get_config(contract_id)["token"]
            if expected and token != expected:
                return None
            for client in self.extra_rpcs:
                if client.get_config(contract_id)["token"] != token:
                    return None
        except (ContractCallError, KeyError):
            return None
        if not self.extra_rpcs:
            self._token_cache[contract_id] = token
        return token

    def verify(
        self,
        proof: PaymentHeaders,
        challenge: dict[str, Any],
        resource: BoundResource,
    ) -> VerificationOutcome:
        requirement = challenge["requirement"]
        extra = requirement.get("extra") or {}
        contract_id = self.config.contract_id or ""
        expected_merchant = resource.merchant_address
        expected_amount = int(resource.spec.amount)
        expected_asset = requirement.get("asset")
        checks: list[dict[str, Any]] = []

        # 0. The payload's echoed requirement must be this challenge.
        accepted = proof.accepted
        if accepted is not None:
            raw_accepted_extra = accepted.get("extra")
            accepted_extra = raw_accepted_extra if isinstance(raw_accepted_extra, dict) else {}
            mismatches = []
            if raw_accepted_extra is not None and not isinstance(raw_accepted_extra, dict):
                mismatches.append("extra")
            for field_name, want, got in (
                ("scheme", requirement.get("scheme"), accepted.get("scheme")),
                ("network", requirement.get("network"), accepted.get("network")),
                ("amount", requirement.get("amount"), accepted.get("amount")),
                ("asset", requirement.get("asset"), accepted.get("asset")),
                ("payTo", requirement.get("payTo"), accepted.get("payTo")),
                ("contract_id", extra.get("contract_id"), accepted_extra.get("contract_id")),
                ("merchant_id", extra.get("merchant_id"), accepted_extra.get("merchant_id")),
                ("nonce", extra.get("nonce"), accepted_extra.get("nonce")),
                ("expires_at", extra.get("expires_at"), accepted_extra.get("expires_at")),
                ("cap_id", extra.get("cap_id"), accepted_extra.get("cap_id")),
                ("intent_hash", extra.get("intent_hash"), accepted_extra.get("intent_hash")),
            ):
                if want != got:
                    mismatches.append(field_name)
            ok = not mismatches
            checks.append(
                {
                    "id": "requirement_echo",
                    "ok": ok,
                    "detail": "payload.accepted matches the 402 requirement" if ok else f"mismatched: {', '.join(mismatches)}",
                }
            )
            if not ok:
                return VerificationOutcome(
                    ok=False,
                    code="requirement_mismatch",
                    http_status=402,
                    error_reason="requirement_mismatch",
                    detail=f"payment payload does not match the issued 402 requirement ({', '.join(mismatches)})",
                    checks=checks,
                )

        # 1. Transaction exists and succeeded.
        try:
            tx = self.rpc.get_transaction(proof.tx_hash)
        except RpcError:
            checks.append({"id": "tx_status", "ok": False, "detail": "settlement transaction lookup failed"})
            return VerificationOutcome(
                ok=False,
                code="rpc_unavailable",
                http_status=FAILURE_HTTP["rpc_unavailable"],
                error_reason="rpc_unavailable",
                detail="Stellar RPC unavailable while reading the settlement transaction",
                checks=checks,
            )
        if tx is None:
            checks.append({"id": "tx_status", "ok": False, "detail": "transaction not found on testnet"})
            return VerificationOutcome(
                ok=False,
                code="tx_not_found",
                http_status=FAILURE_HTTP["tx_not_found"],
                error_reason="tx_not_found",
                detail=f"transaction {proof.tx_hash} was not found on Stellar testnet",
                checks=checks,
            )
        status_ok = tx["status"] == "SUCCESS"
        checks.append(
            {
                "id": "tx_status",
                "ok": status_ok,
                "detail": f"{tx['status']} in ledger {tx['ledger']} (created_at {tx['created_at']})",
            }
        )
        if not status_ok:
            return VerificationOutcome(
                ok=False,
                code="tx_failed",
                http_status=FAILURE_HTTP["tx_failed"],
                error_reason="tx_failed",
                detail=f"transaction {proof.tx_hash} ended with status {tx['status']}",
                checks=checks,
                tx=tx,
            )

        # 1b. The settlement must have closed inside the challenge window.
        created_at = int(tx.get("created_at") or 0)
        expires_raw = extra.get("expires_at", challenge.get("expires_at"))
        issued_raw = challenge.get("issued_at")
        expires_at = int(expires_raw) if expires_raw is not None else None
        issued_at = int(issued_raw) if issued_raw is not None else None
        time_ok = False
        if created_at <= 0 or expires_at is None:
            time_detail = f"cannot check challenge window (created_at={created_at}, expires_at={expires_at})"
        else:
            lower = issued_at
            upper = expires_at + MAX_CLOCK_SKEW_SECONDS
            time_ok = (lower is None or created_at >= lower) and created_at <= upper
            window = f"{lower if lower is not None else '—'}..{upper} (+{MAX_CLOCK_SKEW_SECONDS}s expiry tolerance)"
            time_detail = (
                f"tx created_at {created_at} inside challenge window {window}"
                if time_ok
                else f"tx created_at {created_at} outside challenge window {window} (issued_at={issued_at}, expires_at={expires_at})"
            )
        checks.append({"id": "tx_time", "ok": time_ok, "detail": time_detail})
        if not time_ok:
            return VerificationOutcome(
                ok=False,
                code="tx_time_mismatch",
                http_status=FAILURE_HTTP["tx_time_mismatch"],
                error_reason="tx_time_mismatch",
                detail="settlement transaction did not close inside the 402 challenge window",
                checks=checks,
                tx=tx,
            )

        # 1c. Optional multi-RPC cross-check: status, ledger and created_at must
        # agree across every configured extra endpoint before the settlement is accepted.
        if self.extra_rpcs:
            cross = self.cross_check(tx, proof.tx_hash)
            cross_ok = cross.outcome == "ok"
            checks.append({"id": "rpc_cross_check", "ok": cross_ok, "detail": cross.detail})
            if cross.outcome == "mismatch":
                return VerificationOutcome(
                    ok=False,
                    code="rpc_mismatch",
                    http_status=FAILURE_HTTP["rpc_mismatch"],
                    error_reason="rpc_mismatch",
                    detail=f"settlement transaction differs across RPC endpoints: {cross.detail}",
                    checks=checks,
                    tx=tx,
                )
            if cross.outcome == "unavailable":
                return VerificationOutcome(
                    ok=False,
                    code="rpc_unavailable",
                    http_status=FAILURE_HTTP["rpc_unavailable"],
                    error_reason="rpc_unavailable",
                    detail=f"extra RPC endpoint unreachable during cross-check: {cross.detail}",
                    checks=checks,
                    tx=tx,
                )

        # 2. Check the vault decision or a direct SEP-41 transfer when enabled.
        if self.settlement_mode == "exact_transfer":
            return self._verify_exact_sac_transfer(
                tx=tx,
                proof=proof,
                challenge=challenge,
                resource=resource,
                checks=checks,
            )
        contract_events = [e for e in tx["events"] if e.get("name") in ("SpendApproved", "SpendDenied")]
        if not contract_events and self.settlement_mode == "auto":
            return self._verify_exact_sac_transfer(
                tx=tx,
                proof=proof,
                challenge=challenge,
                resource=resource,
                checks=checks,
            )
        if not contract_events:
            checks.append({"id": "policy_event", "ok": False, "detail": "no SpendApproved/SpendDenied event in transaction"})
            return VerificationOutcome(
                ok=False,
                code="no_policy_event",
                http_status=FAILURE_HTTP["no_policy_event"],
                error_reason="no_policy_event",
                detail="transaction has no SpendApproved or SpendDenied event",
                checks=checks,
                tx=tx,
            )
        # Prefer SpendApproved matching (contract_id, agent, merchant, amount), then SpendDenied
        # for the same agent, before falling back to broader matches.
        event = (
            next(
                (
                    e
                    for e in contract_events
                    if e.get("name") == "SpendApproved"
                    and e.get("contract_id") == contract_id
                    and e.get("agent") == proof.agent
                    and e.get("merchant") == expected_merchant
                    and _event_amount(e) == expected_amount
                ),
                None,
            )
            or next(
                (
                    e
                    for e in contract_events
                    if e.get("contract_id") == contract_id
                    and e.get("agent") == proof.agent
                    and e.get("merchant") == expected_merchant
                    and _event_amount(e) == expected_amount
                ),
                None,
            )
            or next(
                (
                    e
                    for e in contract_events
                    if e.get("name") == "SpendApproved"
                    and e.get("contract_id") == contract_id
                    and e.get("merchant") == expected_merchant
                    and _event_amount(e) == expected_amount
                ),
                None,
            )
            or next(
                (
                    e
                    for e in contract_events
                    if e.get("contract_id") == contract_id
                    and e.get("merchant") == expected_merchant
                    and _event_amount(e) == expected_amount
                ),
                None,
            )
        )
        if event is None:
            same_contract = [e for e in contract_events if e.get("contract_id") == contract_id]
            if not same_contract:
                checks.append(
                    {
                        "id": "policy_event",
                        "ok": False,
                        "detail": "spend event emitted by another contract, not " + contract_id,
                    }
                )
                return VerificationOutcome(
                    ok=False,
                    code="event_contract_mismatch",
                    http_status=FAILURE_HTTP["event_contract_mismatch"],
                    error_reason="event_contract_mismatch",
                    detail="spend event was not emitted by the configured SoroFence vault",
                    checks=checks,
                    tx=tx,
                    event=contract_events[0],
                )
            event = same_contract[0]
        policy_event_ok = event.get("contract_id") == contract_id
        checks.append(
            {
                "id": "policy_event",
                "ok": policy_event_ok,
                "detail": f"{event.get('name')} from {short_addr(event.get('contract_id'))}",
            }
        )
        if not policy_event_ok:
            return VerificationOutcome(
                ok=False,
                code="event_contract_mismatch",
                http_status=FAILURE_HTTP["event_contract_mismatch"],
                error_reason="event_contract_mismatch",
                detail=f"spend event contract {event.get('contract_id')} != {contract_id}",
                checks=checks,
                tx=tx,
                event=event,
            )

        # 3. Merchant, amount, asset, payer.
        merchant_ok = event.get("merchant") == expected_merchant
        checks.append(
            {
                "id": "merchant",
                "ok": merchant_ok,
                "detail": f"event merchant {short_addr(event.get('merchant'))} vs requirement payTo {short_addr(expected_merchant)}",
            }
        )
        if not merchant_ok:
            return VerificationOutcome(
                ok=False,
                code="merchant_mismatch",
                http_status=FAILURE_HTTP["merchant_mismatch"],
                error_reason="merchant_mismatch",
                detail="settlement payee does not match the 402 requirement",
                checks=checks,
                tx=tx,
                event=event,
            )

        event_amount = _event_amount(event)
        amount_ok = event_amount == expected_amount
        amount_detail = (
            f"event amount {format_units(event_amount)} XLM vs requirement {format_units(expected_amount)} XLM"
            if event_amount is not None
            else f"event has no valid integer amount (requirement {format_units(expected_amount)} XLM)"
        )
        checks.append(
            {
                "id": "amount",
                "ok": amount_ok,
                "detail": amount_detail,
            }
        )
        if not amount_ok:
            return VerificationOutcome(
                ok=False,
                code="amount_mismatch",
                http_status=FAILURE_HTTP["amount_mismatch"],
                error_reason="amount_mismatch",
                detail=f"settlement amount {event_amount} != required {expected_amount}",
                checks=checks,
                tx=tx,
                event=event,
            )

        vault_token = None
        asset_ok = False
        try:
            vault_token = self._vault_token(contract_id)
            asset_ok = expected_asset == XLM_SAC and vault_token == XLM_SAC
        except RpcError:
            checks.append({"id": "asset", "ok": False, "detail": "vault token lookup failed"})
            return VerificationOutcome(
                ok=False,
                code="rpc_unavailable",
                http_status=FAILURE_HTTP["rpc_unavailable"],
                error_reason="rpc_unavailable",
                detail="Soroban RPC unavailable while reading the vault token",
                checks=checks,
                tx=tx,
                event=event,
            )
        checks.append(
            {
                "id": "asset",
                "ok": asset_ok,
                "detail": f"requirement asset {short_addr(expected_asset)} vs vault token {short_addr(vault_token)}",
            }
        )
        if not asset_ok:
            return VerificationOutcome(
                ok=False,
                code="asset_mismatch",
                http_status=FAILURE_HTTP["asset_mismatch"],
                error_reason="asset_mismatch",
                detail="the vault token does not match the x402 requirement asset",
                checks=checks,
                tx=tx,
                event=event,
            )

        agent = event.get("agent")
        if not proof.agent:
            checks.append({"id": "agent", "ok": False, "detail": "payload.agent is required (no payer agent named)"})
            return VerificationOutcome(
                ok=False,
                code="agent_mismatch",
                http_status=FAILURE_HTTP["agent_mismatch"],
                error_reason="agent_mismatch",
                detail="payment payload does not name the payer agent",
                checks=checks,
                tx=tx,
                event=event,
            )
        agent_ok = proof.agent == agent
        checks.append(
            {
                "id": "agent",
                "ok": agent_ok,
                "detail": f"payload agent {short_addr(proof.agent)} vs event agent {short_addr(agent)}",
            }
        )
        if not agent_ok:
            return VerificationOutcome(
                ok=False,
                code="agent_mismatch",
                http_status=FAILURE_HTTP["agent_mismatch"],
                error_reason="agent_mismatch",
                detail="settlement payer does not match the payload agent",
                checks=checks,
                tx=tx,
                event=event,
            )

        data = event.get("data") or {}
        receipt: dict[str, Any] = {
            "x402Version": 2,
            "scheme": requirement.get("scheme"),
            "network": requirement.get("network"),
            "transaction": proof.tx_hash,
            "ledger": tx["ledger"],
            "created_at": tx["created_at"],
            "nonce": extra.get("nonce"),
            "contract_id": contract_id,
            "asset": expected_asset,
            "amount": str(event_amount),
            "amount_xlm": format_units(event_amount),
            "merchant": event.get("merchant"),
            "merchant_id": resource.spec.merchant_id,
            "payer": agent,
            "policy_event": event.get("name"),
            "approved": event.get("name") == "SpendApproved",
            "spent_today": str(data.get("spent_today", "")) if data.get("spent_today") is not None else None,
            "daily_remaining": str(data.get("daily_remaining", "")) if data.get("daily_remaining") is not None else None,
            "day": data.get("day"),
        }

        if event.get("name") == "SpendDenied":
            reason = str(data.get("reason") or "Unknown")
            error_reason = POLICY_ERROR_REASON.get(reason, "policy_denied")
            checks.append({"id": "outcome", "ok": False, "detail": f"SpendDenied: {reason}"})
            receipt["reason"] = reason
            return VerificationOutcome(
                ok=False,
                code="policy_denied",
                http_status=FAILURE_HTTP["policy_denied"],
                error_reason=error_reason,
                detail=f"on-chain spending policy denied the payment: {reason}",
                checks=checks,
                receipt=receipt,
                tx=tx,
                event=event,
                denied_reason=reason,
            )

        checks.append({"id": "outcome", "ok": True, "detail": "SpendApproved — funds moved from the vault to the merchant"})
        # Match the capability and intent when the challenge binds an order.
        matches = [
            e for e in tx["events"]
            if e.get("name") == "CapabilitySpent"
            and e.get("contract_id") == contract_id
            and e.get("agent") == agent
            and e.get("merchant") == expected_merchant
            and _event_amount(e) == expected_amount
        ]
        cap_event = matches[0] if len(matches) == 1 else None
        expected_intent_hash = str(extra.get("intent_hash") or "").lower()
        expected_cap = extra.get("cap_id")
        if (expected_intent_hash or expected_cap) and cap_event is None:
            checks.append(
                {
                    "id": "capability_intent",
                    "ok": False,
                    "detail": f"expected one matching CapabilitySpent event, got {len(matches)}",
                }
            )
            return VerificationOutcome(
                ok=False,
                code="intent_mismatch",
                http_status=402,
                error_reason="intent_mismatch",
                detail="402 challenge requires an intent-bound CapabilitySpent event",
                checks=checks,
                receipt=receipt,
                tx=tx,
                event=event,
            )
        if cap_event is not None:
            cap_data = cap_event.get("data") or {}
            cap_intent_hash = str(cap_data.get("intent_hash") or "").lower()
            if expected_cap and (
                cap_event.get("cap_id") != expected_cap or not expected_intent_hash
                or cap_data.get("consumed_ledger") != tx["ledger"]
            ):
                detail = "CapabilitySpent grant or consumption ledger does not match the payment"
                checks.append({"id": "capability_intent", "ok": False, "detail": detail})
                return VerificationOutcome(
                    ok=False, code="intent_mismatch", http_status=402, error_reason="intent_mismatch",
                    detail=detail, checks=checks, receipt=receipt, tx=tx, event=cap_event,
                )
            if expected_intent_hash and cap_intent_hash != expected_intent_hash:
                checks.append(
                    {
                        "id": "capability_intent",
                        "ok": False,
                        "detail": (
                            f"CapabilitySpent intent_hash {short_addr(cap_intent_hash)} "
                            f"!= expected {short_addr(expected_intent_hash)}"
                        ),
                    }
                )
                return VerificationOutcome(
                    ok=False,
                    code="intent_mismatch",
                    http_status=402,
                    error_reason="intent_mismatch",
                    detail="on-chain CapabilitySpent intent_hash does not match this 402 challenge intent",
                    checks=checks,
                    receipt=receipt,
                    tx=tx,
                    event=cap_event,
                )
            receipt["capability_event"] = "CapabilitySpent"
            receipt["cap_id"] = cap_event.get("cap_id")
            receipt["intent_hash"] = cap_data.get("intent_hash")
            receipt["consumed_ledger"] = cap_data.get("consumed_ledger")
            checks.append(
                {
                    "id": "capability_intent",
                    "ok": True,
                    "detail": (
                        f"CapabilitySpent cap_id={short_addr(str(cap_event.get('cap_id') or ''))} "
                        f"intent_hash={short_addr(str(cap_data.get('intent_hash') or ''))}"
                    ),
                }
            )
        receipt["settlement_mode"] = "vault_capability" if cap_event is not None else "vault_spend"
        receipt["reason"] = None
        return VerificationOutcome(
            ok=True,
            code="settled",
            http_status=200,
            detail="settlement verified on-chain",
            checks=checks,
            receipt=receipt,
            tx=tx,
            event=event,
        )

    def _verify_exact_sac_transfer(
        self,
        *,
        tx: dict[str, Any],
        proof: PaymentHeaders,
        challenge: dict[str, Any],
        resource: BoundResource,
        checks: list[dict[str, Any]],
    ) -> VerificationOutcome:
        """Verify a standard x402 Stellar ``exact`` SEP-41 SAC ``transfer`` settlement.

        Implements compatibility with standard ``@x402/stellar`` / facilitator
        settlements where the client signs a SEP-41 token ``transfer(from, to, amount)``
        directly against the asset SAC contract (instead of calling the SoroFence
        vault ``spend`` entrypoint), while preserving challenge-window checks,
        multi-RPC cross-checks, WAL SQLite replay prevention, and audit receipts.
        """
        requirement = challenge["requirement"]
        extra = requirement.get("extra") or {}
        expected_asset = requirement.get("asset")
        if extra.get("intent_hash") or extra.get("cap_id"):
            checks.append({"id": "capability_intent", "ok": False,
                           "detail": "plain SAC transfers cannot prove the required capability intent"})
            return VerificationOutcome(ok=False, code="intent_mismatch", http_status=402,
                                       error_reason="intent_mismatch", checks=checks, tx=tx,
                                       detail="intent-bound challenges require a matching SoroFence capability event")
        expected_merchant = resource.merchant_address
        expected_amount = int(resource.spec.amount)

        transfers = [e for e in tx["events"] if e.get("name") == "transfer"]
        if not transfers:
            checks.append({"id": "policy_event", "ok": False, "detail": "no SEP-41 SAC transfer event in transaction"})
            return VerificationOutcome(
                ok=False,
                code="no_policy_event",
                http_status=FAILURE_HTTP["no_policy_event"],
                error_reason="no_policy_event",
                detail="transaction has neither a SoroFence spend event nor a standard x402 exact SAC transfer event",
                checks=checks,
                tx=tx,
            )

        def _transfer_from(ev: dict[str, Any]) -> Any:
            t = ev.get("topic")
            return ev.get("from") or (t[1] if isinstance(t, list) and len(t) >= 2 else None)

        def _transfer_to(ev: dict[str, Any]) -> Any:
            t = ev.get("topic")
            return ev.get("to") or (t[2] if isinstance(t, list) and len(t) >= 3 else None)

        event = (
            next(
                (
                    e
                    for e in transfers
                    if e.get("contract_id") == expected_asset
                    and _transfer_from(e) == proof.agent
                    and _transfer_to(e) == expected_merchant
                    and _event_amount(e) == expected_amount
                ),
                None,
            )
            or next(
                (
                    e
                    for e in transfers
                    if e.get("contract_id") == expected_asset
                    and _transfer_to(e) == expected_merchant
                    and _event_amount(e) == expected_amount
                ),
                transfers[0],
            )
        )
        asset_ok = event.get("contract_id") == expected_asset
        checks.append(
            {
                "id": "asset",
                "ok": asset_ok,
                "detail": f"SEP-41 SAC {short_addr(event.get('contract_id'))} vs requirement asset {short_addr(expected_asset)}",
            }
        )
        if not asset_ok:
            return VerificationOutcome(
                ok=False,
                code="asset_mismatch",
                http_status=FAILURE_HTTP["asset_mismatch"],
                error_reason="asset_mismatch",
                detail="transfer token contract does not match the x402 requirement asset",
                checks=checks,
                tx=tx,
                event=event,
            )

        topic = event.get("topic") or []
        payer = event.get("from") or (topic[1] if len(topic) >= 2 else None)
        payee = event.get("to") or (topic[2] if len(topic) >= 3 else None)

        merchant_ok = payee == expected_merchant
        checks.append(
            {
                "id": "merchant",
                "ok": merchant_ok,
                "detail": f"transfer payee {short_addr(payee)} vs requirement payTo {short_addr(expected_merchant)}",
            }
        )
        if not merchant_ok:
            return VerificationOutcome(
                ok=False,
                code="merchant_mismatch",
                http_status=FAILURE_HTTP["merchant_mismatch"],
                error_reason="merchant_mismatch",
                detail="transfer payee does not match the 402 requirement",
                checks=checks,
                tx=tx,
                event=event,
            )

        event_amount = _event_amount(event)
        amount_ok = event_amount == expected_amount
        checks.append(
            {
                "id": "amount",
                "ok": amount_ok,
                "detail": (
                    f"transfer amount {format_units(event_amount)} XLM vs requirement {format_units(expected_amount)} XLM"
                    if event_amount is not None
                    else "transfer event missing integer amount"
                ),
            }
        )
        if not amount_ok:
            return VerificationOutcome(
                ok=False,
                code="amount_mismatch",
                http_status=FAILURE_HTTP["amount_mismatch"],
                error_reason="amount_mismatch",
                detail=f"transfer amount {event_amount} != required {expected_amount}",
                checks=checks,
                tx=tx,
                event=event,
            )

        if not proof.agent or proof.agent != payer:
            checks.append(
                {
                    "id": "agent",
                    "ok": False,
                    "detail": f"payload agent {short_addr(proof.agent)} vs transfer payer {short_addr(payer)}",
                }
            )
            return VerificationOutcome(
                ok=False,
                code="agent_mismatch",
                http_status=FAILURE_HTTP["agent_mismatch"],
                error_reason="agent_mismatch",
                detail="transfer payer does not match the payload agent",
                checks=checks,
                tx=tx,
                event=event,
            )
        checks.append(
            {
                "id": "agent",
                "ok": True,
                "detail": f"payload agent {short_addr(proof.agent)} matches SAC transfer payer",
            }
        )
        checks.append(
            {
                "id": "outcome",
                "ok": True,
                "detail": "standard x402 exact SEP-41 SAC transfer verified on-chain",
            }
        )
        receipt: dict[str, Any] = {
            "x402Version": 2,
            "scheme": requirement.get("scheme"),
            "network": requirement.get("network"),
            "settlement_mode": "exact_transfer",
            "transaction": proof.tx_hash,
            "ledger": tx["ledger"],
            "created_at": tx["created_at"],
            "nonce": extra.get("nonce"),
            "contract_id": expected_asset,
            "asset": expected_asset,
            "amount": str(event_amount),
            "amount_xlm": format_units(event_amount),
            "merchant": payee,
            "merchant_id": resource.spec.merchant_id,
            "payer": payer,
            "policy_event": "transfer",
            "approved": True,
            "reason": None,
        }
        return VerificationOutcome(
            ok=True,
            code="settled",
            http_status=200,
            detail="standard x402 exact SAC transfer verified on-chain",
            checks=checks,
            receipt=receipt,
            tx=tx,
            event=event,
        )
