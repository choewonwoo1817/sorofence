"""Soroban RPC reader for SoroFence contracts and x402 settlement checks.

Uses the official ``stellar-sdk`` Python package. All calls are read-only:
``getTransaction``, ``getEvents`` and ``simulateTransaction`` against view
functions (``get_config``, ``get_stats``, ``vault_balance``, ``get_agents``,
``get_policy``, ``get_daily_spend``, ``preview_spend``,
``evaluate_hypothetical``). Nothing here signs or submits a transaction.
"""

from __future__ import annotations

import datetime as dt
import logging
from collections.abc import Iterable, Iterator
from typing import Any

from stellar_sdk import Account, Keypair, SorobanServer, StrKey, TransactionBuilder, scval, xdr
from stellar_sdk.soroban_rpc import EventFilter, EventInfo

logger = logging.getLogger(__name__)

# Raised by stellarsdk XDR parsing / scval decoding when an event payload is malformed.
EVENT_DECODE_ERRORS = (EOFError, ValueError, TypeError, KeyError, AttributeError)

RPC_URL = "https://soroban-testnet.stellar.org"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
EXPLORER_BASE = "https://stellar.expert/explorer/testnet"
SIMULATION_BASE_FEE = 100
SIMULATION_TIMEOUT_SECONDS = 30
EVENT_WINDOW_LEDGERS = 9_001  # 9,000 preceding ledgers plus the tip
EVENT_PAGE_SIZE = 250
MAX_EVENT_REQUESTS = 24

DENY_REASONS: tuple[str, ...] = (
    "None",
    "VaultPaused",
    "AgentNotRegistered",
    "AgentRevoked",
    "PolicyExpired",
    "MerchantNotAllowed",
    "AmountExceedsPerTx",
    "AmountExceedsDailyLimit",
    "VaultInsufficient",
    "CapabilityNotFound",
    "CapabilityRevoked",
    "CapabilityExpired",
    "CapabilityReplayed",
    "IntentMismatch",
    "CapabilityAgentMismatch",
    "CapabilityMerchantMismatch",
    "CapabilityTokenMismatch",
    "CapabilityAmountExceeds",
    "AgentQuarantined",
    "CapabilityParentRevoked",
    "CanaryTriggered",
    "MerkleProofInvalid",
    "CosignerRequired",
    "CosignerExpired",
    "CosignerReplayed",
    "ImmuneBlocked",
)

ERROR_CODES = {
    1: "InvalidAmount",
    2: "InvalidPolicy",
    3: "AgentAlreadyRegistered",
    4: "AgentNotFound",
    5: "TooManyAgents",
    6: "TooManyMerchants",
    7: "InsufficientVaultBalance",
    8: "Overflow",
    9: "NotInitialized",
    10: "InvalidCapability",
    11: "CapabilityAlreadyExists",
    12: "CapabilityNotFound",
    13: "DelegationNotAllowed",
    14: "DelegationDepthExceeded",
    15: "DelegationExceedsParent",
    16: "SelfDelegationNotAllowed",
    17: "CanaryDelegationForbidden",
    18: "GuardianNotAuthorized",
    19: "UpgradeTimelockActive",
    20: "NoPendingUpgrade",
    21: "UpgradeTimelockNotElapsed",
    22: "InvalidTimelockDelay",
}

EVENT_NAMES = {
    "spend_approved": "SpendApproved",
    "spend_denied": "SpendDenied",
    "deposited": "Deposited",
    "withdrawn": "Withdrawn",
    "agent_registered": "AgentRegistered",
    "policy_updated": "PolicyUpdated",
    "agent_revoked": "AgentRevoked",
    "vault_paused_changed": "VaultPausedChanged",
    "capability_registered": "CapabilityRegistered",
    "capability_revoked": "CapabilityRevoked",
    "capability_spent": "CapabilitySpent",
    "capability_denied": "CapabilityDenied",
    "circuit_breaker_configured": "CircuitBreakerConfigured",
    "agent_auto_quarantined": "AgentAutoQuarantined",
    "agent_quarantine_cleared": "AgentQuarantineCleared",
    "capability_delegation_enabled": "CapabilityDelegationEnabled",
    "capability_delegated": "CapabilityDelegated",
    "canary_capability_registered": "CanaryCapabilityRegistered",
    "canary_trap_triggered": "CanaryTrapTriggered",
    "audit_chain_advanced": "AuditChainAdvanced",
    "guardian_updated": "GuardianUpdated",
    "guardian_action_executed": "GuardianActionExecuted",
    "upgrade_timelock_configured": "UpgradeTimelockConfigured",
    "upgrade_scheduled": "UpgradeScheduled",
    "upgrade_cancelled": "UpgradeCancelled",
    "upgrade_executed": "UpgradeExecuted",
    "merchant_merkle_root_updated": "MerchantMerkleRootUpdated",
    "cosigner_configured": "CosignerConfigured",
    "session_transfer_authorized": "SessionTransferAuthorized",
    "transfer": "transfer",
}


class RpcError(RuntimeError):
    def __init__(self, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


class ContractCallError(RuntimeError):
    """The contract simulation returned an error (for example InvalidAmount)."""

    def __init__(self, method: str, error: str):
        super().__init__(f"{method}: {error}")
        self.method = method
        self.error = error


def _plain(value: Any) -> Any:
    """Convert stellar_sdk native values into JSON-serializable Python values."""
    from stellar_sdk import Address

    if isinstance(value, Address):
        return value.address
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return int(value.timestamp())
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _parse_contract_error(text: str | None) -> str | None:
    if not text:
        return None
    import re

    match = re.search(r"Error\(Contract,\s*#(\d+)\)", str(text))
    if not match:
        return None
    code = int(match.group(1))
    return ERROR_CODES.get(code, f"ContractError#{code}")


def policy_to_scval(policy: dict[str, Any]) -> xdr.SCVal:
    return scval.to_struct(
        {
            "active": scval.to_bool(bool(policy.get("active", True))),
            "per_tx_limit": scval.to_int128(int(policy["per_tx_limit"])),
            "daily_limit": scval.to_int128(int(policy["daily_limit"])),
            "allowed_merchants": scval.to_vec(
                [scval.to_address(str(m)) for m in policy.get("allowed_merchants", [])]
            ),
            "expires_at": scval.to_uint64(int(policy.get("expires_at", 0))),
        }
    )


def _decode_event(contract_id: str, name_symbol: str, topics: Iterable[Any], data: Any) -> dict[str, Any]:
    topic_list = [_plain(t) for t in topics]
    name = EVENT_NAMES.get(str(topic_list[0]) if topic_list else name_symbol, str(topic_list[0]) if topic_list else name_symbol)
    payload: dict[str, Any] = {}
    if isinstance(data, dict):
        payload = _plain(data)
    elif data is not None:
        payload = {"value": _plain(data)}
    # Field topics follow the event name: [agent, merchant] for spend events.
    event: dict[str, Any] = {
        "contract_id": contract_id,
        "name": name,
        "topic": topic_list,
        "data": payload,
    }
    if name in ("SpendApproved", "SpendDenied"):
        if len(topic_list) >= 3:
            event["agent"] = topic_list[1]
            event["merchant"] = topic_list[2]
        if "reason" in payload and isinstance(payload["reason"], int):
            code = payload["reason"]
            payload["reason_code"] = code
            payload["reason"] = DENY_REASONS[code] if 0 <= code < len(DENY_REASONS) else f"Unknown({code})"
    elif name in ("CapabilitySpent", "CapabilityDenied"):
        if len(topic_list) >= 3:
            event["agent"] = topic_list[1]
            event["cap_id"] = topic_list[2]
        if "merchant" in payload:
            event["merchant"] = payload["merchant"]
        if "reason" in payload and isinstance(payload["reason"], int):
            code = payload["reason"]
            payload["reason_code"] = code
            payload["reason"] = DENY_REASONS[code] if 0 <= code < len(DENY_REASONS) else f"Unknown({code})"
    elif name == "AgentAutoQuarantined":
        if len(topic_list) >= 2:
            event["agent"] = topic_list[1]
        if "last_reason" in payload and isinstance(payload["last_reason"], int):
            code = payload["last_reason"]
            payload["last_reason_code"] = code
            payload["last_reason"] = DENY_REASONS[code] if 0 <= code < len(DENY_REASONS) else f"Unknown({code})"
    elif name == "CapabilityDelegated":
        if len(topic_list) >= 3:
            event["parent_cap_id"] = topic_list[1]
            event["child_cap_id"] = topic_list[2]
    elif name == "transfer" and len(topic_list) >= 3:
        event["from"] = topic_list[1]
        event["to"] = topic_list[2]
        if "value" in payload and "amount" not in payload:
            payload["amount"] = payload["value"]
    return event


class SorobanRpcClient:
    def __init__(self, rpc_url: str = RPC_URL, network_passphrase: str = NETWORK_PASSPHRASE):
        self.rpc_url = rpc_url
        self.network_passphrase = network_passphrase
        self._server: SorobanServer | None = None

    # -- transport --------------------------------------------------------

    def _s(self) -> SorobanServer:
        if self._server is None:
            self._server = SorobanServer(self.rpc_url)
        return self._server

    def close(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None

    @staticmethod
    def _wrap(exc: Exception, label: str) -> RpcError:
        message = f"{label}: {type(exc).__name__}: {exc}"
        transient = any(
            token in message.lower()
            for token in ("timeout", "timed out", "connection", "queue full", "429", "502", "503", "504", "rate limit", "try_again_later")
        )
        return RpcError(message, retryable=transient)

    # -- basic reads ------------------------------------------------------

    def health(self) -> dict[str, Any]:
        try:
            info = self._s().get_health()
            return {
                "status": str(getattr(info, "status", "unknown")),
                "latest_ledger": int(getattr(info, "latest_ledger", 0) or 0),
                "latest_ledger_close_time": int(getattr(info, "latest_ledger_close_time", 0) or 0),
            }
        except Exception as exc:  # noqa: BLE001 - surface as RpcError
            raise self._wrap(exc, "getHealth") from exc

    def history_start(self) -> int:
        """Return the first retained ledger only for a healthy RPC with a valid window."""
        try:
            info = self._s().get_health()
            if info.status == "healthy" and 0 < info.oldest_ledger <= info.latest_ledger:
                return info.oldest_ledger
        except Exception as exc:
            raise self._wrap(exc, "getHealth") from exc
        raise RpcError("Cannot establish the RPC history window")

    def latest_ledger(self) -> dict[str, Any]:
        try:
            info = self._s().get_latest_ledger()
            return {
                "sequence": int(info.sequence),
                "close_time": int(info.close_time),
                "protocol_version": int(getattr(info, "protocol_version", 0) or 0),
            }
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc, "getLatestLedger") from exc

    # -- transactions & events --------------------------------------------

    def get_transaction(self, tx_hash: str) -> dict[str, Any] | None:
        """Fetch a transaction and decode its settlement events.

        Returns None when the transaction is not found (not yet in a ledger).
        """
        try:
            tx = self._s().get_transaction(tx_hash)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc, "getTransaction") from exc
        status = getattr(tx, "status", None)
        status_name = getattr(status, "value", None) or str(status or "").split(".")[-1]
        if status_name.upper() == "NOT_FOUND":
            return None
        reported = getattr(tx, "transaction_hash", None)
        if reported is not None and (not isinstance(reported, str) or reported.lower() != tx_hash.lower()):
            raise RpcError("getTransaction: response belongs to another transaction")
        events: list[dict[str, Any]] = []
        skipped_events = 0
        ev = getattr(tx, "events", None)
        raw_groups = getattr(ev, "contract_events_xdr", None) if ev is not None else None
        for group in raw_groups or []:
            for raw_b64 in group or []:
                try:
                    ce = xdr.ContractEvent.from_xdr(raw_b64)
                    contract_id = StrKey.encode_contract(ce.contract_id.contract_id.hash)
                    body = ce.body.v0
                    topics_native = [scval.to_native(t) for t in body.topics]
                    data_native = scval.to_native(body.data) if body.data is not None else None
                    events.append(_decode_event(contract_id, "", topics_native, data_native))
                except EVENT_DECODE_ERRORS as exc:
                    skipped_events += 1
                    logger.warning("skipping malformed event XDR in %s: %s", tx_hash, type(exc).__name__)
        return {
            "hash": tx_hash,
            "status": status_name.upper(),
            "ledger": int(getattr(tx, "ledger", 0) or 0),
            "created_at": int(getattr(tx, "create_at", 0) or 0),
            "latest_ledger": int(getattr(tx, "latest_ledger", 0) or 0),
            "events": events,
            "skipped_events": skipped_events,
            "explorer_url": f"{EXPLORER_BASE}/tx/{tx_hash}",
        }

    def _recent_events(
        self, contract_id: str, start: int, latest: int, spend_only: bool, spend_agent: str | None,
    ) -> Iterator[EventInfo]:
        """Read newest ledger windows first. Each RPC page itself is oldest first."""
        topics = None
        if spend_only or spend_agent is not None:
            agent_topic = scval.to_address(spend_agent).to_xdr() if spend_agent is not None else "*"
            topics = [[scval.to_symbol(name).to_xdr(), agent_topic, "*"] for name in ("spend_approved", "spend_denied")]
        filters = [EventFilter(type="contract", contractIds=[contract_id], topics=topics)]
        upper = latest + 1  # getEvents endLedger is exclusive.
        remaining = MAX_EVENT_REQUESTS
        while upper > start:
            lower = max(start, upper - EVENT_WINDOW_LEDGERS)
            window = []
            cursor = None
            while True:
                if remaining == 0:
                    raise RpcError("getEvents: could not complete the requested ledger range", retryable=True)
                remaining -= 1
                # The SDK forbids ledger bounds alongside a pagination cursor.
                bounds = {"cursor": cursor} if cursor else {"start_ledger": lower, "end_ledger": upper}
                try:
                    response = self._s().get_events(filters=filters, limit=EVENT_PAGE_SIZE, **bounds)
                except Exception as exc:  # noqa: BLE001
                    raise self._wrap(exc, "getEvents") from exc
                page = response.events
                window.extend(item for item in page if lower <= item.ledger < upper)
                if len(page) < EVENT_PAGE_SIZE or any(item.ledger >= upper for item in page):
                    break
                if not response.cursor or response.cursor == cursor:
                    raise RpcError("getEvents: pagination cursor did not advance", retryable=True)
                cursor = response.cursor
            # Reverse the RPC order first to resolve multiple events in one
            # operation, then use the transaction index before operation index.
            window.reverse()
            window.sort(key=lambda e: (e.ledger, e.transaction_index, e.operation_index), reverse=True)
            yield from window
            upper = lower

    def get_contract_events(
        self,
        contract_id: str,
        *,
        start_ledger: int | None = None,
        end_ledger: int | None = None,
        limit: int = 100,
        lookback_ledgers: int = 9000,
        spend_only: bool = False,
        spend_agent: str | None = None,
    ) -> list[dict[str, Any]]:
        """Newest events first. start_ledger is inclusive and end_ledger exclusive.

        spend_agent restricts both spend topics by address before pagination.
        """
        if limit <= 0:
            return []
        latest = self.latest_ledger()["sequence"]
        if end_ledger is not None:
            latest = min(latest, end_ledger - 1)
        start = int(start_ledger) if start_ledger is not None else max(1, latest - int(lookback_ledgers))
        out: list[dict[str, Any]] = []
        for item in self._recent_events(contract_id, start, latest, spend_only, spend_agent):
            if item.contract_id != contract_id:
                raise RpcError("getEvents: unexpected contract in filtered response")
            try:
                topics = [
                    scval.to_native(xdr.SCVal.from_xdr(t)) if isinstance(t, str) else scval.to_native(t)
                    for t in (item.topic or [])
                ]
                value_raw = getattr(item, "value", None)
                value = (
                    scval.to_native(xdr.SCVal.from_xdr(value_raw))
                    if isinstance(value_raw, str) and value_raw
                    else (scval.to_native(value_raw) if value_raw is not None else None)
                )
            except EVENT_DECODE_ERRORS as exc:
                logger.warning("skipping malformed contract event from getEvents: %s", type(exc).__name__)
                continue
            event = _decode_event(contract_id, "", topics, value)
            if spend_agent is not None and event.get("agent") != spend_agent:
                raise RpcError("getEvents: unexpected agent in filtered response")
            event["ledger"] = int(getattr(item, "ledger", 0) or 0)
            event["tx_hash"] = getattr(item, "transaction_hash", None)
            event["ledger_close_at"] = _plain(getattr(item, "ledger_close_at", None))
            event["event_id"] = getattr(item, "id", None)
            event["transaction_index"] = item.transaction_index
            event["operation_index"] = item.operation_index
            out.append(event)
            if len(out) == limit:
                break
        return out

    # -- contract calls by simulation ------------------------------------

    def simulate_call(self, contract_id: str, method: str, args: list[xdr.SCVal] | None = None) -> Any:
        """Simulate a read-only contract call and return the native result."""
        try:
            account = Account(Keypair.random().public_key, 0)
            tx = (
                TransactionBuilder(
                    source_account=account,
                    network_passphrase=self.network_passphrase,
                    base_fee=SIMULATION_BASE_FEE,
                )
                .append_invoke_contract_function_op(
                    contract_id=contract_id,
                    function_name=method,
                    parameters=list(args or []),
                )
                .set_timeout(SIMULATION_TIMEOUT_SECONDS)
                .build()
            )
            sim = self._s().simulate_transaction(tx)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap(exc, f"simulate {method}") from exc
        if getattr(sim, "error", None):
            raise ContractCallError(method, str(sim.error))
        results = getattr(sim, "results", None) or []
        if not results or not getattr(results[0], "xdr", None):
            raise RpcError(f"simulate {method}: empty result", retryable=False)
        try:
            return _plain(scval.to_native(xdr.SCVal.from_xdr(results[0].xdr)))
        except Exception as exc:  # noqa: BLE001
            raise RpcError(f"simulate {method}: decode failed: {exc}") from exc

    def get_config(self, contract_id: str) -> dict[str, Any]:
        native = self.simulate_call(contract_id, "get_config")
        return {
            "owner": native["owner"],
            "token": native["token"],
            "paused": bool(native["paused"]),
        }

    def get_stats(self, contract_id: str) -> dict[str, int]:
        native = self.simulate_call(contract_id, "get_stats")
        return {
            "approved_count": int(native["approved_count"]),
            "denied_count": int(native["denied_count"]),
            "total_spent": int(native["total_spent"]),
            "total_deposited": int(native["total_deposited"]),
            "total_withdrawn": int(native["total_withdrawn"]),
        }

    def get_vault_balance(self, contract_id: str) -> int:
        return int(self.simulate_call(contract_id, "vault_balance"))

    def get_agents(self, contract_id: str) -> list[str]:
        native = self.simulate_call(contract_id, "get_agents")
        return [str(a) for a in (native or [])]

    def get_policy(self, contract_id: str, agent: str) -> dict[str, Any] | None:
        native = self.simulate_call(contract_id, "get_policy", [scval.to_address(agent)])
        if native is None:
            return None
        return {
            "active": bool(native["active"]),
            "per_tx_limit": int(native["per_tx_limit"]),
            "daily_limit": int(native["daily_limit"]),
            "allowed_merchants": [str(m) for m in native.get("allowed_merchants", [])],
            "expires_at": int(native["expires_at"]),
        }

    def get_daily_spend(self, contract_id: str, agent: str) -> dict[str, int]:
        native = self.simulate_call(contract_id, "get_daily_spend", [scval.to_address(agent)])
        return {"day": int(native["day"]), "spent": int(native["spent"])}

    def preview_payment(self, contract_id: str, method: str, args: list[xdr.SCVal]) -> dict[str, Any]:
        if method not in ("spend", "spend_with_capability"):
            raise ValueError("Unsupported payment method")
        return self._receipt(self.simulate_call(contract_id, "preview_" + method, args))

    def preview_spend(self, contract_id: str, agent: str, merchant: str, amount: int) -> dict[str, Any]:
        return self.preview_payment(contract_id, "spend", [
            scval.to_address(agent), scval.to_address(merchant), scval.to_int128(int(amount)),
        ])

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
        policy_arg = scval.to_void() if policy is None else policy_to_scval(policy)
        native = self.simulate_call(
            contract_id,
            "evaluate_hypothetical",
            [
                scval.to_bool(bool(paused)),
                policy_arg,
                scval.to_uint64(int(spent_day)),
                scval.to_int128(int(spent_today)),
                scval.to_int128(int(vault_balance)),
                scval.to_uint64(int(now)),
                scval.to_address(merchant),
                scval.to_int128(int(amount)),
            ],
        )
        return self._receipt(native)

    @staticmethod
    def _receipt(native: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(native, dict) or type(native.get("approved")) is not bool:
            raise RpcError("Invalid spend decision")
        code = native.get("reason")
        if type(code) is not int or code < 0 or native["approved"] != (code == 0):
            raise RpcError("Inconsistent spend decision")
        for field, bits in (("spent_today", 127), ("daily_remaining", 127), ("day", 64)):
            value = native.get(field)
            if type(value) is not int or not 0 <= value < 1 << bits:
                raise RpcError(f"Invalid spend receipt field: {field}")
        return {
            "approved": native["approved"],
            "reason": DENY_REASONS[code] if code < len(DENY_REASONS) else f"Unknown({code})",
            "spent_today": native["spent_today"],
            "daily_remaining": native["daily_remaining"],
            "day": native["day"],
        }
