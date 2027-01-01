"""Owner-only SoroFence controls prepared for browser-wallet signing.

The console never holds the vault owner's key. For an owner action
(``set_paused``, ``revoke_agent``, ``update_policy``) it builds and simulates
the contract call with the SDK, returns the unsigned transaction XDR for the
wallet (Freighter / Varial) to sign, and submits the signed envelope back to
Soroban RPC.

Only the account the contract reports as ``owner`` can authorize these calls;
``prepare`` refuses any other address before a transaction is built.
"""

from __future__ import annotations

from contextlib import closing
from typing import Any

from stellar_sdk import Address, Keypair, SorobanServer, TransactionBuilder, TransactionEnvelope, scval
from stellar_sdk.exceptions import BadSignatureError

from x402_demo.rpc import NETWORK_PASSPHRASE, RPC_URL, SorobanRpcClient, policy_to_scval
from x402_demo.validation import (
    ValidationError,
    is_valid_account_id,
    validate_account_id,
    validate_contract_id,
)

from .evidence import evidence_for_contract
from .preflight import I128_MAX

ACTIONS = ("set_paused", "revoke_agent", "update_policy")
MAX_SIGNED_XDR_CHARS = 200_000
MAX_MERCHANTS = 32
OWNER_TX_BASE_FEE = 100_000
OWNER_TX_TIMEOUT_SECONDS = 120
MAX_ERROR_DETAIL_CHARS = 500


class OwnerActionError(ValueError):
    def __init__(self, code: str, detail: str, status: int = 400):
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.status = status


def _is_account(address: Any) -> bool:
    return is_valid_account_id(address)


def _parse_strict_int(value: Any, field: str) -> int:
    if isinstance(value, (bool, float)):
        raise TypeError(f"{field} must be an integer, not {type(value).__name__}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isascii() and stripped and (stripped.isdigit() or (stripped[0] == "-" and stripped[1:].isdigit())):
            return int(stripped)
        raise ValueError(f"{field} must be a base-10 integer string")
    raise TypeError(f"{field} must be an integer")


def _normalize_policy(policy: Any) -> dict[str, Any]:
    if not isinstance(policy, dict):
        raise OwnerActionError("invalid_policy", "policy must be an object")
    try:
        per_tx = _parse_strict_int(policy["per_tx_limit"], "per_tx_limit")
        daily = _parse_strict_int(policy["daily_limit"], "daily_limit")
        expires_at = _parse_strict_int(policy.get("expires_at", 0), "expires_at")
        merchants_raw = policy.get("allowed_merchants", [])
        if not isinstance(merchants_raw, list):
            raise TypeError("allowed_merchants must be a list")
        merchants = [str(m) for m in merchants_raw]
        active_raw = policy.get("active", True)
        if not isinstance(active_raw, bool):
            raise TypeError("active must be a boolean")
        active = active_raw
    except (KeyError, TypeError, ValueError) as exc:
        raise OwnerActionError("invalid_policy", f"invalid policy fields: {exc}") from exc
    if per_tx <= 0 or per_tx > I128_MAX:
        raise OwnerActionError("invalid_policy", "per_tx_limit must be > 0 and fit in i128")
    if daily < per_tx or daily > I128_MAX:
        raise OwnerActionError("invalid_policy", "daily_limit must be >= per_tx_limit and fit in i128")
    if expires_at < 0 or expires_at > (1 << 64) - 1:
        raise OwnerActionError("invalid_policy", "expires_at must be a u64 unix timestamp or 0")
    if len(merchants) > MAX_MERCHANTS:
        raise OwnerActionError("invalid_policy", f"allowed_merchants is limited to {MAX_MERCHANTS} entries")
    if any(not _is_account(m) for m in merchants):
        raise OwnerActionError("invalid_policy", "allowed_merchants must be Stellar account addresses")
    return {
        "active": active,
        "per_tx_limit": per_tx,
        "daily_limit": daily,
        "allowed_merchants": merchants,
        "expires_at": expires_at,
    }


def build_call_args(action: str, params: dict[str, Any]) -> tuple[str, list[Any], dict[str, Any]]:
    """Return (contract method, SCVal args, human summary) for an owner action."""
    if action == "set_paused":
        paused = params.get("paused")
        # A JSON string such as "false" must never be coerced with bool() -> True.
        if not isinstance(paused, bool):
            raise OwnerActionError("invalid_params", "paused must be a boolean")
        return "set_paused", [scval.to_bool(paused)], {"paused": paused}
    if action == "revoke_agent":
        agent = params.get("agent")
        if not _is_account(agent):
            raise OwnerActionError("invalid_agent", "agent must be a Stellar account address")
        return "revoke_agent", [scval.to_address(agent)], {"agent": agent}
    if action == "update_policy":
        agent = params.get("agent")
        if not _is_account(agent):
            raise OwnerActionError("invalid_agent", "agent must be a Stellar account address")
        policy = _normalize_policy(params.get("policy"))
        return "update_policy", [scval.to_address(agent), policy_to_scval(policy)], {"agent": agent, "policy": policy}
    raise OwnerActionError("unknown_action", f"action must be one of {', '.join(ACTIONS)}")


def _vault_owner(contract_id: str, rehearsal_vault: tuple[str, str] | None) -> str | None:
    """The standalone rehearsal accepts only its own in-memory deployment."""
    if rehearsal_vault is not None:
        vault, owner = rehearsal_vault
        return owner if contract_id == vault else None
    evidence = evidence_for_contract(contract_id)
    return evidence.get("accounts", {}).get("owner") if evidence else None


def prepare_owner_tx(
    *,
    contract_id: str,
    owner: str,
    action: str,
    params: dict[str, Any] | None = None,
    rpc: SorobanRpcClient | None = None,
    rpc_url: str = RPC_URL,
    rehearsal_vault: tuple[str, str] | None = None,
) -> dict[str, Any]:
    try:
        contract_id = validate_contract_id(contract_id)
        owner = validate_account_id(owner, field="owner")
    except ValidationError as exc:
        code = "invalid_contract_id" if exc.code == "invalid_contract_id" else "invalid_owner"
        raise OwnerActionError(code, exc.detail) from exc
    recorded_owner = _vault_owner(contract_id, rehearsal_vault)
    if not recorded_owner:
        raise OwnerActionError("unknown_vault", "Select a recorded SoroFence vault", status=403)
    if recorded_owner != owner:
        raise OwnerActionError("not_vault_owner", "Select the recorded vault owner", status=403)
    method, args, summary = build_call_args(action, params or {})
    try:
        if rpc is None:
            with closing(SorobanRpcClient(rpc_url)) as client:
                config = client.get_config(contract_id)
        else:
            config = rpc.get_config(contract_id)
            rpc_url = rpc.rpc_url
    except Exception as exc:  # noqa: BLE001
        raise OwnerActionError("rpc_error", "could not read vault config", status=502) from exc
    if config.get("owner") != owner:
        raise OwnerActionError("not_vault_owner", "The current vault owner does not match", status=403)
    if action == "update_policy":
        # Preserve the exact XDR amounts when the browser parses the JSON preview.
        policy = summary["policy"].copy()
        for field in ("per_tx_limit", "daily_limit"):
            policy[field] = str(policy[field])
        if policy["expires_at"] > (1 << 53) - 1:
            policy["expires_at"] = str(policy["expires_at"])
        summary = {**summary, "policy": policy}
    server = SorobanServer(rpc_url)
    try:
        account = server.load_account(owner)
        tx = (
            TransactionBuilder(
                source_account=account,
                network_passphrase=NETWORK_PASSPHRASE,
                base_fee=OWNER_TX_BASE_FEE,
            )
            .append_invoke_contract_function_op(
                contract_id=contract_id,
                function_name=method,
                parameters=args,
            )
            .set_timeout(OWNER_TX_TIMEOUT_SECONDS)
            .build()
        )
        prepared = server.prepare_transaction(tx)
        xdr_text = prepared.to_xdr()
    except Exception as exc:  # noqa: BLE001
        raise OwnerActionError("prepare_failed", "transaction simulation failed", status=502) from exc
    finally:
        server.close()
    return {
        "ok": True,
        "contract_id": contract_id,
        "owner": owner,
        "action": action,
        "method": method,
        "summary": summary,
        "network": "stellar:testnet",
        "network_passphrase": NETWORK_PASSPHRASE,
        "xdr": xdr_text,
        "hash": prepared.hash_hex(),
        "explorer_base": "https://stellar.expert/explorer/testnet",
    }


def submit_signed_tx(
    signed_xdr: str, *, rpc: SorobanRpcClient | None = None, rpc_url: str = RPC_URL, expected_hash: str | None = None,
    rehearsal_vault: tuple[str, str] | None = None,
) -> dict[str, Any]:
    if not isinstance(signed_xdr, str) or not signed_xdr or len(signed_xdr) > MAX_SIGNED_XDR_CHARS:
        raise OwnerActionError("invalid_transaction", "signed transaction XDR is empty or too large")
    try:
        envelope = TransactionEnvelope.from_xdr(signed_xdr, NETWORK_PASSPHRASE)
    except (EOFError, ValueError, TypeError) as exc:
        raise OwnerActionError("invalid_transaction", "signed_xdr is not a valid base64 Stellar transaction envelope") from exc
    if not envelope.signatures:
        raise OwnerActionError("invalid_transaction", "transaction envelope carries no signature")
    tx = envelope.transaction
    operations = tx.operations
    op = operations[0] if len(operations) == 1 else None
    call = getattr(getattr(op, "host_function", None), "invoke_contract", None)
    if not call or op.source is not None:
        raise OwnerActionError("invalid_transaction", "expected one owner invocation from the transaction source")
    contract_id = Address.from_xdr_sc_address(call.contract_address).address
    recorded_owner = _vault_owner(contract_id, rehearsal_vault)
    if (not recorded_owner or call.function_name.sc_symbol not in {action.encode() for action in ACTIONS}
            or tx.source.account_id != recorded_owner):
        raise OwnerActionError("invalid_transaction", "expected a known vault, owner and control action")
    owner_key = Keypair.from_public_key(tx.source.account_id)
    digest = envelope.hash()
    if expected_hash is not None and digest.hex() != expected_hash:
        raise OwnerActionError("transaction_changed", "signed transaction differs from the prepared action")
    for signature in envelope.signatures:
        if signature.signature_hint != owner_key.signature_hint():
            continue
        try:
            owner_key.verify(digest, signature.signature)
        except (BadSignatureError, ValueError):
            continue
        break
    else:
        raise OwnerActionError("invalid_transaction", "expected a valid Testnet owner signature")
    with closing(SorobanServer(rpc.rpc_url if rpc else rpc_url)) as server:
        return _submit_and_poll(server, signed_xdr, digest.hex())


def _submit_and_poll(server: SorobanServer, signed_xdr: str, tx_hash: str) -> dict[str, Any]:
    """A lost acknowledgement may follow acceptance. Only poll the signed transaction."""
    result = {
        "ok": False,
        "status": "UNCONFIRMED",
        "hash": tx_hash,
        "explorer_url": f"https://stellar.expert/explorer/testnet/tx/{tx_hash}",
    }
    try:
        sent = server.send_transaction(signed_xdr)
    except Exception:  # The original transaction may still settle.
        sent = None
    if sent is not None and sent.hash == tx_hash:
        status = str(getattr(sent.status, "value", sent.status)).upper()
        if status == "ERROR":
            detail = getattr(sent, "error_result_xdr", None) or ""
            result.update(status=status, error=f"RPC rejected the transaction ({status}) {detail}"[:MAX_ERROR_DETAIL_CHARS])
            return result
    try:
        final = server.poll_transaction(tx_hash)
    except Exception:
        return result
    if getattr(final, "transaction_hash", None) != tx_hash:
        return result
    final_status = str(getattr(final.status, "value", final.status)).upper()
    ledger = getattr(final, "ledger", None)
    if final_status in ("SUCCESS", "FAILED") and type(ledger) is int and ledger > 0:
        result.update(ok=final_status == "SUCCESS", status=final_status, ledger=ledger)
    return result
