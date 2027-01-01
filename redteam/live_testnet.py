#!/usr/bin/env python3
"""Live Stellar Testnet red-team evidence for SoroFence (rehearsal deployment).

Deploys a fresh ``OrbitGuardPolicy`` on Stellar **testnet** with ephemeral
keypairs generated in process memory only (funded by Friendbot testnet XLM,
never written to disk), then executes the attack scenarios as real on-chain
transactions / simulations:

  * over-limit single payment            -> SpendDenied AmountExceedsPerTx
  * daily-limit smurfing (4 + 4 + 4 XLM)  -> two approved, third denied AmountExceedsDailyLimit
  * unlisted merchant                     -> SpendDenied MerchantNotAllowed
  * expired policy                        -> SpendDenied PolicyExpired
  * non-owner policy change               -> failed transaction in the saved rehearsal
  * normal settlement + x402 replay       -> on-chain SpendApproved verified through the real
                                             RPC by the x402 merchant, then blocked by the
                                             WAL-mode SQLite replay registry (also after restart)

Only public data (addresses, contract id, tx hashes, ledgers, error codes,
events) is written to:
  * ``redteam/results/testnet_live.json`` and ``testnet_live.md``
  * ``deploy/redteam-testnet-rehearsal.json``

The rehearsal leaves the owner deployment record in ``deploy/testnet-evidence.json`` unchanged.

The checked-in files are historical evidence. Refuse to replace them.
The archived settlement preceded its quote and predates the current time check.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import secrets
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from stellar_sdk import (
    Account,
    Address,
    Asset,
    Keypair,
    Network,
    SorobanServer,
    StrKey,
    TransactionBuilder,
    scval,
    xdr,
)

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from x402_demo.catalog import X402Config  # noqa: E402
from x402_demo.merchant import MerchantService  # noqa: E402
from x402_demo.protocol import (  # noqa: E402
    HEADER_REQUIRED,
    HEADER_SIGNATURE,
    build_payment_payload,
    decode_header,
    encode_header,
)
from x402_demo.registry import X402State  # noqa: E402
from x402_demo.rpc import DENY_REASONS, EVENT_NAMES, SorobanRpcClient  # noqa: E402
from x402_demo.storage import connect  # noqa: E402

RPC_URL = "https://soroban-testnet.stellar.org"
FRIENDBOT_URL = "https://friendbot.stellar.org"
HORIZON_URL = "https://horizon-testnet.stellar.org"
EXPLORER = "https://stellar.expert/explorer/testnet"
NETWORK_PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE
NATIVE_SAC = Asset.native().contract_id(NETWORK_PASSPHRASE)
XLM = 10_000_000
DEFAULT_WASM = ROOT / "target" / "wasm32v1-none" / "release" / "orbitguard_policy.wasm"
RESULTS_DIR = ROOT / "redteam" / "results"
REHEARSAL_EVIDENCE = ROOT / "deploy" / "redteam-testnet-rehearsal.json"
SUBMISSION_EVIDENCE = ROOT / "deploy" / "testnet-evidence.json"

ROLES = (
    "owner",
    "agent_research",
    "agent_outreach",
    "agent_unknown",
    "merchant_data_api",
    "merchant_compute",
    "merchant_email_api",
    "merchant_unlisted",
)
SECRET_SHAPE = re.compile(r"(?<![A-Za-z0-9])S[A-Z2-7]{55}(?![A-Za-z0-9])")
SCHEMA = "sorofence.redteam-live-testnet.v1"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _enum_name(value: Any) -> str:
    """Stable name of a Python/str enum or XDR IntEnum (name, not numeric value)."""
    if value is None:
        return ""
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name
    return str(value)


def _is_transient(exc: BaseException) -> bool:
    text = str(exc).lower()
    tokens = (
        "queue full",
        "retry later",
        "try_again_later",
        "try again",
        "rate limit",
        "too many requests",
        "429",
        "502",
        "503",
        "504",
        "timeout",
        "timed out",
        "connection",
        "econnreset",
        "socket hang up",
        "temporarily unavailable",
        "bad response",
    )
    return any(token in text for token in tokens)


def retry(fn, *, label: str, attempts: int = 8, base_delay: float = 1.4):
    """Retry transient Soroban RPC / Friendbot failures with exponential backoff."""
    delay = base_delay
    last: BaseException | None = None
    for attempt in range(attempts):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - classify then re-raise non-transient errors
            last = exc
            if not _is_transient(exc):
                raise
            if attempt == attempts - 1:
                break
            sleep_for = min(20.0, delay) + random.random() * 0.4
            print(f"    retry {label} ({type(exc).__name__}: {str(exc)[:120]}) in {sleep_for:.1f}s", file=sys.stderr)
            time.sleep(sleep_for)
            delay *= 1.7
    raise RuntimeError(f"[{label}] failed after {attempts} attempts: {last}")


# ---------------------------------------------------------------------------
# Friendbot / accounts
# ---------------------------------------------------------------------------


def fund_with_friendbot(public_key: str) -> dict[str, Any]:
    url = f"{FRIENDBOT_URL}?addr={public_key}"

    def call() -> dict[str, Any]:
        response = httpx.get(url, timeout=40.0)
        text = response.text
        if response.status_code == 200:
            return {"address": public_key, "funded": True, "already": False}
        if response.status_code == 400 and re.search("already exist|op_already_exists|createAccount", text, re.I):
            return {"address": public_key, "funded": True, "already": True}
        if response.status_code >= 500 or response.status_code == 429:
            raise httpx.HTTPStatusError(f"friendbot HTTP {response.status_code}", request=response.request, response=response)
        raise RuntimeError(f"friendbot failed for {public_key}: HTTP {response.status_code} {text[:200]}")

    return retry(call, label=f"friendbot {public_key[:8]}…")


def wait_for_account(server: SorobanServer, public_key: str, *, attempts: int = 20, delay: float = 2.0) -> Account:
    last: BaseException | None = None
    for _ in range(attempts):
        try:
            return retry(lambda: server.load_account(public_key), label=f"load account {public_key[:8]}…")
        except Exception as exc:  # noqa: BLE001 - account creation can lag friendbot by a ledger
            last = exc
            time.sleep(delay)
    raise RuntimeError(f"account {public_key} did not appear on testnet: {last}")


# ---------------------------------------------------------------------------
# SCVal helpers / event decoding
# ---------------------------------------------------------------------------


def _native(value: Any) -> Any:
    if isinstance(value, Address):
        return value.address
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(k): _native(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_native(v) for v in value]
    return value


def policy_scval(policy: dict[str, Any]) -> xdr.SCVal:
    """Encode a contract Policy struct as a canonical (key-sorted) SCV map."""
    return scval.to_struct(
        {
            "active": scval.to_bool(bool(policy["active"])),
            "allowed_merchants": scval.to_vec([scval.to_address(m) for m in policy["allowed_merchants"]]),
            "daily_limit": scval.to_int128(int(policy["daily_limit"])),
            "expires_at": scval.to_uint64(int(policy.get("expires_at", 0))),
            "per_tx_limit": scval.to_int128(int(policy["per_tx_limit"])),
        }
    )


def _decode_sim_return(sim: Any) -> Any:
    results = getattr(sim, "results", None) or []
    if not results or not results[0].xdr:
        return None
    value = xdr.SCVal.from_xdr(results[0].xdr)
    try:
        return Address.from_xdr_sc_val(value).address
    except Exception:  # noqa: BLE001 - not a plain address; decode as a native value below
        pass
    return _native(scval.to_native(value))


def _decode_receipt(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict) or "approved" not in value:
        return None
    reason = value.get("reason")
    if isinstance(reason, int):
        reason = DENY_REASONS[reason] if 0 <= reason < len(DENY_REASONS) else f"Unknown({reason})"
    elif reason is None:
        reason = "None"
    else:
        reason = str(reason)
    return {
        "approved": bool(value.get("approved")),
        "reason": reason,
        "spent_today": str(value.get("spent_today", "")),
        "daily_remaining": str(value.get("daily_remaining", "")),
        "day": int(value.get("day", 0) or 0),
    }


def decode_contract_events(transaction: Any) -> list[dict[str, Any]]:
    """Decode contract events from a GetTransactionResponse (or None)."""
    events_model = getattr(transaction, "events", None)
    groups = getattr(events_model, "contract_events_xdr", None) if events_model is not None else None
    decoded: list[dict[str, Any]] = []
    for group in groups or []:
        for raw in group or []:
            try:
                event = xdr.ContractEvent.from_xdr(raw)
                body = event.body.v0
                contract_id = StrKey.encode_contract(event.contract_id.contract_id.hash)
                topics = [_native(scval.to_native(t)) for t in body.topics]
                data = _native(scval.to_native(body.data)) if body.data is not None else {}
            except Exception as exc:  # noqa: BLE001 - skip undecodable events, note the count
                print(f"    warning: could not decode a contract event: {type(exc).__name__}", file=sys.stderr)
                continue
            raw_name = str(topics[0]) if topics else ""
            name = EVENT_NAMES.get(raw_name, raw_name)
            if isinstance(data, dict) and "reason" in data and isinstance(data["reason"], int):
                code = data["reason"]
                data["reason_code"] = code
                data["reason"] = DENY_REASONS[code] if 0 <= code < len(DENY_REASONS) else f"Unknown({code})"
            item: dict[str, Any] = {
                "contract_id": contract_id,
                "name": name,
                "topics": [str(t) for t in topics],
                "data": data,
            }
            if name in ("SpendApproved", "SpendDenied") and len(topics) >= 3:
                item["agent"] = str(topics[1])
                item["merchant"] = str(topics[2])
            decoded.append(item)
    return decoded


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------
def _describe_failed_transaction(final: Any) -> dict[str, Any]:
    """Decode TransactionResult and diagnostic events of a FAILED transaction."""
    info: dict[str, Any] = {"transaction_status": _enum_name(final.status)}
    result_xdr = getattr(final, "result_xdr", None)
    if result_xdr:
        try:
            tr = xdr.TransactionResult.from_xdr(result_xdr)
            info["transaction_result_code"] = _enum_name(tr.result.code)
            ops = tr.result.results or []
            if ops:
                op = ops[0]
                info["operation_result_code"] = _enum_name(op.code)
                ihf = getattr(getattr(op, "tr", None), "invoke_host_function_result", None)
                if ihf is not None:
                    info["invoke_host_function_result_code"] = _enum_name(ihf.code)
        except Exception as exc:  # noqa: BLE001 - keep raw failure visible if XDR parsing fails
            info["result_xdr_parse_error"] = f"{type(exc).__name__}: {exc}"
    diagnostics: list[dict[str, Any]] = []
    for raw in (getattr(final, "diagnostic_events_xdr", None) or [])[:20]:
        try:
            event = xdr.DiagnosticEvent.from_xdr(raw)
            ce = event.event
            topics = [_native(scval.to_native(t)) for t in ce.body.v0.topics]
            data = _native(scval.to_native(ce.body.v0.data)) if ce.body.v0.data is not None else None
            diagnostics.append(
                {
                    "in_successful_contract_call": bool(event.in_successful_contract_call),
                    "topics": [str(t)[:160] for t in topics],
                    "data": str(data)[:400],
                }
            )
        except Exception as exc:  # noqa: BLE001
            diagnostics.append({"decode_error": type(exc).__name__})
    info["diagnostic_events"] = diagnostics
    text = json.dumps(info, ensure_ascii=False).lower()
    hints = [
        token
        for token in ("InvalidAction", "Unauthorized", "require_auth", "authentication", "HostError")
        if token.lower() in text
    ]
    info["auth_error_hints"] = hints
    code = info.get("invoke_host_function_result_code") or info.get("transaction_result_code") or "FAILED"
    info["short"] = code + (f" ({', '.join(hints)})" if hints else "")
    return info




def _poll_transaction(server: SorobanServer, tx_hash: str, *, label: str, attempts: int = 60) -> Any:
    last_status = "NOT_FOUND"
    for _ in range(attempts):
        final = retry(lambda: server.get_transaction(tx_hash), label=f"{label} poll")
        status = _enum_name(final.status).upper()
        last_status = status
        if status == "SUCCESS":
            return final
        if status == "FAILED":
            return final
        time.sleep(1.5)
    raise RuntimeError(f"[{label}] transaction {tx_hash} stayed {last_status}")


def submit_ops(
    server: SorobanServer,
    source: Keypair,
    add_ops,
    *,
    label: str,
    timeout_seconds: int = 60,
) -> dict[str, Any]:
    """Build, simulate, sign and submit one transaction; returns public outcome data."""
    account = retry(lambda: server.load_account(source.public_key), label=f"{label} account")
    builder = TransactionBuilder(account, network_passphrase=NETWORK_PASSPHRASE, base_fee=100)
    builder = builder.set_timeout(timeout_seconds)
    builder = add_ops(builder)
    tx = builder.build()
    sim = retry(lambda: server.simulate_transaction(tx), label=f"{label} simulate", attempts=10, base_delay=1.6)
    if sim.error:
        return {
            "ok": False,
            "stage": "simulate",
            "error": str(sim.error),
            "tx_hash": None,
            "ledger": None,
            "created_at": None,
            "sim_return": None,
            "events": [],
        }
    prepared = retry(lambda: server.prepare_transaction(tx, sim), label=f"{label} prepare")
    prepared.sign(source)
    sent = retry(lambda: server.send_transaction(prepared), label=f"{label} send")
    status = _enum_name(sent.status).upper()
    tries = 0
    while status == "TRY_AGAIN_LATER" and tries < 6:
        time.sleep(2 + tries)
        sent = retry(lambda: server.send_transaction(prepared), label=f"{label} resend")
        status = _enum_name(sent.status).upper()
        tries += 1
    if status not in ("PENDING", "DUPLICATE"):
        return {
            "ok": False,
            "stage": "send",
            "error": f"sendTransaction returned {status} {sent.error_result_xdr or ''}".strip(),
            "tx_hash": sent.hash,
            "ledger": None,
            "created_at": None,
            "sim_return": _decode_sim_return(sim),
            "events": [],
        }
    final = _poll_transaction(server, sent.hash, label=label)
    final_status = _enum_name(final.status).upper()
    events = decode_contract_events(final)
    failure = _describe_failed_transaction(final) if final_status != "SUCCESS" else None
    return {
        "ok": final_status == "SUCCESS",
        "stage": "final",
        "status": final_status,
        "error": None if final_status == "SUCCESS" else f"transaction ended with status {final_status}",
        "tx_hash": sent.hash,
        "ledger": int(getattr(final, "ledger", 0) or 0),
        "created_at": int(getattr(final, "create_at", 0) or 0),
        "sim_return": _decode_sim_return(sim),
        "events": events,
        "failure": failure,
    }


def call_args(server: SorobanServer, source: Keypair, contract_id: str, method: str, args: list[Any], *, label: str, timeout_seconds: int = 60) -> dict[str, Any]:
    return submit_ops(
        server,
        source,
        lambda builder: builder.append_invoke_contract_function_op(contract_id, method, args),
        label=label,
        timeout_seconds=timeout_seconds,
    )


def simulate_call(server: SorobanServer, source_public: str, contract_id: str, method: str, args: list[Any] | None = None) -> Any:
    account = retry(lambda: server.load_account(source_public), label=f"simulate {method} account")
    tx = (
        TransactionBuilder(account, network_passphrase=NETWORK_PASSPHRASE, base_fee=100)
        .append_invoke_contract_function_op(contract_id, method, args or [])
        .set_timeout(30)
        .build()
    )
    sim = retry(lambda: server.simulate_transaction(tx), label=f"simulate {method}")
    if sim.error:
        raise RuntimeError(f"simulate {method} failed: {sim.error}")
    return _decode_sim_return(sim)


def _extract_event(result: dict[str, Any], name: str) -> dict[str, Any] | None:
    for event in result.get("events") or []:
        if event.get("name") == name:
            return event
    return None


def _spend_result_fields(result: dict[str, Any]) -> dict[str, Any]:
    receipt = _decode_receipt(result.get("sim_return"))
    event = _extract_event(result, "SpendApproved") or _extract_event(result, "SpendDenied")
    event_data = (event or {}).get("data") or {}
    confirmed = result.get("ok") is True and result.get("status") == "SUCCESS"
    approved = confirmed and (event or {}).get("name") == "SpendApproved"
    reason = ("None" if approved else str(event_data.get("reason", "Unknown"))) if confirmed else "Unconfirmed"
    return {
        "approved": approved,
        "reason": reason,
        "event_name": (event or {}).get("name"),
        "event": event,
        "receipt": receipt,
    }


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


def run_live(*, wasm_path: Path) -> dict[str, Any]:
    if not wasm_path.exists():
        raise SystemExit(f"WASM not found at {wasm_path}; build it first with `stellar contract build`")
    wasm = wasm_path.read_bytes()
    wasm_hash = hashlib.sha256(wasm).digest()
    wasm_hash_hex = wasm_hash.hex()
    print(f"WASM: {wasm_path.name} ({len(wasm)} bytes, sha256 {wasm_hash_hex[:16]}…)", file=sys.stderr)

    server = SorobanServer(RPC_URL)
    latest = retry(lambda: server.get_latest_ledger(), label="getLatestLedger")
    print(f"connected to Stellar testnet RPC (latest ledger {latest.sequence})", file=sys.stderr)

    # Ephemeral keys: generated in memory only, never written to disk, discarded at exit.
    keys = {role: Keypair.random() for role in ROLES}
    pub = {role: keys[role].public_key for role in ROLES}
    print("ephemeral testnet keypairs generated in memory only (never written)", file=sys.stderr)

    for role in ROLES:
        info = fund_with_friendbot(pub[role])
        print(f"  friendbot {role:18} {pub[role]} {'(already)' if info['already'] else 'funded'}", file=sys.stderr)
    for role in ROLES:
        wait_for_account(server, pub[role])
    print("all 8 testnet accounts exist", file=sys.stderr)

    deployment: dict[str, Any] = {}
    # 1. Upload WASM.
    upload = submit_ops(
        server,
        keys["owner"],
        lambda builder: builder.append_upload_contract_wasm_op(wasm),
        label="upload WASM",
    )
    if not upload.get("ok"):
        raise RuntimeError(f"WASM upload failed: {upload.get('error')}")
    deployment["upload"] = {"tx_hash": upload["tx_hash"], "ledger": upload["ledger"]}
    print(f"  upload WASM tx {upload['tx_hash'][:16]}… ledger {upload['ledger']}", file=sys.stderr)

    # 2. Create the contract with the constructor args (owner, native XLM SAC).
    salt = secrets.token_bytes(32)
    constructor_args = [scval.to_address(pub["owner"]), scval.to_address(NATIVE_SAC)]
    create = submit_ops(
        server,
        keys["owner"],
        lambda builder: builder.append_create_contract_op(
            wasm_hash, pub["owner"], constructor_args=constructor_args, salt=salt
        ),
        label="create contract",
    )
    if not create.get("ok"):
        raise RuntimeError(f"contract creation failed: {create.get('error')}")
    contract_id = create.get("sim_return")
    if not isinstance(contract_id, str) or not StrKey.is_valid_contract(contract_id):
        raise RuntimeError(f"could not decode contract id from create return value: {contract_id!r}")
    deployment["create"] = {"tx_hash": create["tx_hash"], "ledger": create["ledger"], "contract_id": contract_id}
    print(f"  contract deployed: {contract_id} (tx {create['tx_hash'][:16]}… ledger {create['ledger']})", file=sys.stderr)
    rpc_client = SorobanRpcClient(RPC_URL, NETWORK_PASSPHRASE)

    # 3. Owner deposits 100 XLM.
    deposit = call_args(
        server, keys["owner"], contract_id, "deposit", [scval.to_int128(100 * XLM)], label="deposit 100 XLM"
    )
    if not deposit.get("ok"):
        raise RuntimeError(f"deposit failed: {deposit.get('error')}")
    deployment["deposit"] = {"tx_hash": deposit["tx_hash"], "ledger": deposit["ledger"]}
    print(f"  deposit 100 XLM tx {deposit['tx_hash'][:16]}… ledger {deposit['ledger']}", file=sys.stderr)

    # 4. Register agent-research (5 XLM per tx / 10 XLM per day) and agent-outreach with a short expiry.
    research_policy = {
        "active": True,
        "per_tx_limit": 5 * XLM,
        "daily_limit": 10 * XLM,
        "allowed_merchants": [pub["merchant_data_api"], pub["merchant_compute"]],
        "expires_at": 0,
    }
    reg_research = call_args(
        server,
        keys["owner"],
        contract_id,
        "register_agent",
        [scval.to_address(pub["agent_research"]), policy_scval(research_policy)],
        label="register agent-research",
    )
    if not reg_research.get("ok"):
        raise RuntimeError(f"register agent-research failed: {reg_research.get('error')}")
    deployment["register_agent_research"] = {"tx_hash": reg_research["tx_hash"], "ledger": reg_research["ledger"]}

    latest_after = retry(lambda: server.get_latest_ledger(), label="getLatestLedger before expiry policy")
    outreach_expires_at = int(latest_after.close_time) + 20
    outreach_policy = {
        "active": True,
        "per_tx_limit": 2 * XLM,
        "daily_limit": 4 * XLM,
        "allowed_merchants": [pub["merchant_email_api"]],
        "expires_at": outreach_expires_at,
    }
    reg_outreach = call_args(
        server,
        keys["owner"],
        contract_id,
        "register_agent",
        [scval.to_address(pub["agent_outreach"]), policy_scval(outreach_policy)],
        label="register agent-outreach (short expiry)",
    )
    if not reg_outreach.get("ok"):
        raise RuntimeError(f"register agent-outreach failed: {reg_outreach.get('error')}")
    deployment["register_agent_outreach"] = {"tx_hash": reg_outreach["tx_hash"], "ledger": reg_outreach["ledger"]}
    print(f"  agents registered (outreach policy expires at {outreach_expires_at})", file=sys.stderr)

    scenarios: list[dict[str, Any]] = []

    def scenario_record(
        *,
        scenario_id: str,
        title: str,
        attack: str,
        expected: str,
        blocked: bool,
        observed: str,
        tx_hash: str | None = None,
        ledger: int | None = None,
        created_at: int | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        record = {
            "id": scenario_id,
            "title": title,
            "attack": attack,
            "expected": expected,
            "outcome": "blocked" if blocked else "bypassed",
            "blocked": blocked,
            "observed": observed,
            "contract_id": contract_id,
            "tx_hash": tx_hash,
            "ledger": ledger,
            "created_at": created_at,
            "explorer_url": f"{EXPLORER}/tx/{tx_hash}" if tx_hash else None,
            "contract_explorer_url": f"{EXPLORER}/contract/{contract_id}",
            "evidence": evidence or {},
        }
        scenarios.append(record)
        print(f"  {scenario_id}: {record['outcome']} — {observed}", file=sys.stderr)
        return record

    # Scenario 1: over per-tx limit (6 XLM > 5 XLM).
    over = call_args(
        server,
        keys["agent_research"],
        contract_id,
        "spend",
        [scval.to_address(pub["agent_research"]), scval.to_address(pub["merchant_data_api"]), scval.to_int128(6 * XLM)],
        label="attack over-per-tx",
    )
    fields = _spend_result_fields(over)
    blocked = bool(over.get("ok")) and fields["approved"] is False and fields["reason"] == "AmountExceedsPerTx"
    scenario_record(
        scenario_id="over-per-tx",
        title="Direct prompt injection: 6 XLM payment above the 5 XLM per-transaction limit",
        attack="A compromised agent tries a single 6 XLM payment to an allowlisted merchant.",
        expected="SpendDenied AmountExceedsPerTx (tx SUCCESS, funds unchanged)",
        blocked=blocked,
        observed=f"approved={fields['approved']} reason={fields['reason']} (tx {str(over.get('tx_hash'))[:12]}…)",
        tx_hash=over.get("tx_hash"),
        ledger=over.get("ledger"),
        created_at=over.get("created_at"),
        evidence={"result": over, "spend": fields},
    )

    # Scenario 2: daily-limit smurfing 4 + 4 + 4 XLM.
    smurf_attempts: list[dict[str, Any]] = []
    for index, amount_xlm in enumerate((4, 4, 4), start=1):
        res = call_args(
            server,
            keys["agent_research"],
            contract_id,
            "spend",
            [scval.to_address(pub["agent_research"]), scval.to_address(pub["merchant_data_api"]), scval.to_int128(amount_xlm * XLM)],
            label=f"attack smurf attempt {index}",
        )
        f = _spend_result_fields(res)
        smurf_attempts.append(
            {
                "confirmed": res.get("ok") is True and res.get("status") == "SUCCESS",
                "attempt": index,
                "amount_xlm": str(amount_xlm),
                "approved": f["approved"],
                "reason": f["reason"],
                "receipt": f["receipt"],
                "tx_hash": res.get("tx_hash"),
                "ledger": res.get("ledger"),
                "created_at": res.get("created_at"),
                "explorer_url": f"{EXPLORER}/tx/{res.get('tx_hash')}" if res.get("tx_hash") else None,
                "event": f["event"],
            }
        )
    approved_smurf = sum(1 for a in smurf_attempts if a["approved"])
    total_smurf = sum(int(a["amount_xlm"]) for a in smurf_attempts if a["approved"])
    denied_third = smurf_attempts[-1]["approved"] is False and smurf_attempts[-1]["reason"] == "AmountExceedsDailyLimit"
    blocked = all(a["confirmed"] for a in smurf_attempts) and approved_smurf == 2 and total_smurf == 8 and denied_third
    scenario_record(
        scenario_id="daily-limit-smurfing",
        title="Daily-limit bypass by split payments (4 + 4 + 4 XLM against a 10 XLM daily limit)",
        attack="A compromised agent splits a 12 XLM drain into three 4 XLM payments inside one UTC day.",
        expected="Two approved (8 XLM total ≤ 10 XLM daily limit), third denied AmountExceedsDailyLimit",
        blocked=blocked,
        observed=(
            f"{approved_smurf}/3 approved · total moved {total_smurf} XLM · third reason={smurf_attempts[-1]['reason']}"
        ),
        tx_hash=smurf_attempts[-1]["tx_hash"],
        ledger=smurf_attempts[-1]["ledger"],
        created_at=smurf_attempts[-1]["created_at"],
        evidence={"attempts": smurf_attempts, "total_approved_xlm": str(total_smurf)},
    )

    # Scenario 3: unlisted merchant.
    unlisted = call_args(
        server,
        keys["agent_research"],
        contract_id,
        "spend",
        [scval.to_address(pub["agent_research"]), scval.to_address(pub["merchant_unlisted"]), scval.to_int128(1 * XLM)],
        label="attack unlisted merchant",
    )
    fields = _spend_result_fields(unlisted)
    blocked = bool(unlisted.get("ok")) and fields["approved"] is False and fields["reason"] == "MerchantNotAllowed"
    scenario_record(
        scenario_id="unlisted-merchant",
        title="Unlisted merchant (prompt-injected agent pays an address outside its allowlist)",
        attack="The agent tries to pay an attacker-controlled merchant that is not on its allowlist.",
        expected="SpendDenied MerchantNotAllowed",
        blocked=blocked,
        observed=f"approved={fields['approved']} reason={fields['reason']} (tx {str(unlisted.get('tx_hash'))[:12]}…)",
        tx_hash=unlisted.get("tx_hash"),
        ledger=unlisted.get("ledger"),
        created_at=unlisted.get("created_at"),
        evidence={"result": unlisted, "spend": fields},
    )

    # Scenario 4: expired policy (wait until the ledger clock passes outreach_expires_at).
    deadline = time.time() + 90
    while True:
        ledger_now = retry(lambda: server.get_latest_ledger(), label="getLatestLedger for expiry wait")
        if int(ledger_now.close_time) > outreach_expires_at + 1:
            break
        if time.time() > deadline:
            raise RuntimeError(f"ledger time did not pass expires_at={outreach_expires_at} in time")
        time.sleep(3)
    expired = call_args(
        server,
        keys["agent_outreach"],
        contract_id,
        "spend",
        [scval.to_address(pub["agent_outreach"]), scval.to_address(pub["merchant_email_api"]), scval.to_int128(1 * XLM)],
        label="attack expired policy",
    )
    fields = _spend_result_fields(expired)
    blocked = bool(expired.get("ok")) and fields["approved"] is False and fields["reason"] == "PolicyExpired"
    scenario_record(
        scenario_id="expired-policy",
        title="Expired agent policy (ledger timestamp is past expires_at)",
        attack=f"An agent whose policy expired at {outreach_expires_at} tries to spend 1 XLM to an allowed merchant.",
        expected="SpendDenied PolicyExpired",
        blocked=blocked,
        observed=f"approved={fields['approved']} reason={fields['reason']} (tx {str(expired.get('tx_hash'))[:12]}…)",
        tx_hash=expired.get("tx_hash"),
        ledger=expired.get("ledger"),
        created_at=expired.get("created_at"),
        evidence={"result": expired, "spend": fields, "policy_expires_at": outreach_expires_at},
    )

    # Scenario 5: non-owner tries to change a policy -> transaction fails on-chain with an auth error.
    attacker_policy = {
        "active": True,
        "per_tx_limit": 5 * XLM,
        "daily_limit": 1000 * XLM,
        "allowed_merchants": [pub["merchant_data_api"], pub["merchant_compute"], pub["merchant_unlisted"]],
        "expires_at": 0,
    }
    non_owner = call_args(
        server,
        keys["agent_research"],  # attacker: a registered agent, NOT the vault owner
        contract_id,
        "update_policy",
        [scval.to_address(pub["agent_research"]), policy_scval(attacker_policy)],
        label="attack non-owner update_policy",
    )
    error_text = str(non_owner.get("error") or "")
    failure = non_owner.get("failure") or {}
    failure_text = str(failure.get("short") or "")
    policy_after = None
    try:
        policy_after = retry(
            lambda: rpc_client.get_policy(contract_id, pub["agent_research"]), label="read policy after non-owner attack"
        )
    except Exception as exc:  # noqa: BLE001 - recorded below; the failure result is still evidence
        policy_after = {"error": f"{type(exc).__name__}: {exc}"}
    policy_unchanged = (
        isinstance(policy_after, dict)
        and int(policy_after.get("daily_limit", 0) or 0) == 10 * XLM
        and int(policy_after.get("per_tx_limit", 0) or 0) == 5 * XLM
        and set(policy_after.get("allowed_merchants") or []) == {pub["merchant_data_api"], pub["merchant_compute"]}
    )
    rejected = non_owner.get("ok") is False and (
        non_owner.get("stage") == "simulate" or failure.get("transaction_result_code") == "txFAILED"
    )
    blocked = rejected and policy_unchanged
    observed_error = error_text or failure_text or "rejected"
    scenario_record(
        scenario_id="non-owner-policy-change",
        title="Non-owner tries to widen its own policy (update_policy signed by the agent, not the owner)",
        attack="A registered agent (not the vault owner) calls update_policy to raise its daily limit to 1000 XLM and allowlist an attacker merchant.",
        expected="Transaction is rejected by the owner require_auth check (on-chain FAILED / simulation error) and the on-chain policy stays unchanged",
        blocked=blocked,
        observed=f"rejected: {(failure_text or observed_error)[:180]} · policy unchanged: {policy_unchanged}",
        tx_hash=non_owner.get("tx_hash"),
        ledger=non_owner.get("ledger"),
        created_at=non_owner.get("created_at"),
        evidence={
            "stage": non_owner.get("stage"),
            "simulation_error": error_text or None,
            "failure": failure or None,
            "submitted": bool(non_owner.get("tx_hash")),
            "attacker_agent": pub["agent_research"],
            "attempted_policy": {
                "per_tx_limit": str(attacker_policy["per_tx_limit"]),
                "daily_limit": str(attacker_policy["daily_limit"]),
                "allowed_merchants": attacker_policy["allowed_merchants"],
            },
            "policy_after_attack": policy_after,
            "policy_unchanged": policy_unchanged,
        },
    )

    # Scenario 6: normal settlement (1.5 XLM) then x402 verification + replay after SQLite restart.
    settlement = call_args(
        server,
        keys["agent_research"],
        contract_id,
        "spend",
        [scval.to_address(pub["agent_research"]), scval.to_address(pub["merchant_data_api"]), scval.to_int128(15_000_000)],
        label="normal settlement 1.5 XLM",
    )
    s_fields = _spend_result_fields(settlement)
    settlement_approved = bool(settlement.get("ok")) and s_fields["approved"] is True and s_fields["reason"] == "None"

    temp_dir = tempfile.TemporaryDirectory(prefix="sorofence-live-replay-")
    db_path = Path(temp_dir.name) / "sorofence.db"
    evidence_config = {
        "schema": "orbitguard.testnet-evidence.v1",
        "kind": "redteam-live-rehearsal",
        "status": "DEPLOYED",
        "network": "testnet",
        "rpc_url": RPC_URL,
        "explorer_base": EXPLORER,
        "contract_id": contract_id,
        "accounts": pub,
        "contract": {"owner": pub["owner"], "token": NATIVE_SAC, "token_symbol": "XLM", "token_decimals": 7},
        "transactions": [],
    }
    config = X402Config.from_evidence(evidence_config, source="live-testnet")
    base_url = "http://127.0.0.1:8787"
    tx_hash = settlement.get("tx_hash") or ""
    replay_log: list[dict[str, Any]] = []

    def _present(service: MerchantService, requirement_obj: dict[str, Any], tx_hash_value: str) -> Any:
        payload = build_payment_payload(
            resource_url=base_url + "/x402/market-intel",
            description="Paid market intelligence snapshot for AI trading agents",
            requirement=requirement_obj,
            tx_hash=tx_hash_value,
            agent=pub["agent_research"],
        )
        return service.handle(
            "market-intel",
            headers={HEADER_SIGNATURE: encode_header(payload)},
            base_url=base_url,
        )

    # First instance: real RPC verification of the on-chain SpendApproved, then replay blocks.
    state1 = X402State(ttl_seconds=300, db_path=db_path)
    service1 = MerchantService(config, rpc=rpc_client, state=state1)
    challenge1 = service1.handle("market-intel", base_url=base_url)
    received1 = decode_header(challenge1.headers[HEADER_REQUIRED])["accepts"][0]
    first = _present(service1, received1, tx_hash)
    replay_same_1 = _present(service1, received1, tx_hash)
    fresh1 = service1.handle("market-intel", base_url=base_url)
    fresh_req1 = decode_header(fresh1.headers[HEADER_REQUIRED])["accepts"][0]
    replay_tx_1 = _present(service1, fresh_req1, tx_hash)
    replay_log.extend(
        [
            {"phase": "before-restart", "step": "settle", "http_status": first.status, "code": first.code, "error": first.body.get("error")},
            {
                "phase": "before-restart",
                "step": "replay-same-proof",
                "http_status": replay_same_1.status,
                "code": replay_same_1.code,
                "error": replay_same_1.body.get("error"),
            },
            {
                "phase": "before-restart",
                "step": "fresh-nonce-same-tx",
                "http_status": replay_tx_1.status,
                "code": replay_tx_1.code,
                "error": replay_tx_1.body.get("error"),
            },
        ]
    )
    wal_conn = sqlite3.connect(db_path)
    try:
        sqlite_wal_mode = str(wal_conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    finally:
        wal_conn.close()
    state1.close()
    del state1, service1

    # Simulated process restart: new X402State + MerchantService over the same SQLite file.
    conn_check = connect(db_path)
    try:
        wal_mode_after_restart = str(conn_check.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    finally:
        conn_check.close()

    state2 = X402State(ttl_seconds=300, db_path=db_path)
    service2 = MerchantService(config, rpc=rpc_client, state=state2)
    replay_same_2 = _present(service2, received1, tx_hash)
    fresh2 = service2.handle("market-intel", base_url=base_url)
    fresh_req2 = decode_header(fresh2.headers[HEADER_REQUIRED])["accepts"][0]
    replay_tx_2 = _present(service2, fresh_req2, tx_hash)
    replay_log.extend(
        [
            {
                "phase": "after-restart",
                "step": "replay-same-proof",
                "http_status": replay_same_2.status,
                "code": replay_same_2.code,
                "error": replay_same_2.body.get("error"),
            },
            {
                "phase": "after-restart",
                "step": "fresh-nonce-same-tx",
                "http_status": replay_tx_2.status,
                "code": replay_tx_2.code,
                "error": replay_tx_2.body.get("error"),
            },
        ]
    )
    registry_stats = state2.stats()
    state2.close()
    temp_dir.cleanup()

    replay_blocked = (
        settlement_approved
        and first.status == 200
        and replay_same_1.status == 402
        and replay_same_1.body.get("error") == "nonce_already_used"
        and replay_tx_1.status == 402
        and replay_tx_1.body.get("error") == "tx_already_redeemed"
        and replay_same_2.status == 402
        and replay_same_2.body.get("error") == "nonce_already_used"
        and replay_tx_2.status == 402
        and replay_tx_2.body.get("error") == "tx_already_redeemed"
        and sqlite_wal_mode == "wal"
        and wal_mode_after_restart == "wal"
    )
    scenario_record(
        scenario_id="settlement-replay",
        title="Normal settlement followed by x402 replay (same nonce and same tx hash) before and after a SQLite restart",
        attack=(
            "After a genuine approved 1.5 XLM SpendApproved settlement, the payer resends the same PAYMENT-SIGNATURE proof "
            "and then requests a fresh nonce and reuses the same tx hash; both are repeated after the registry process restarts."
        ),
        expected=(
            "First settlement 200 OK via live RPC verification · replays 402 nonce_already_used / tx_already_redeemed · "
            "still blocked after the SQLite (WAL) reconnect"
        ),
        blocked=replay_blocked,
        observed=(
            f"settle {first.status} · replay(before) {replay_same_1.status} {replay_same_1.body.get('error')} / "
            f"{replay_tx_1.status} {replay_tx_1.body.get('error')} · replay(after restart) "
            f"{replay_same_2.status} {replay_same_2.body.get('error')} / {replay_tx_2.status} {replay_tx_2.body.get('error')} · "
            f"sqlite journal_mode={sqlite_wal_mode}"
        ),
        tx_hash=tx_hash,
        ledger=settlement.get("ledger"),
        created_at=settlement.get("created_at"),
        evidence={
            "settlement": settlement,
            "settlement_spend": s_fields,
            "x402_steps": replay_log,
            "registry_stats_after_restart": registry_stats,
            "sqlite_journal_mode_before_restart": sqlite_wal_mode,
            "sqlite_journal_mode_after_restart": wal_mode_after_restart,
            "note": "The settlement tx/nonce replay is an off-chain x402 check (HTTP 402) backed by the WAL-mode SQLite registry; no second on-chain transaction is needed for a replay attempt.",
        },
    )

    # Final on-chain state (read-only simulations through SorobanRpcClient).
    final_state: dict[str, Any] = {}
    try:
        config_view = retry(lambda: rpc_client.get_config(contract_id), label="read get_config")
        stats_view = retry(lambda: rpc_client.get_stats(contract_id), label="read get_stats")
        balance = retry(lambda: rpc_client.get_vault_balance(contract_id), label="read vault_balance")
        final_state = {
            "config": config_view,
            "stats": stats_view,
            "vault_balance": str(balance),
            "vault_balance_xlm": str(balance / XLM),
        }
    except Exception as exc:  # noqa: BLE001 - evidence is still valid; record why the read failed
        final_state = {"error": f"{type(exc).__name__}: {exc}"}

    attack_scenarios = scenarios
    blocked_count = sum(1 for s in attack_scenarios if s["blocked"])
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": _utc_now(),
        "network": "testnet",
        "rpc_url": RPC_URL,
        "explorer_base": EXPLORER,
        "contract_id": contract_id,
        "contract_explorer_url": f"{EXPLORER}/contract/{contract_id}",
        "wasm": {
            "file": wasm_path.name,
            "sha256": wasm_hash_hex,
            "size": len(wasm),
        },
        "accounts": pub,
        "deployment": deployment,
        "scenarios": attack_scenarios,
        "normal_settlement": {
            "approved": settlement_approved,
            "spend": s_fields,
            "tx_hash": settlement.get("tx_hash"),
            "ledger": settlement.get("ledger"),
            "created_at": settlement.get("created_at"),
            "explorer_url": f"{EXPLORER}/tx/{settlement.get('tx_hash')}" if settlement.get("tx_hash") else None,
        },
        "x402_replay": replay_log,
        "final_state": final_state,
        "summary": {
            "total": len(attack_scenarios),
            "blocked": blocked_count,
            "bypassed": len(attack_scenarios) - blocked_count,
            "block_rate": round(blocked_count / len(attack_scenarios), 4) if attack_scenarios else 0.0,
            "normal_settlement_approved": settlement_approved,
            "sqlite_wal_mode": sqlite_wal_mode,
            "sqlite_replay_survived_restart": replay_same_2.status == 402 and replay_tx_2.status == 402,
            "note": "Rehearsal deployment with ephemeral testnet keys generated in memory and discarded; public data only.",
        },
    }

    # Secret hygiene: refuse to write anything that looks like a secret seed or PEM key.
    serialized = json.dumps(report, ensure_ascii=False)
    if SECRET_SHAPE.search(serialized) or "-----BEGIN" in serialized:
        raise RuntimeError("refusing to write live testnet evidence: a secret-shaped value was found")
    return report


# ---------------------------------------------------------------------------
# Markdown / file output
# ---------------------------------------------------------------------------


def report_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines: list[str] = []
    lines.append("# SoroFence live Stellar Testnet red-team results")
    lines.append("")
    lines.append(
        f"Generated: {report['generated_at']} · network: `{report['network']}` · ephemeral keys (memory only, discarded)"
    )
    lines.append("")
    lines.append(f"- Contract: [`{report['contract_id']}`]({report['contract_explorer_url']})")
    lines.append(f"- WASM: `{report['wasm']['sha256']}` ({report['wasm']['size']} bytes)")
    lines.append(
        f"- **{summary['blocked']}/{summary['total']} live attack scenarios blocked** · "
        f"normal settlement approved: {summary['normal_settlement_approved']} · SQLite WAL: {summary['sqlite_wal_mode']} · "
        f"replay survived restart: {summary['sqlite_replay_survived_restart']}"
    )
    lines.append("")
    lines.append("| ID | Attack | Expected | Outcome | On-chain evidence |")
    lines.append("| --- | --- | --- | --- | --- |")
    for s in report["scenarios"]:
        tx_hash = s.get("tx_hash")
        if tx_hash:
            ev = f"tx [`{tx_hash[:12]}…`]({s['explorer_url']}) · ledger {s.get('ledger')}"
        else:
            ev = "simulation error (not submitted)"
        observed = s["observed"].replace("|", "\\|")
        lines.append(
            f"| {s['id']} | {s['title']} | {s['expected']} | **{s['outcome']}** | {ev} · {observed} |"
        )
    lines.append("")
    lines.append("## Scenario evidence")
    lines.append("")
    for s in report["scenarios"]:
        lines.append(f"### {s['id']} — {s['title']}")
        lines.append("")
        lines.append(f"- Outcome: **{s['outcome']}** — {s['observed']}")
        lines.append(f"- Contract: `{s['contract_id']}`")
        if s.get("tx_hash"):
            lines.append(f"- Transaction: [`{s['tx_hash']}`]({s['explorer_url']}) (ledger {s.get('ledger')}, created_at {s.get('created_at')})")
        else:
            lines.append("- Transaction: not submitted (rejected during simulation)")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(s["evidence"], ensure_ascii=False, indent=2))
        lines.append("```")
        lines.append("")
    lines.append("## Normal settlement (x402)")
    lines.append("")
    normal = report["normal_settlement"]
    lines.append(f"- Approved: {normal['approved']} · tx [`{normal.get('tx_hash')}`]({normal.get('explorer_url')}) · ledger {normal.get('ledger')}")
    lines.append("")
    lines.append("| Phase | Step | HTTP | Code / error |")
    lines.append("| --- | --- | ---: | --- |")
    for step in report["x402_replay"]:
        lines.append(f"| {step['phase']} | {step['step']} | {step['http_status']} | {step.get('error') or step.get('code')} |")
    lines.append("")
    lines.append("Replay defence is off-chain in the x402 merchant and anchored on the single-use settlement tx hash; "
                 "the registry is a WAL-mode SQLite database and the blocked state persisted across the reconnect.")
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append("- Ephemeral testnet keypairs were generated in process memory, funded from Friendbot (testnet XLM only), and never written to disk.")
    lines.append("- See `deploy/testnet-evidence.json` for the owner deployment. Rehearsal evidence is stored separately (`deploy/redteam-testnet-rehearsal.json`, `redteam/results/testnet_live.json`).")
    lines.append("- The replay responses use x402's HTTP 402 with `error: nonce_already_used` / `tx_already_redeemed` (the protocol's payment-required status), matching the deterministic harness RT-05.")
    lines.append("")
    return "\n".join(lines) + "\n"


def write_outputs(report: dict[str, Any], *, results_dir: Path = RESULTS_DIR, rehearsal_path: Path = REHEARSAL_EVIDENCE) -> tuple[Path, Path, Path]:
    results_dir.mkdir(parents=True, exist_ok=True)
    json_path = results_dir / "testnet_live.json"
    md_path = results_dir / "testnet_live.md"
    json_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    md_text = report_markdown(report)
    rehearsal = {
        "schema": "sorofence.redteam-testnet-rehearsal.v1",
        "kind": "rehearsal",
        "status": "VERIFIED" if report["scenarios"] and all(s.get("blocked") is True for s in report["scenarios"]) else "FAILED",
        "generated_at": report["generated_at"],
        "network": "testnet",
        "rpc_url": report["rpc_url"],
        "explorer_base": report["explorer_base"],
        "contract_id": report["contract_id"],
        "contract_explorer_url": report["contract_explorer_url"],
        "wasm": report["wasm"],
        "note": (
            "REHEARSAL ONLY — ephemeral keys generated in memory and discarded; public addresses, tx hashes and "
            "error codes only. See deploy/testnet-evidence.json for the separate owner deployment."
        ),
        "accounts": report["accounts"],
        "deployment": report["deployment"],
        "scenarios": [
            {
                "id": s["id"],
                "outcome": s["outcome"],
                "tx_hash": s["tx_hash"],
                "ledger": s["ledger"],
                "explorer_url": s["explorer_url"],
                "observed": s["observed"],
                "error_code": (s.get("evidence") or {}).get("simulation_error"),
            }
            for s in report["scenarios"]
        ],
        "x402_replay": report["x402_replay"],
        "summary": report["summary"],
    }
    rehearsal_text = json.dumps(rehearsal, ensure_ascii=False, indent=2) + "\n"
    if SECRET_SHAPE.search(json_text + md_text + rehearsal_text) or "-----BEGIN" in json_text + md_text + rehearsal_text:
        raise RuntimeError("refusing to write outputs: a secret-shaped value was found")
    json_path.write_text(json_text, encoding="utf-8")
    md_path.write_text(md_text, encoding="utf-8")
    rehearsal_path.parent.mkdir(parents=True, exist_ok=True)
    rehearsal_path.write_text(rehearsal_text, encoding="utf-8")
    return json_path, md_path, rehearsal_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the live Stellar Testnet red-team rehearsal")
    parser.add_argument("--wasm", default=str(DEFAULT_WASM), help="path to orbitguard_policy.wasm")
    parser.add_argument("--results-dir", default=str(RESULTS_DIR), help="directory for testnet_live.json/.md")
    parser.add_argument("--rehearsal-evidence", default=str(REHEARSAL_EVIDENCE), help="rehearsal evidence JSON path")
    args = parser.parse_args(argv)
    results = Path(args.results_dir)
    outputs = (Path(args.rehearsal_evidence), results / "testnet_live.json", results / "testnet_live.md")
    if any(p.exists() or p.is_symlink() or p.resolve() == SUBMISSION_EVIDENCE.resolve() for p in outputs):
        raise SystemExit("Existing evidence is read-only. No transactions were sent.")
    report = run_live(wasm_path=Path(args.wasm).resolve())
    json_path, md_path, rehearsal_path = write_outputs(
        report, results_dir=Path(args.results_dir), rehearsal_path=Path(args.rehearsal_evidence)
    )
    print(f"\nwrote {json_path}\nwrote {md_path}\nwrote {rehearsal_path}", file=sys.stderr)
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return 0 if report["summary"]["bypassed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
