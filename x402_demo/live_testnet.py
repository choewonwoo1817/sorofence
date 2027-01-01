"""One-command live Stellar Testnet x402 buyer demo.

This module runs the whole paid-request lifecycle against real Stellar Testnet
state with ephemeral in-memory keys (Friendbot testnet XLM only; keys are
discarded when the function returns and never returned, logged or written):

  1. generate ephemeral owner / agent / merchant keypairs in memory
  2. fund them from Friendbot
  3. upload ``orbitguard_policy.wasm`` and create a fresh OrbitGuardPolicy vault
     (``__constructor(owner, native XLM SAC)``), deposit XLM and register the
     agent policy (per-tx limit = resource price, allowlist = merchant)
  4. GET the paid x402 resource over HTTP -> ``402 Payment Required`` with a
     ``PAYMENT-REQUIRED`` challenge (nonce, requirement)
  5. simulate ``preview_spend`` on-chain, sign and submit a real ``spend``
     transaction on Stellar Testnet (source = agent key)
  6. present ``PAYMENT-SIGNATURE`` (the settlement tx hash) -> the merchant
     verifies the transaction + SpendApproved event through Soroban RPC ->
     ``200 OK`` with a verified receipt
  7. replay the same proof (``402 nonce_already_used``) and a fresh nonce with
     the same tx hash (``402 tx_already_redeemed``)

The returned result dict contains public data only (addresses, hashes, ledgers,
status codes, timings). ``run_live_testnet_demo`` is shared by
``scripts/demo-live-x402.py`` and the MCP tool's explicit ``mode="live_testnet"``.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI
from stellar_sdk import Keypair, Network, SorobanServer, StrKey, TransactionBuilder, scval, xdr
from stellar_sdk.exceptions import SorobanRpcErrorResponse

from .catalog import AGENT_ROLE_BY_ID, MERCHANT_ROLE_BY_ID, SPECS_BY_ID, X402Config
from .merchant import MerchantService, build_x402_router, capability_terms
from .protocol import (
    HEADER_REQUIRED,
    HEADER_RESPONSE,
    HEADER_SIGNATURE,
    NETWORK,
    build_payment_payload,
    decode_header,
    encode_header,
)
from .registry import X402State
from .rpc import RPC_URL, SorobanRpcClient, policy_to_scval

NETWORK_PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE
FRIENDBOT_URL = "https://friendbot.stellar.org"
EXPLORER_BASE = "https://stellar.expert/explorer/testnet"
NATIVE_SAC_TESTNET = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
ONE_XLM = 10_000_000
DEFAULT_WASM = Path(__file__).resolve().parent.parent / "target" / "wasm32v1-none" / "release" / "orbitguard_policy.wasm"
BASE_FEE = 100_000
QUOTE_TTL_SECONDS = 300
MAX_LOG_CHARS = 500
SECRET_SEED_RE = re.compile(r"(?<![A-Za-z0-9])S[A-Z2-7]{55}(?![A-Za-z0-9])")
PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

TRANSIENT_HINTS = (
    "queue full",
    "timed out",
    "timeout",
    "too many requests",
    "rate limit",
    "try_again_later",
    "temporarily unavailable",
    "connection reset",
    "connection refused",
    " 429",
    " 502",
    " 503",
    " 504",
)


class LiveDemoError(RuntimeError):
    """A live testnet demo step failed."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def find_secret_like(text: str) -> list[str]:
    """Return labels of anything that looks like a secret in ``text``."""
    hits: list[str] = []
    if SECRET_SEED_RE.search(text):
        hits.append("Stellar secret seed (S...)")
    if PEM_KEY_RE.search(text):
        hits.append("PEM private key")
    return hits


def _is_transient(exc: Exception) -> bool:
    message = f" {str(exc).lower()}"
    return any(hint in message for hint in TRANSIENT_HINTS)


def _retry(fn: Callable[[], Any], *, label: str, attempts: int = 7, base_delay: float = 1.2) -> Any:
    last: Exception | None = None
    for attempt in range(attempts):
        try:
            return fn()
        except SorobanRpcErrorResponse as exc:
            last = exc
            if not _is_transient(exc) or attempt == attempts - 1:
                raise LiveDemoError("rpc_error", f"{label}: {str(exc)[:MAX_LOG_CHARS]}") from exc
        except Exception as exc:  # noqa: BLE001 - classify transient network failures
            last = exc
            if not _is_transient(exc) or attempt == attempts - 1:
                raise LiveDemoError("rpc_error", f"{label}: {type(exc).__name__}: {str(exc)[:MAX_LOG_CHARS]}") from exc
        time.sleep(min(10.0, base_delay * (1.7**attempt)))
    raise LiveDemoError("rpc_error", f"{label}: {last}")


def _fund_with_friendbot(public_key: str) -> str:
    last_error = ""
    for attempt in range(6):
        try:
            res = httpx.get(FRIENDBOT_URL, params={"addr": public_key}, timeout=40)
        except httpx.HTTPError as exc:
            last_error = str(exc)
            time.sleep(min(8.0, 1.5 * 1.7**attempt))
            continue
        if res.status_code == 200:
            return "funded"
        text = res.text.lower()
        if "already" in text or "op_already_exists" in text or "createaccount" in text:
            return "already funded"
        if res.status_code in (429, 500, 502, 503, 504):
            last_error = f"HTTP {res.status_code}"
            time.sleep(min(8.0, 1.5 * 1.7**attempt))
            continue
        raise LiveDemoError("friendbot_failed", f"friendbot HTTP {res.status_code}: {res.text[:200]}")
    raise LiveDemoError("friendbot_failed", f"friendbot did not fund {public_key[:6]}…{public_key[-4:]}: {last_error}")


class _Chain:
    """Thin transaction helper around SorobanServer with retry and tx records."""

    def __init__(self, rpc_url: str = RPC_URL) -> None:
        self.server = SorobanServer(rpc_url)
        self.rpc = SorobanRpcClient(rpc_url)
        self.transactions: list[dict[str, Any]] = []

    def wait_account(self, public_key: str) -> Any:
        for attempt in range(30):
            try:
                return self.server.load_account(public_key)
            except Exception as exc:  # noqa: BLE001 - account not visible yet after Friendbot
                if attempt == 29:
                    raise LiveDemoError(
                        "account_timeout", f"account {public_key[:6]}… did not appear on testnet"
                    ) from exc
                time.sleep(1.5)
        raise LiveDemoError("account_timeout", f"account {public_key[:6]}… did not appear on testnet")

    def build_tx(self, source_kp: Keypair, build_op: Callable[[TransactionBuilder], Any]) -> Any:
        account = self.wait_account(source_kp.public_key)
        builder = TransactionBuilder(
            source_account=account,
            network_passphrase=NETWORK_PASSPHRASE,
            base_fee=BASE_FEE,
        )
        build_op(builder)
        return builder.set_timeout(120).build()

    def submit_tx(self, tx: Any, signer: Keypair, *, kind: str, label: str,
                  before_send: Callable[[str], None] | None = None) -> dict[str, Any]:
        prepared = _retry(lambda: self.server.prepare_transaction(tx), label=f"prepare {kind}")
        prepared.sign(signer)
        tx_hash = prepared.hash_hex()
        if before_send is not None:
            before_send(tx_hash)
        # A transport failure may follow acceptance. Never issue a second send to find out.
        try:
            sent = self.server.send_transaction(prepared)
        except Exception:
            sent = None
        if sent is not None and sent.hash == tx_hash and str(getattr(sent.status, "value", sent.status)).upper() == "ERROR":
            raise LiveDemoError("tx_rejected", f"{label}: RPC rejected transaction {tx_hash}")
        unknown = f"{label}: unconfirmed transaction {tx_hash}. Check the original receipt before retrying."
        try:
            final = _retry(lambda: self.server.poll_transaction(tx_hash, max_attempts=25), label=f"poll {kind}")
        except LiveDemoError as exc:
            raise LiveDemoError("tx_unconfirmed", unknown) from exc
        final_status = str(getattr(final.status, "value", final.status)).upper()
        if (getattr(final, "transaction_hash", None) != tx_hash or type(final.ledger) is not int
                or final.ledger <= 0 or final_status not in ("SUCCESS", "FAILED")):
            raise LiveDemoError("tx_unconfirmed", unknown)
        if final_status == "FAILED":
            raise LiveDemoError("tx_failed", f"{label}: transaction {tx_hash} failed")
        record = {
            "kind": kind,
            "label": label,
            "hash": tx_hash,
            "ledger": final.ledger,
            "explorer": f"{EXPLORER_BASE}/tx/{tx_hash}",
        }
        self.transactions.append(record)
        return record


def contract_id_from_create_tx(tx: Any, passphrase: str = NETWORK_PASSPHRASE) -> str:
    """Derive the new contract id from a create-contract transaction's preimage."""
    operation = tx.transaction.operations[0]
    preimage = operation.host_function.create_contract_v2.contract_id_preimage
    hash_preimage = xdr.HashIDPreimage(
        xdr.EnvelopeType.ENVELOPE_TYPE_CONTRACT_ID,
        contract_id=xdr.HashIDPreimageContractID(
            network_id=xdr.Hash(hashlib.sha256(passphrase.encode("utf-8")).digest()),
            contract_id_preimage=preimage,
        ),
    )
    return StrKey.encode_contract(hashlib.sha256(hash_preimage.to_xdr_bytes()).digest())


def _status_code(response: Any) -> int:
    return int(response.status_code)


def _error_code(response: Any) -> str:
    try:
        return str(response.json().get("error") or "")
    except ValueError:
        return ""


def _confirmed_payment(
    body: dict[str, Any], header: str, spend: dict[str, Any], *,
    contract_id: str, payer: str, merchant: str, amount: int, nonce: str,
) -> bool:
    """Match the merchant's receipt and response header to the submitted payment."""
    try:
        settlement = decode_header(header)
    except ValueError:
        return False
    tx, receipt, checks = body.get("tx"), body.get("receipt"), body.get("checks")
    if not isinstance(tx, dict) or not isinstance(receipt, dict) or not isinstance(checks, list):
        return False
    return (
        settlement.get("success") is True
        and settlement == body.get("settlement")
        and body["settlement"].get("success") is True
        and settlement.get("network") == receipt.get("network") == NETWORK
        and settlement.get("payer") == receipt.get("payer") == payer
        and settlement.get("transaction") == receipt.get("transaction") == tx.get("hash") == spend["hash"]
        and receipt.get("ledger") == tx.get("ledger") == spend["ledger"] > 0
        and receipt.get("approved") is True
        and receipt.get("policy_event") == "SpendApproved"
        and receipt.get("nonce") == nonce
        and receipt.get("contract_id") == contract_id
        and receipt.get("merchant") == merchant
        and receipt.get("amount") == str(amount)
        and receipt.get("asset") == NATIVE_SAC_TESTNET
        and bool(checks)
        and all(isinstance(check, dict) and check.get("ok") is True for check in checks)
    )


def capability_calls(agent: str, merchant: str, amount: int, expiry: int,
                     terms: dict[str, str]) -> tuple[list[xdr.SCVal], list[xdr.SCVal]]:
    """Encode the owner's grant and the agent's matching Soroban invocation."""
    cap, intent = (scval.to_bytes(bytes.fromhex(terms[k])) for k in ("cap_id", "intent_hash"))
    payer, payee, limit = scval.to_address(agent), scval.to_address(merchant), scval.to_int128(amount)
    grant = [cap, payer, payee, scval.to_address(NATIVE_SAC_TESTNET), limit, scval.to_uint32(expiry), intent]
    return grant, [payer, payee, limit, cap, intent]


def run_live_testnet_demo(
    resource_id: str = "market-intel",
    *,
    wasm_path: str | os.PathLike[str] | None = None,
    rpc_url: str = RPC_URL,
    capability: bool = False,
    recover_delivery: bool = False,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run the full live Testnet 402 -> settle -> 200 -> replay 402 demo.

    Returns a public, JSON-safe result dict. Raises :class:`LiveDemoError` on
    failure. Never returns, logs or writes private keys.
    """
    started = time.monotonic()
    lines: list[str] = []

    def emit(message: str) -> None:
        line = f"[{time.strftime('%H:%M:%S', time.gmtime())}] {message}"
        lines.append(line)
        if log is not None:
            log(line)

    spec = SPECS_BY_ID.get(resource_id)
    if spec is None:
        raise LiveDemoError("unknown_resource", f"no x402 resource named '{resource_id}'")
    if not spec.approved:
        raise LiveDemoError(
            "unsupported_resource",
            f"resource '{resource_id}' is a deny scenario ({spec.reason}); the live demo settles an approved resource",
        )
    wasm_file = Path(wasm_path) if wasm_path is not None else DEFAULT_WASM
    if not wasm_file.is_file():
        raise LiveDemoError(
            "wasm_missing",
            "Contract WASM missing. Run `stellar contract build` first.",
        )
    try:
        wasm = wasm_file.read_bytes()
    except OSError as exc:
        raise LiveDemoError("wasm_unreadable", "Cannot read the contract WASM") from exc
    wasm_sha256 = hashlib.sha256(wasm).hexdigest()
    amount = int(spec.amount)
    deposit_units = max(20 * ONE_XLM, amount * 2)

    # Ephemeral keys stay in process memory only; they are never put in the result.
    keys = {"owner": Keypair.random(), "agent": Keypair.random(), "merchant": Keypair.random()}
    secrets = [kp.secret for kp in keys.values()]
    pub = {name: kp.public_key for name, kp in keys.items()}

    chain = _Chain(rpc_url) if rpc_url != RPC_URL else _Chain()
    agent_role = AGENT_ROLE_BY_ID.get(spec.agent_id, spec.agent_id)
    merchant_role = MERCHANT_ROLE_BY_ID.get(spec.merchant_id, spec.merchant_id)
    steps: list[dict[str, Any]] = []

    def step(step_id: str, title: str, ok: bool, detail: str, **extra: Any) -> None:
        entry: dict[str, Any] = {"id": step_id, "title": title, "ok": bool(ok), "detail": detail}
        entry.update(extra)
        steps.append(entry)
        emit(f"{'PASS' if ok else 'FAIL'} {title} — {detail}")

    emit(f"live x402 demo · resource {spec.id} ({spec.amount_xlm} XLM) · Stellar Testnet")
    emit("generated ephemeral owner / agent / merchant keypairs in memory (3 keys, never logged)")

    for name, kp in keys.items():
        result = _fund_with_friendbot(kp.public_key)
        emit(f"Friendbot {name:8} {kp.public_key[:6]}…{kp.public_key[-4:]} ({result})")
    for kp in keys.values():
        chain.wait_account(kp.public_key)
    step("wallets", "Ephemeral testnet wallets", True, "3 keypairs generated in memory and funded by Friendbot")

    # Deploy a fresh OrbitGuardPolicy vault.
    upload_record = chain.submit_tx(
        chain.build_tx(keys["owner"], lambda b: b.append_upload_contract_wasm_op(wasm)),
        keys["owner"],
        kind="upload",
        label=f"upload WASM (sha256 {wasm_sha256[:16]}…)",
    )
    emit(f"uploaded WASM → tx {upload_record['hash'][:12]}… ledger {upload_record['ledger']}")

    salt = os.urandom(32)
    create_tx = chain.build_tx(
        keys["owner"],
        lambda b: b.append_create_contract_op(
            wasm_sha256,
            pub["owner"],
            [scval.to_address(pub["owner"]), scval.to_address(NATIVE_SAC_TESTNET)],
            salt=salt,
        ),
    )
    contract_id = contract_id_from_create_tx(create_tx)
    create_record = chain.submit_tx(create_tx, keys["owner"], kind="create", label="create OrbitGuardPolicy vault")
    emit(f"deployed contract {contract_id} → tx {create_record['hash'][:12]}… ledger {create_record['ledger']}")
    step("deploy", "Deploy OrbitGuardPolicy vault", True, f"contract {contract_id}", contract_id=contract_id)

    deposit_record = chain.submit_tx(
        chain.build_tx(keys["owner"], lambda b: b.append_invoke_contract_function_op(
            contract_id, "deposit", [scval.to_int128(deposit_units)]
        )),
        keys["owner"],
        kind="deposit",
        label=f"deposit {deposit_units // ONE_XLM} XLM",
    )
    emit(
        f"deposited {deposit_units / ONE_XLM:.0f} XLM into the vault → tx {deposit_record['hash'][:12]}… "
        f"ledger {deposit_record['ledger']}"
    )

    policy = {
        "active": True,
        "per_tx_limit": amount,
        "daily_limit": amount * 2,
        "allowed_merchants": [pub["merchant"]],
        "expires_at": 0,
    }
    register_record = chain.submit_tx(
        chain.build_tx(keys["owner"], lambda b: b.append_invoke_contract_function_op(
            contract_id,
            "register_agent",
            [scval.to_address(pub["agent"]), policy_to_scval(policy)],
        )),
        keys["owner"],
        kind="register",
        label=f"register agent (per-tx {spec.amount_xlm} XLM, daily {spec.amount_xlm}×2 XLM, 1 merchant)",
    )
    emit(
        f"registered agent policy → tx {register_record['hash'][:12]}… ledger {register_record['ledger']}"
    )
    step(
        "setup",
        "Deposit and register agent policy",
        True,
        f"vault funded {deposit_units // ONE_XLM} XLM · agent per-tx {spec.amount_xlm} XLM · allowlist [merchant]",
    )

    # In-memory x402 merchant bound to this fresh deployment (all keys stay in memory).
    evidence = {
        "schema": "orbitguard.testnet-evidence.v1",
        "kind": "live-demo",
        "status": "DEPLOYED",
        "network": "testnet",
        "network_passphrase": NETWORK_PASSPHRASE,
        "rpc_url": RPC_URL if rpc_url == RPC_URL else "custom Testnet RPC",
        "explorer_base": EXPLORER_BASE,
        "contract_id": contract_id,
        "accounts": {
            "owner": pub["owner"],
            agent_role: pub["agent"],
            merchant_role: pub["merchant"],
        },
        "contract": {"owner": pub["owner"], "token": NATIVE_SAC_TESTNET, "token_symbol": "XLM", "token_decimals": 7},
        "transactions": [],
    }
    from fastapi.testclient import TestClient

    config = X402Config.from_evidence(evidence, source="live-testnet")
    state = X402State(ttl_seconds=QUOTE_TTL_SECONDS, clock=time.time, db_path=":memory:")
    service = MerchantService(config, rpc=chain.rpc, state=state, ttl_seconds=QUOTE_TTL_SECONDS,
                              require_capability=capability)
    app = FastAPI(title="SoroFence live x402 demo merchant")
    app.include_router(build_x402_router(service))
    base_url = "http://127.0.0.1:8791"
    http_results: list[dict[str, Any]] = []

    with state, TestClient(app, base_url=base_url) as client:
        # 1) Unpaid GET -> 402 Payment Required.
        delivery_key = os.urandom(32).hex() if recover_delivery else None
        request_headers = {}
        if delivery_key:
            request_headers["X-Delivery-Commitment"] = hashlib.sha256(delivery_key.encode()).hexdigest()
        first = client.get(spec.path, headers=request_headers)
        challenge_header = first.headers.get(HEADER_REQUIRED)
        if _status_code(first) != 402 or not challenge_header:
            raise LiveDemoError("no_402", f"Expected a payment challenge, got HTTP {_status_code(first)}")
        try:
            payment_required = decode_header(challenge_header)
            requirement, = payment_required["accepts"]
            extra = requirement["extra"]
            nonce = extra["nonce"]
        except (KeyError, ValueError, TypeError) as exc:
            raise LiveDemoError("no_402", "Incomplete payment challenge") from exc
        if (
            not isinstance(nonce, str) or not nonce.strip()
            or (delivery_key and extra.get("delivery_commitment") != request_headers["X-Delivery-Commitment"])
            or requirement.get("network") != NETWORK or requirement.get("asset") != NATIVE_SAC_TESTNET
            or requirement.get("amount") != str(amount) or requirement.get("payTo") != pub["merchant"]
            or extra.get("contract_id") != contract_id
        ):
            raise LiveDemoError("quote_mismatch", "Payment challenge does not match this purchase")
        http_results.append({"step": "GET resource (no payment)", "status": _status_code(first), "code": first.json().get("error")})
        step(
            "http-402",
            "HTTP 402 PAYMENT-REQUIRED",
            True,
            f"402 · nonce {nonce[:12]}… · {spec.amount_xlm} XLM → {spec.merchant_id} · expires_at {extra.get('expires_at')}",
            http_status=_status_code(first),
        )

        # The owner independently reconstructs the grant from the local catalog.
        method = "spend"
        args = [scval.to_address(pub["agent"]), scval.to_address(pub["merchant"]), scval.to_int128(amount)]
        if capability:
            terms = capability_terms(spec.id, pub["merchant"], amount, nonce)
            if any(extra.get(k) != v for k, v in terms.items()):
                raise LiveDemoError("quote_mismatch", "Capability does not match the intended purchase")
            expiry = _retry(chain.rpc.latest_ledger, label="latest ledger")["sequence"] + 50
            grant_args, args = capability_calls(pub["agent"], pub["merchant"], amount, expiry, terms)
            grant = chain.build_tx(keys["owner"], lambda b: b.append_invoke_contract_function_op(
                contract_id, "register_capability", grant_args,
            ))
            registered = chain.submit_tx(grant, keys["owner"], kind="register_capability", label="register purchase grant")
            step("grant", "Owner registers a single-use capability", True, terms["cap_id"],
                 tx_hash=registered["hash"], ledger=registered["ledger"])
            method = "spend_with_capability"

        # 2) On-chain preflight with exactly the arguments the agent will sign.
        preview = _retry(
            lambda: chain.rpc.preview_payment(contract_id, method, args),
            label="preview_" + method,
        )
        step(
            "preflight",
            "On-chain preview_" + method,
            preview.get("approved") is True,
            (f"approved · spent_today {preview['spent_today']} · daily_remaining {preview['daily_remaining']}"
             if preview.get("approved") is True else f"denied · {preview.get('reason')}"),
        )
        if preview.get("approved") is not True:
            raise LiveDemoError("preflight_denied", f"preview_spend denied: {preview.get('reason')}")

        # 3) Real on-chain settlement: agent signs spend(agent, merchant, amount).
        spend_tx = chain.build_tx(
            keys["agent"],
            lambda b: b.append_invoke_contract_function_op(contract_id, method, args),
        )
        spend_record = chain.submit_tx(
            spend_tx, keys["agent"], kind=method, label=f"{method} {spec.amount_xlm} XLM (agent → merchant)"
        )
        step(
            "settle-chain",
            "On-chain " + method,
            True,
            f"tx {spend_record['hash'][:16]}… · ledger {spend_record['ledger']} · transaction confirmed",
            tx_hash=spend_record["hash"],
            ledger=spend_record["ledger"],
        )

        # 4) Present PAYMENT-SIGNATURE -> 200 OK with a verified receipt.
        resource_url = f"{base_url}{spec.path}"
        payload = build_payment_payload(
            resource_url=resource_url,
            description=spec.description,
            requirement=requirement,
            tx_hash=spend_record["hash"],
            agent=pub["agent"],
        )
        proof_header = encode_header(payload)
        second = client.get(spec.path, headers={HEADER_SIGNATURE: proof_header})
        if delivery_key:
            # Fault injection at the response boundary. Only the observer sees the original bytes.
            original_hash = hashlib.sha256(second.content).hexdigest()
            if second.status_code != 200:
                raise LiveDemoError("delivery_failed", "No confirmed merchant delivery")
            del second
            second = client.get(spec.path + "/delivery", headers={
                "X-Payment-Nonce": nonce, "X-Delivery-Key": delivery_key,
            })
            recovered_hash = hashlib.sha256(second.content).hexdigest()
            if second.status_code != 200 or original_hash != recovered_hash:
                raise LiveDemoError("delivery_failed", "Recovery returned a different response")
        second_body = second.json()
        settlement_ok = _status_code(second) == 200 and _confirmed_payment(
            second_body, second.headers.get(HEADER_RESPONSE, ""), spend_record,
            contract_id=contract_id, payer=pub["agent"], merchant=pub["merchant"], amount=amount, nonce=nonce,
        )
        if capability and settlement_ok:
            receipt = second_body["receipt"]
            settlement_ok = (
                receipt.get("settlement_mode") == "vault_capability"
                and receipt.get("capability_event") == "CapabilitySpent"
                and receipt.get("consumed_ledger") == spend_record["ledger"]
                and all(receipt.get(k) == v for k, v in terms.items())
            )
        http_results.append(
            {
                "step": "GET resource (PAYMENT-SIGNATURE)",
                "status": _status_code(second),
                "code": "settled" if settlement_ok else (second_body.get("error") or "failed"),
            }
        )
        checks = second_body.get("checks") or []
        step(
            "http-200",
            "HTTP 200 OK — verified settlement",
            settlement_ok,
            (
                f"200 · settled tx {spend_record['hash'][:16]}… · ledger {(second_body.get('tx') or {}).get('ledger')} · "
                f"{sum(1 for c in checks if c.get('ok'))}/{len(checks)} verification checks ok"
                if settlement_ok
                else f"{_status_code(second)} {_error_code(second)}"
            ),
            http_status=_status_code(second),
        )
        if not settlement_ok:
            raise LiveDemoError(
                "settlement_failed", f"Payment unconfirmed by merchant (HTTP {_status_code(second)}, tx {spend_record['hash']})"
            )

        # 5) Replay the same proof -> 402 nonce_already_used.
        replay_same = client.get(spec.path, headers={HEADER_SIGNATURE: proof_header})
        replay_same_code = _error_code(replay_same)
        http_results.append({"step": "replay same PAYMENT-SIGNATURE", "status": _status_code(replay_same), "code": replay_same_code})
        step(
            "replay-proof",
            "Replay the same payment proof",
            _status_code(replay_same) == 402 and replay_same_code == "nonce_already_used",
            f"{_status_code(replay_same)} {replay_same_code}",
            http_status=_status_code(replay_same),
        )

        # 6) Fresh 402 nonce + the already-redeemed tx hash -> 402 tx_already_redeemed.
        fresh = client.get(spec.path)
        fresh_header = fresh.headers.get(HEADER_REQUIRED)
        if _status_code(fresh) == 402 and fresh_header:
            fresh_pr = decode_header(fresh_header)
            fresh_req = fresh_pr["accepts"][0]
            replay_payload = build_payment_payload(
                resource_url=resource_url,
                description=spec.description,
                requirement=fresh_req,
                tx_hash=spend_record["hash"],
                agent=pub["agent"],
            )
            replay_tx = client.get(spec.path, headers={HEADER_SIGNATURE: encode_header(replay_payload)})
            replay_tx_code = _error_code(replay_tx)
            http_results.append({"step": "fresh 402 nonce + same tx hash", "status": _status_code(replay_tx), "code": replay_tx_code})
            step(
                "replay-tx",
                "Fresh 402 nonce, same redeemed tx hash",
                _status_code(replay_tx) == 402 and replay_tx_code == "tx_already_redeemed",
                f"{_status_code(replay_tx)} {replay_tx_code}",
                http_status=_status_code(replay_tx),
            )
        else:
            raise LiveDemoError("fresh_challenge_failed", f"expected a fresh 402 challenge, got HTTP {_status_code(fresh)}")

    elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
    result: dict[str, Any] = {
        "ok": all(item["ok"] for item in steps),
        "network": "testnet",
        "network_passphrase": NETWORK_PASSPHRASE,
        "rpc_url": RPC_URL if rpc_url == RPC_URL else "custom Testnet RPC",
        "explorer_base": EXPLORER_BASE,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_ms": elapsed_ms,
        "resource": {
            "id": spec.id,
            "path": spec.path,
            "title": spec.title,
            "amount": str(amount),
            "amount_xlm": spec.amount_xlm,
            "agent_id": spec.agent_id,
            "merchant_id": spec.merchant_id,
            "agent_address": pub["agent"],
            "merchant_address": pub["merchant"],
        },
        "owner_address": pub["owner"],
        "contract_id": contract_id,
        "wasm": {
            "file": wasm_file.name,
            "sha256": wasm_sha256,
            "size": len(wasm),
        },
        "policy": {
            "per_tx_limit": str(policy["per_tx_limit"]),
            "daily_limit": str(policy["daily_limit"]),
            "allowed_merchants": [pub["merchant"]],
            "expires_at": 0,
        },
        "transactions": list(chain.transactions),
        "steps": steps,
        "http": http_results,
        "requirement": requirement,
        "preview": preview,
        "settlement_tx": chain.transactions[-1],
        "receipt": second_body["receipt"],
        "payment_method": method,
        "verification_checks": checks,
        "secret_scan": {"patterns": ["Stellar secret seed (S...)", "PEM private key"], "hits": 0},
        "note": (
            "Ephemeral keys were generated in memory, used for Friendbot testnet XLM only and discarded on return. "
            "No secret is included in this result."
        ),
        "log": lines,
    }
    if capability:
        result["expiry_ledger"] = expiry
    if delivery_key:
        result["delivery"] = {"original_sha256": original_hash, "recovered_sha256": recovered_hash,
                              "status": second.status_code, "method": "GET", "path": spec.path + "/delivery",
                              "body": second_body}
    serialized = str(result)
    leaked = [secret for secret in secrets if secret and secret in serialized]
    if leaked:  # pragma: no cover - defensive: should be impossible
        raise LiveDemoError("secret_leak", "refusing to return a result that contains secret material")
    hits = find_secret_like(serialized)
    result["secret_scan"]["hits"] = len(hits)
    if hits:  # pragma: no cover - defensive
        raise LiveDemoError("secret_leak", f"result contains secret-like patterns: {', '.join(hits)}")
    keys.clear()
    secrets.clear()
    return result


def render_markdown(result: dict[str, Any]) -> str:
    """Render a LIVE_DEMO.md summary from a real demo run."""
    resource = result["resource"]
    command = "python3 scripts/demo-live-x402.py"
    if result.get("payment_method") == "spend_with_capability":
        command += " --capability"
    if result.get("delivery"):
        command += " --recover-delivery"
    lines: list[str] = [
        "# SoroFence live x402 demo — real Stellar Testnet run",
        "",
        f"Recorded from an actual `{command}` run on **{result['generated_at']}** "
        f"(Stellar Testnet, Soroban RPC `{result['rpc_url']}`).",
        "",
        "## What the single command does",
        "",
        "```bash",
        command,
        "```",
        "",
        "The demo deploys a fresh Testnet vault with temporary accounts and pays for one resource. "
        "The merchant checks the transaction before returning a receipt. See the step trace for individual results.",
        "",
        "## Run summary",
        "",
        "| Item | Value |",
        "| --- | --- |",
        f"| Overall result | **{'PASS' if result['ok'] else 'FAIL'}** |",
        f"| Network | `{result['network']}` |",
        f"| Contract | `{result['contract_id']}` |",
        f"| WASM sha256 | `{result['wasm']['sha256']}` ({result['wasm']['size']} bytes) |",
        f"| x402 resource | `{resource['id']}` (`{resource['path']}`) · {resource['amount_xlm']} XLM |",
        f"| Agent address | `{resource['agent_address']}` |",
        f"| Merchant address | `{resource['merchant_address']}` |",
        f"| Total elapsed | **{result['elapsed_ms']} ms** |",
        f"| Secret-like strings in output | **{result['secret_scan']['hits']}** |",
        "",
        "## HTTP flow (real responses)",
        "",
        "| Step | HTTP status | Code |",
        "| --- | ---: | --- |",
    ]
    for row in result["http"]:
        lines.append(f"| {row['step']} | {row['status']} | `{row.get('code') or '—'}` |")
    lines += [
        "",
        "## On-chain transactions (real testnet)",
        "",
        "| # | Kind | Ledger | Transaction | Explorer |",
        "| ---: | --- | ---: | --- | --- |",
    ]
    for idx, tx in enumerate(result["transactions"], start=1):
        lines.append(
            f"| {idx} | {tx['kind']} | {tx['ledger']} | `{tx['hash']}` | [stellar.expert]({tx['explorer']}) |"
        )
    lines += [
        "",
        "## Step trace",
        "",
        "| Step | Result | Detail |",
        "| --- | --- | --- |",
    ]
    for item in result["steps"]:
        lines.append(f"| {item['title']} | {'PASS' if item['ok'] else 'FAIL'} | {item['detail']} |")
    lines += [
        "",
        "## Settlement verification checks (from the merchant's 200 OK response)",
        "",
        "| Check | OK | Detail |",
        "| --- | --- | --- |",
    ]
    for check in result.get("verification_checks") or []:
        lines.append(f"| `{check.get('id')}` | {'yes' if check.get('ok') else 'no'} | {check.get('detail')} |")
    lines += [
        "",
        "## Reproduce",
        "",
        "Use a new filename for each report. The command stops if the file already exists.",
        "",
        "```bash",
        "# 1. build the contract WASM (stellar-cli 30.1.0, soroban-sdk 30.1.0)",
        "stellar contract build",
        "# 2. one-command live testnet x402 buyer demo (ephemeral Friendbot wallets)",
        f"{command} --write-doc .data/live-x402.md --resource {resource['id']}",
        "```",
        "",
        "Notes: this run uses throwaway Friendbot-funded testnet keys and a fresh contract — it is not the owner's "
        "submission deployment (the run leaves `deploy/testnet-evidence.json` unchanged). The public testnet RPC "
        "occasionally rate-limits; the script retries transient RPC failures with backoff. Each run deploys a new "
        "contract, so every hash/address above belongs to this specific run.",
        "",
    ]
    return "\n".join(lines)
