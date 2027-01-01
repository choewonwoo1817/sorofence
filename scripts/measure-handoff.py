"""Crash three Testnet workers and recover in a fourth. Creates only disposable accounts."""
import argparse
import gzip
import hashlib
import json
import multiprocessing
import os
import sqlite3
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from pathlib import Path

import httpx
from stellar_sdk import Keypair, Network, scval

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.receipts import handoff_proof  # noqa: E402
from x402_demo.dispatch import PRICE, RESOURCE, issue, open_order, recover_report  # noqa: E402
from x402_demo.handoff import Ticket  # noqa: E402
from x402_demo.live_testnet import (  # noqa: E402
    NATIVE_SAC_TESTNET as XLM,
)
from x402_demo.live_testnet import (  # noqa: E402
    NETWORK_PASSPHRASE,
    RPC_URL,
    _Chain,
    _fund_with_friendbot,
    _retry,
    capability_calls,
    contract_id_from_create_tx,
)
from x402_demo.merchant import capability_terms  # noqa: E402
from x402_demo.rpc import policy_to_scval  # noqa: E402

WORKERS = 3
CRASHED = 73
ARMS = ("sqlite", "sealed", "grant")
FIELDS = ("txHash", "ledger", "createdAt", "status", "envelopeXdr", "resultXdr", "resultMetaXdr")


def claim(database, order, txid):
    """A single durable update gates submission in the shared-store control."""
    with closing(sqlite3.connect(database, timeout=10)) as db, db:
        return db.execute("UPDATE orders SET claimed=1 WHERE id=? AND txid=? AND claimed=0",
                          (order, txid)).rowcount == 1


def dispatch(bundle, issuer, order, database, ready):
    ticket = open_order(bundle, issuer=issuer, order=order)
    ready.wait(timeout=60)
    if database and not claim(database, order, ticket.txid):
        return
    # Deliberately discard the RPC reply and all process state before confirmation.
    ticket.send()
    os._exit(CRASHED)


def reopen(packet, issuer, order):
    """A replacement worker starts with its own copy of the pre-dispatch file."""
    return recover_report(json.loads(packet.read_bytes()), issuer=issuer, order=order, read_only=True)


def race(packet, issuer, order, database):
    bundle = json.loads(packet.read_bytes())
    ctx = multiprocessing.get_context("spawn")
    if database:
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE orders(id TEXT PRIMARY KEY, txid TEXT, claimed INTEGER)")
            txid = open_order(bundle, issuer=issuer, order=order).txid
            db.execute("INSERT INTO orders VALUES (?,?,0)", (order, txid))
    ready = ctx.Barrier(WORKERS)
    workers = [ctx.Process(target=dispatch, args=(bundle, issuer, order, database, ready)) for _ in range(WORKERS)]
    started = time.monotonic()
    try:
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=100)
        codes = [w.exitcode for w in workers]
        expected = [0, 0, CRASHED] if database else [CRASHED] * WORKERS
        if None in codes or sorted(codes) != expected:
            raise RuntimeError(f"Unexpected worker exits {codes}. Reconcile the original order.")
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join()
    recovery_start = time.monotonic()
    # Give the replacement only the original order file and independent buyer references.
    with ProcessPoolExecutor(max_workers=1, mp_context=ctx) as pool:
        outcome = pool.submit(reopen, packet, issuer, order).result(timeout=90)
    end = time.monotonic()
    return outcome["receipt"], {
        "workers": WORKERS, "dispatches": codes.count(CRASHED), "exit_codes": codes,
        "recovery_sends": 0, "report_sha256": outcome["sha256"],
        "dispatch_ms": round((recovery_start - started) * 1000),
        "recovery_ms": round((end - recovery_start) * 1000),
    }


def record(txid):
    with httpx.Client(timeout=20) as client:
        def read():
            result = client.post(RPC_URL, json={"jsonrpc": "2.0", "id": 1, "method": "getTransaction",
                                                "params": {"hash": txid}}).raise_for_status().json()["result"]
            if result["status"] != "SUCCESS":
                raise ValueError("Testnet transaction unavailable")
            return {key: result[key] for key in FIELDS}
        return _retry(read, label="archive transaction")


def run(folder):
    if RPC_URL != "https://soroban-testnet.stellar.org" or NETWORK_PASSPHRASE != Network.TESTNET_NETWORK_PASSPHRASE:
        raise ValueError("Only the official Stellar Testnet is supported")
    wasm = json.loads((ROOT / "deploy/purchase-build.json").read_bytes())["policy"]["wasm_sha256"]
    owner, agent, seller = (Keypair.random() for _ in range(3))
    payer, merchant = agent.public_key, seller.public_key
    chain = _Chain()
    for key in (owner, agent, seller):
        _fund_with_friendbot(key.public_key)
        chain.wait_account(key.public_key)
    doc = {"network": "testnet", "owner": owner.public_key, "agent": payer, "merchant": merchant,
           "wasm": wasm, "vaults": {}, "transactions": [], "orders": {}, "attempts": {}}

    def save():
        (folder / "run.json").write_text(json.dumps(doc, indent=2), encoding="utf8")

    def submit(arm, method, tx):
        row = chain.submit_tx(tx, owner, kind=method, label=arm)
        doc["transactions"].append({"arm": arm, "kind": method, "hash": row["hash"], "ledger": row["ledger"]})
        save()
        print(arm, method, row["ledger"], flush=True)

    def call(source, vault, method, args):
        return chain.build_tx(source, lambda b: b.append_invoke_contract_function_op(vault, method, args))

    policy = {"active": True, "per_tx_limit": PRICE, "daily_limit": 10 * PRICE,
              "allowed_merchants": [merchant], "expires_at": 0}
    for arm in ARMS:
        create = chain.build_tx(owner, lambda b: b.append_create_contract_op(
            wasm, owner.public_key, [scval.to_address(owner.public_key), scval.to_address(XLM)],
            salt=os.urandom(32)))
        vault = doc["vaults"][arm] = contract_id_from_create_tx(create)
        submit(arm, "create", create)
        submit(arm, "deposit", call(owner, vault, "deposit", [scval.to_int128(200_000_000)]))
        submit(arm, "register_agent", call(owner, vault, "register_agent",
                                            [scval.to_address(payer), policy_to_scval(policy)]))
        nonce = os.urandom(16).hex()
        expiry = chain.rpc.latest_ledger()["sequence"] + 100
        terms = capability_terms(RESOURCE, merchant, PRICE, nonce)
        grant, args = capability_calls(payer, merchant, PRICE, expiry, terms)
        method = "spend"
        if arm == "grant":
            submit(arm, "register_capability", call(owner, vault, "register_capability", grant))
            method = "spend_with_capability"
        else:
            args = args[:3]
        raw = call(agent, vault, method, args)
        tx = _retry(lambda raw=raw: chain.server.prepare_transaction(raw), label="prepare approved spend")
        tx.sign(agent)
        ticket = Ticket(tx.to_xdr(), vault, payer, merchant, PRICE, **(terms if arm == "grant" else {}))
        bundle = issue(owner, ticket, nonce)
        doc["orders"][arm] = {"nonce": nonce, "expiry": expiry, "signature": bundle["signature"]}
        # Save the exact signed request before any worker sees it. Never recreate it after a timeout.
        packet = folder / f"{arm}.json"
        with packet.open("x", encoding="utf8") as stream:
            json.dump(bundle, stream)
            stream.flush()
            os.fsync(stream.fileno())
        save()
        print(arm, "dispatch", ticket.txid, "issuer", owner.public_key, "order", nonce, flush=True)
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "claims.db" if arm == "sqlite" else None
            receipt, doc["attempts"][arm] = race(packet, owner.public_key, nonce, database)
        doc["transactions"].append({"arm": arm, "kind": method,
                                    "hash": receipt["hash"], "ledger": receipt["ledger"]})
        save()
        print(arm, "recovered", receipt, flush=True)

    records = [record(tx["hash"]) for tx in doc["transactions"]]
    raw = gzip.compress(json.dumps(records, separators=(",", ":")).encode(), mtime=0)
    (folder / "handoff-xdr.json.gz").write_bytes(raw)
    doc["archive_sha256"] = hashlib.sha256(raw).hexdigest()
    doc["costs"] = handoff_proof.verify(doc, records)
    (folder / "handoff.json").write_bytes((json.dumps(doc, indent=2) + "\n").encode())
    print(doc["costs"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy-testnet", required=True, action="store_true")
    parser.add_argument("--new-directory", required=True, type=Path)
    args = parser.parse_args()
    args.new_directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    run(args.new_directory)
