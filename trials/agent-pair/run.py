"""Run an isolated Testnet purchase. No stored credentials, existing vaults or real assets."""
import argparse
import gzip
import hashlib
import json
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import httpx
from stellar_sdk import Keypair, Network, scval

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from x402_demo.dispatch import PRICE, RESOURCE  # noqa: E402
from x402_demo.live_testnet import (  # noqa: E402
    FRIENDBOT_URL,
    NATIVE_SAC_TESTNET,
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

PAIR_HASH = "58e0d790c61473cdf8864e9f093725571628be8f5221cbce78117266e0b40e84"
VAULT_HASH = json.loads((ROOT / "deploy/purchase-build.json").read_bytes())["policy"]["wasm_sha256"]
A = scval.to_address
FIELDS = ("txHash", "ledger", "createdAt", "status", "envelopeXdr", "resultXdr", "resultMetaXdr")


def read_rpc(client, method, params):
    def request():
        resp = client.post(RPC_URL, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        return resp.raise_for_status().json()["result"]
    return _retry(request, label=method)


def run(folder, wasm):
    if (RPC_URL != "https://soroban-testnet.stellar.org" or
            FRIENDBOT_URL != "https://friendbot.stellar.org" or
            NETWORK_PASSPHRASE != Network.TESTNET_NETWORK_PASSPHRASE or
            hashlib.sha256(wasm).hexdigest() != PAIR_HASH):
        raise ValueError("Expected pinned Testnet build and endpoints")
    with httpx.Client(timeout=20) as client:
        if read_rpc(client, "getNetwork", {})["passphrase"] != Network.TESTNET_NETWORK_PASSPHRASE:
            raise ValueError("Not Stellar Testnet")
    folder.mkdir(parents=True, exist_ok=False)
    owner, primary, backup, seller = (Keypair.random() for _ in range(4))
    workers = [primary, backup]
    merchant = seller.public_key
    doc = dict(network="testnet", owner=owner.public_key, workers=[w.public_key for w in workers],
               seller=merchant, nonce=secrets.token_hex(16), transactions=[])
    chain = _Chain()

    def save(label, digest):
        doc["transactions"].append([label, digest])
        (folder / "run.json").write_text(json.dumps(doc, indent=2), encoding="utf8")
        print(label, digest, flush=True)

    def send(label, tx, key=owner):
        chain.submit_tx(tx, key, kind=label, label=label, before_send=lambda h: save(label, h))

    def create(label, code, args):
        tx = chain.build_tx(owner, lambda b: b.append_create_contract_op(
            code, owner.public_key, args, salt=secrets.token_bytes(32)))
        doc[label] = contract_id_from_create_tx(tx)
        send(label, tx)
        return doc[label]

    def call(key, address, name, args):
        return chain.build_tx(key, lambda b: b.append_invoke_contract_function_op(address, name, args))

    _fund_with_friendbot(owner.public_key)
    # Only one faucet request. The disposable owner funds the other three fresh accounts.
    def accounts(builder):
        for key in [primary, backup, seller]:
            builder.append_create_account_op(key.public_key, "10")
    tx = chain.build_tx(owner, accounts)
    tx.sign(owner)
    save("accounts", tx.hash_hex())
    chain.server.send_transaction(tx)
    if chain.server.poll_transaction(tx.hash_hex(), max_attempts=25).status.value != "SUCCESS":
        raise RuntimeError("Account creation failed")
    send("upload", chain.build_tx(owner, lambda b: b.append_upload_contract_wasm_op(wasm)))
    vault = create("vault", VAULT_HASH, [A(owner.public_key), A(NATIVE_SAC_TESTNET)])
    pair = create("pair", PAIR_HASH, [A(vault), *map(A, doc["workers"])])
    send("deposit", call(owner, vault, "deposit", [scval.to_int128(3 * PRICE)]))
    policy = dict(active=True, per_tx_limit=PRICE, daily_limit=3 * PRICE,
                  allowed_merchants=[merchant], expires_at=0)
    send("policy", call(owner, vault, "register_agent", [A(pair), policy_to_scval(policy)]))
    expiry = chain.rpc.latest_ledger()["sequence"] + 150
    doc["expiry"] = expiry
    terms = capability_terms(RESOURCE, merchant, PRICE, doc["nonce"])
    grant, spend = capability_calls(pair, merchant, PRICE, expiry, terms)
    send("grant", call(owner, vault, "register_capability", grant))

    def order(key, intent):
        return call(key, pair, "pay", [A(key.public_key), *spend[1:-1], intent])

    alternate = capability_terms("supplier-dossier", merchant, PRICE, doc["nonce"])
    send("other_item", order(primary, scval.to_bytes(bytes.fromhex(alternate["intent_hash"]))), primary)
    prepared = []
    for n, key in enumerate(workers):
        raw = order(key, spend[-1])
        envelope = chain.server.prepare_transaction(raw)
        envelope.sign(key)
        save("primary" if n == 0 else "backup", envelope.hash_hex())
        prepared.append(envelope)

    # Both workers have a fully signed transaction before either reaches the network.
    barrier = Barrier(2, timeout=25)

    def dispatch(envelope):
        with httpx.Client(timeout=25) as client:
            read_rpc(client, "getNetwork", {})
            barrier.wait()
            try:
                client.post(RPC_URL, json={"jsonrpc": "2.0", "id": 1, "method": "sendTransaction",
                                           "params": {"transaction": envelope.to_xdr()}})
            except httpx.TransportError:
                pass  # A transport error cannot determine settlement. Recover by hash only.

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(dispatch, prepared))
    archive(folder)


def archive(folder):
    doc = json.loads((folder / "run.json").read_bytes())
    if len(doc["transactions"]) != 10:
        raise ValueError("Incomplete run. Reconcile recorded hashes individually before retrying.")
    records = []
    with httpx.Client(timeout=20) as client:
        for name, digest in doc["transactions"]:
            for _ in range(35):
                row = read_rpc(client, "getTransaction", {"hash": digest})
                if row.get("status") != "NOT_FOUND":
                    break
                time.sleep(1)
            print(name, row.get("ledger"), row.get("status"), flush=True)
            if row.get("status") != "SUCCESS":
                raise RuntimeError(f"Reconcile {digest} before any further action")
            records.append({f: row[f] for f in FIELDS})
    packet = json.dumps(dict(run=doc, records=records), separators=(",", ":")).encode()
    path = folder / "proof.json.gz"
    with path.open("xb") as stream:
        stream.write(gzip.compress(packet, mtime=0))
    print("archive", hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--deploy-testnet", type=Path, metavar="PAIR_WASM")
    mode.add_argument("--recover", action="store_true", help="Read the saved transaction hashes only")
    args = parser.parse_args()
    if args.recover:
        archive(args.directory)
    else:
        run(args.directory, args.deploy_testnet.read_bytes())
