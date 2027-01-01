"""Create three fresh Stellar Testnet vaults. Never reads a wallet or writes a private key."""

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

from stellar_sdk import Keypair, Network, scval

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from x402_demo.live_testnet import (  # noqa: E402
    NATIVE_SAC_TESTNET as XLM,
)
from x402_demo.live_testnet import (  # noqa: E402
    NETWORK_PASSPHRASE,
    RPC_URL,
    _Chain,
    _fund_with_friendbot,
    capability_calls,
    contract_id_from_create_tx,
)
from x402_demo.merchant import capability_terms  # noqa: E402
from x402_demo.rpc import policy_to_scval  # noqa: E402

PRICE = 15_000_000
ARMS = ("basic", "control", "optimized")
MATCHED = ("basic", "identifier", "optimized")


def compare_identifiers(chain, payer, seller, owner, agent, invoke, rows, report):
    """Use one order, two distinct payment IDs and a retry with the same ID."""
    nonce = os.urandom(16).hex()
    expiry = chain.rpc.latest_ledger()["sequence"] + 100
    terms = capability_terms("market-intel", seller, PRICE, nonce)
    grant, redeem = capability_calls(payer, seller, PRICE, expiry, terms)
    report["orders"] = [{"nonce": nonce, "expiry": expiry}]
    invoke("optimized", 1, "register_capability", owner, grant)
    cache = {}
    report["requests"] = []
    for item, suffix in (("archive", "a"), ("market-intel", "b"), ("market-intel", "b")):
        payment_id = "pay_" + suffix * 32
        request = {"item": item, "extensions": {"payment-identifier": {"info": {"id": payment_id}}}}
        report["requests"].append(request)
        # The reference merchant deduplicates a payment ID in the scope of this buyer and resource.
        key = (payer, seller, item, PRICE, request["extensions"]["payment-identifier"]["info"]["id"])
        invoke("basic", 1, "spend", agent, redeem[:3])
        request["cache_hit"] = key in cache
        if key not in cache:
            invoke("identifier", 1, "spend", agent, redeem[:3])
            cache[key] = rows[-1]["hash"]
        request["identifier_receipt"] = cache[key]
        intent = capability_terms(item, seller, PRICE, nonce)["intent_hash"]
        invoke("optimized", 1, "spend_with_capability", agent,
               [*redeem[:4], scval.to_bytes(bytes.fromhex(intent))])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy-testnet", action="store_true", required=True)
    comparison = parser.add_mutually_exclusive_group(required=True)
    comparison.add_argument("--control", type=Path)
    comparison.add_argument("--payment-id", action="store_true", help="compare a payment-ID cache on the same build")
    parser.add_argument("--optimized", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="New local JSON log")
    args = parser.parse_args()
    if RPC_URL != "https://soroban-testnet.stellar.org" or NETWORK_PASSPHRASE != Network.TESTNET_NETWORK_PASSPHRASE:
        parser.error("Only the public Stellar Testnet is supported")
    files = {"control": args.control.read_bytes()} if args.control else {}
    files["optimized"] = args.optimized.read_bytes()
    hashes = {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}
    original = json.loads((ROOT / "deploy/x402-capability-proof.json").read_bytes())
    candidate = json.loads((ROOT / "deploy/purchase-build.json").read_bytes())["policy"]
    if (args.control and hashes["control"] != original["wasm"]["sha256"]) or hashes["optimized"] != candidate["wasm_sha256"]:
        parser.error("Use the recorded control and a distinct candidate")
    args.out.touch(exist_ok=False)
    chain = _Chain()
    owner, agent, merchant = (Keypair.random() for _ in range(3))
    payer, seller = agent.public_key, merchant.public_key
    vaults = {}
    rows = []
    report = {"network": "testnet", "owner": owner.public_key, "agent": payer, "merchant": seller,
              "wasm": hashes, "vaults": vaults, "transactions": rows}

    def submit(arm, trial, method, signer, tx):
        start = time.monotonic()
        row = chain.submit_tx(tx, signer, kind=method, label=f"{arm} {trial}")
        row.update(arm=arm, trial=trial, elapsed_ms=round((time.monotonic() - start) * 1000))
        rows.append(row)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
        print(len(rows), arm, trial, method, row["ledger"], row["hash"], flush=True)

    def invoke(arm, trial, method, signer, params):
        tx = chain.build_tx(signer, lambda b: b.append_invoke_contract_function_op(vaults[arm], method, params))
        submit(arm, trial, method, signer, tx)

    for key in (owner, agent, merchant):
        _fund_with_friendbot(key.public_key)
        chain.wait_account(key.public_key)
    for arm, wasm in files.items():
        submit(arm, 0, "upload", owner,
               chain.build_tx(owner, lambda b, wasm=wasm: b.append_upload_contract_wasm_op(wasm)))
    policy = {"active": True, "per_tx_limit": PRICE, "daily_limit": 10 * PRICE,
              "allowed_merchants": [seller], "expires_at": 0}
    for arm in MATCHED if args.payment_id else ARMS:
        digest = hashes["control" if arm == "control" else "optimized"]
        tx = chain.build_tx(owner, lambda b, digest=digest: b.append_create_contract_op(
            digest, owner.public_key, [scval.to_address(owner.public_key), scval.to_address(XLM)],
            salt=os.urandom(32)))
        vaults[arm] = contract_id_from_create_tx(tx)
        submit(arm, 0, "create", owner, tx)
        invoke(arm, 0, "deposit", owner, [scval.to_int128(200_000_000)])
        invoke(arm, 0, "register_agent", owner, [scval.to_address(payer), policy_to_scval(policy)])

    if args.payment_id:
        compare_identifiers(chain, payer, seller, owner, agent, invoke, rows, report)
        return

    # Three matched purchases in rotating order. Trial four is a separate
    # policy comparison: another order, the approved order and a repeat.
    for trial in range(1, 5):
        nonce = os.urandom(16).hex()
        terms = capability_terms("market-intel", seller, PRICE, nonce)
        expiry = chain.rpc.latest_ledger()["sequence"] + 50
        grant, redeem = capability_calls(payer, seller, PRICE, expiry, terms)
        report.setdefault("orders", []).append({"nonce": nonce, "expiry": expiry})
        offset = (trial - 1) % len(ARMS)
        for arm in ARMS[offset:] + ARMS[:offset]:
            if arm != "basic":
                invoke(arm, trial, "register_capability", owner, grant)
            for order in (["archive", "market-intel", "market-intel"] if trial == 4 else ["market-intel"]):
                if arm == "basic":
                    invoke(arm, trial, "spend", agent, redeem[:3])
                else:
                    intent = capability_terms(order, seller, PRICE, nonce)["intent_hash"]
                    invoke(arm, trial, "spend_with_capability", agent,
                           [*redeem[:4], scval.to_bytes(bytes.fromhex(intent))])
    print("Public Testnet transaction log:", args.out)


if __name__ == "__main__":
    main()
