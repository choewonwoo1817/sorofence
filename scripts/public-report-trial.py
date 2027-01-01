"""Use fresh, disposable Friendbot accounts to compare payment and public delivery."""

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

from stellar_sdk import Keypair, TransactionBuilder

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import delivery_history, public_result, recovery, shop
from scripts.receipts.fulfillment import canonical
from scripts.receipts.testnet_orders import fund, require_testnet, submit
from x402_demo.live_testnet import _Chain


def timestamp():
    last = recovery.read_horizon("/ledgers?order=desc&limit=1")["_embedded"]["records"][0]
    return int(datetime.fromisoformat(last["closed_at"].replace("Z", "+00:00")).timestamp())


def run(folder):
    require_testnet()
    folder.mkdir(mode=0o700)
    chain = _Chain()

    def put(label, data):
        recovery.write_once(folder / (label + ".json"), canonical(data))

    buyer, worker, seller = (Keypair.random() for _ in range(3))
    src, dst = buyer.public_key, seller.public_key
    put("buyer", fund(chain, buyer, True))
    put("seller", fund(chain, seller))
    print("Testnet trustlines ready", flush=True)
    report = delivery_history.report_bytes("2026-11")
    for case in ("prepaid", "silent", "delivered"):
        sequence = chain.wait_account(src).sequence + 1
        terms = dict(
            network="stellar:testnet",
            buyer=src,
            seller=dst,
            worker=worker.public_key,
            amount="0.001",
            asset=shop.USDC.contract_id(shop.NETWORK),
            sequence=sequence,
            expiry=timestamp() + (22 if case == "silent" else 150),
            route="direct" if case == "prepaid" else "conditional",
            order=case,
            topic="2026-11",
        )
        quote, opening = public_result.offer(seller, report, terms)
        tx = public_result.build(quote, terms)
        tx.sign(buyer)
        tx.sign(worker)
        public_result.validate(tx, quote, terms, settled=False)
        put(case + "-order", dict(quote=quote, hash=tx.hash_hex()))
        if case == "silent":
            # The seller never releases the report. Do not broadcast an incomplete payment.
            deadline = time.monotonic() + 100
            while timestamp() <= terms["expiry"]:
                shop.check(time.monotonic() < deadline, "Wait for confirmed expiry")
                time.sleep(3)
            put("expired", dict(partial=tx.to_xdr(), closed=timestamp()))
            print("Silent quote expired", sequence, flush=True)
            continue
        if case == "delivered":
            tx = public_result.complete(tx.to_xdr(), quote, terms, opening)
        result = submit(tx)
        put(case, result)
        print(case, result["hash"], result["fee_charged"], flush=True)
        if case == "prepaid":
            refund = (
                TransactionBuilder(chain.wait_account(dst), shop.NETWORK, base_fee=1000)
                .append_payment_op(src, shop.USDC, "0.001")
                .add_hash_memo(bytes.fromhex(result["hash"]))
                .set_timeout(150)
                .build()
            )
            refund.sign(seller)
            returned = submit(refund)
            put("refund", returned)
            print("Full refund", returned["hash"], returned["fee_charged"], flush=True)
    print("Recover separately using the order and ledger. No seller HTTP response saved.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run-testnet", type=Path, required=True, help="New directory. All accounts are disposable.")
    run(cli.parse_args().run_testnet)
