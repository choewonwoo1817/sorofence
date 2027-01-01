"""Fresh disposable Testnet accounts. No wallet or Mainnet path."""

import argparse
import sys
import time
from pathlib import Path

from stellar_sdk import Keypair, Server
from stellar_sdk.exceptions import BadRequestError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import merchant, parcel, parcel_market, public_result, recovery, shop
from scripts.receipts.fulfillment import canonical
from scripts.receipts.testnet_orders import fund, require_testnet, submit
from x402_demo.live_testnet import _Chain


def run(folder, report):
    require_testnet()
    body = report.read_bytes()
    parcel_market.verify_report(body)
    folder.mkdir(mode=0o700)
    chain = _Chain()
    buyer, seller, first, second = (Keypair.random() for _ in range(4))

    def save(name, value):
        recovery.write_once(folder / (name + ".json"), canonical(value))

    save("buyer", fund(chain, buyer, True))
    save("seller", fund(chain, seller))
    seq = chain.wait_account(buyer.public_key).sequence + 1
    common = dict(
        network="stellar:testnet",
        buyer=buyer.public_key,
        seller=seller.public_key,
        amount="0.001",
        asset=shop.USDC.contract_id(shop.NETWORK),
        expiry=int(time.time()) + 240,
        topic=merchant.digest(body),
    )
    control = dict(common, order="control", sequence=seq, route="direct", worker=first.public_key)
    quote, _ = public_result.offer(seller, bytes.fromhex(common["topic"]), control)
    plain = public_result.build(quote, control)
    plain.sign(buyer)
    plain.sign(first)
    save("control-order", quote)
    save("control", submit(plain))
    print("Direct payment", plain.hash_hex(), flush=True)

    terms = dict(
        common, order="exceptions", sequence=seq + 1, route="conditional", workers=[first.public_key, second.public_key]
    )
    packet, opening = parcel.offer(seller, body, terms)
    # Durable handoff precedes either signature. A replacement worker only needs this saved packet.
    save("packet", packet)
    parcel.inspect(packet, terms)
    signed = []
    for key, q in zip((first, second), packet["quotes"], strict=True):
        expected = q["data"]["terms"]
        tx = public_result.build(q, expected)
        tx.sign(buyer)
        tx.sign(key)
        signed.append(public_result.complete(tx.to_xdr(), q, expected, opening))
    winner, backup = signed
    save("delivery", submit(winner))
    print("File payment", winner.hash_hex(), flush=True)
    try:
        Server(shop.HORIZON).submit_transaction(backup)
    except BadRequestError as error:
        code = error.extras["result_codes"]["transaction"]
        shop.check(code == "tx_bad_seq", "Unexpected backup disposition")
        save("backup", dict(code=code, envelope=backup.to_xdr(), result=error.result_xdr))
        print("Backup", backup.hash_hex(), code)
    else:
        raise RuntimeError("Backup also paid")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run-testnet", required=True, type=Path)
    cli.add_argument("--report", required=True, type=Path)
    args = cli.parse_args()
    run(args.run_testnet, args.report)
