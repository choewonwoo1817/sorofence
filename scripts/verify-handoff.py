"""Verify the worker trial without a wallet. Network reads are opt in."""
import argparse
import hashlib
import json
import sys
from dataclasses import asdict
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from console.history import HORIZON, fetch  # noqa: E402
from scripts.receipts import handoff_proof, payment, worker_race  # noqa: E402
from scripts.receipts.payment import require  # noqa: E402
from x402_demo.dispatch import PRICE, RESOURCE, open_order, report_digest  # noqa: E402
from x402_demo.handoff import Ticket  # noqa: E402
from x402_demo.merchant import capability_terms  # noqa: E402

MANIFEST = "e5130a08f9a11b50e1a48de15f8ab88ac91c64de00e83a68f7eaaee6e19a8923"


def load():
    raw = (ROOT / "docs/handoff.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == MANIFEST, "Handoff manifest changed")
    doc = json.loads(raw)
    records = payment.load_archive(ROOT / "docs/handoff-xdr.json.gz", doc["archive_sha256"])
    return doc, records


def check_histories(doc):
    """Independently count even failed transactions in the fixed experiment interval."""
    txs = doc["transactions"]
    first, last = txs[0]["ledger"], txs[-1]["ledger"]
    with httpx.Client(base_url=HORIZON, timeout=20, follow_redirects=False) as client:
        for role in ("owner", "agent", "merchant"):
            path = f"/accounts/{doc[role]}/transactions?include_failed=true&order=asc&limit=100"
            history = fetch(client, path)["_embedded"]["records"]
            require(len(history) < 100, "Truncated trial history")
            expected = [t["hash"] for t in txs if t["kind"].startswith("spend") == (role != "owner")]
            observed = [t["hash"] for t in history if first <= t["ledger"] <= last]
            require(observed == expected, f"Unexpected {role} transaction history")


def verify(doc, records, *, live=False):
    costs = handoff_proof.verify(doc, records)
    require(costs == doc["costs"], "Incorrect measured costs")
    packages = {}
    for tx, record in zip(doc["transactions"], records, strict=True):
        if not tx["kind"].startswith("spend"):
            continue
        arm = tx["arm"]
        evidence = doc["attempts"][arm]
        expected = [0, 0, 73] if arm == "sqlite" else [73, 73, 73]
        require(evidence["workers"] == 3 and evidence["dispatches"] == expected.count(73)
                and sorted(evidence["exit_codes"]) == expected and evidence["recovery_sends"] == 0
                and evidence["report_sha256"] == report_digest(), "Unexpected worker observation")
        approval = doc["orders"][arm]
        order = approval["nonce"]
        terms = capability_terms(RESOURCE, doc["merchant"], PRICE, order) if arm == "grant" else {}
        ticket = Ticket(record["envelopeXdr"], doc["vaults"][arm], doc["agent"], doc["merchant"], PRICE, **terms)
        bundle = {"ticket": asdict(ticket), "order": order, "signature": approval["signature"]}
        opened = open_order(bundle, issuer=doc["owner"], order=order)
        require(opened.txid == tx["hash"], "Wrong approval transaction")
        packages[arm] = bundle
        if live:
            require(opened.settle(read_only=True) == {
                "hash": tx["hash"], "ledger": tx["ledger"], "fee_stroops": costs[arm]["payment_stroops"],
                "seller_stroops": PRICE}, "Live receipt differs")
    if live:
        payment.check_network(doc, records, rpc=False)
        check_histories(doc)
    return packages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="check the Testnet transactions and seller transfers")
    parser.add_argument("--export", type=Path, help="write the signed order to a new file for read-only recovery")
    parser.add_argument("--arm", choices=handoff_proof.ARMS, default="sealed", help="which order to export")
    args = parser.parse_args()
    try:
        doc, records = load()
        packages = verify(doc, records, live=args.live)
        print("13/13", "Horizon and archive" if args.live else "archived Testnet transactions")
        for arm, receipt in doc["costs"].items():
            fees = receipt["grant_stroops"] + receipt["payment_stroops"]
            print(f"{arm}: reported broadcasts {doc['attempts'][arm]['dispatches']}, 1 transfer of 1.5 test XLM,"
                  f" {fees} order fee + {receipt['setup_stroops']} setup fee in stroops")
        fees = worker_race.verify(*worker_race.load(), live=args.live)
        print(f"Separate race: two authorizations in one ledger, one transfer, {fees} stroops including grant")
        if args.export:
            with args.export.open("x", encoding="utf8") as out:
                json.dump(packages[args.arm], out)
            print("Issuer", doc["owner"], "order", doc["orders"][args.arm]["nonce"])
    except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError, httpx.HTTPError) as exc:
        parser.exit(2, f"Handoff verification incomplete: {str(exc) or type(exc).__name__}\n")


if __name__ == "__main__":
    main()
