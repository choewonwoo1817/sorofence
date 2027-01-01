"""Read-only verification of a public delivery, its comparison payments and the source observations."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import delivery_history, recovery, report_proof
from scripts.receipts.shop import check


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--live", action="store_true", help="Read signed Testnet transactions from Horizon")
    cli.add_argument("--source", type=Path, help="Recreate the reduced purchase history from Settled's CSV")
    cli.add_argument("--order", type=Path, help="Read a signed quote and recover from Horizon alone")
    cli.add_argument("--save", type=Path, help="Save the recovered bytes without overwriting a file")
    args = cli.parse_args()
    if args.order:
        if not args.live or args.source:
            cli.error("Use --order with --live and without --source")
        quote = json.loads(args.order.read_bytes())
        result = report_proof.from_order(quote, quote["data"]["terms"]["buyer"])
        body = result["body"]
    else:
        records = report_proof.load()
        data = delivery_history.load()
        if args.source:
            check(delivery_history.reduce_feed(args.source.read_bytes()) == data, "Source differs")
        result = report_proof.verify(records, args.live)
        result["history"] = delivery_history.review(data["rows"])
        body = result["report"]
    if args.save:
        recovery.write_once(args.save, body.encode("ascii"))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
