"""Inspect the external order records, recover a delivered product or prepare a missing-delivery request."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import merchant, recovery  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Check all eight signed transactions against Horizon")
    parser.add_argument("--export", type=Path, help="New directory for verified products and the open delivery request")
    parser.add_argument("--accept-delivery", type=Path, help="Seller-signed fulfillment file for the translation")
    args = parser.parse_args()
    if args.accept_delivery and not args.export:
        parser.error("Provide --export with a new directory")
    data = merchant.load()
    result = merchant.verify(data, args.live)
    files = merchant.products(data, result, args.accept_delivery)
    if args.export:
        args.export.mkdir(mode=0o700)
        for name, raw in files.items():
            recovery.write_once(args.export / name, raw)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit(f"Order verification stopped ({type(error).__name__}). No payment was sent.")
