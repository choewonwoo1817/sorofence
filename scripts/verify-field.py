"""Check public source arithmetic, seller controls and preapproved Testnet orders."""
import argparse
import csv
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import checkout, delivery, field  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also match Richmond PDF bytes and Testnet Horizon")
    parser.add_argument("--base", action="store_true", help="compare 288 scout debits with Base mainnet, read only")
    parser.add_argument("--scout-csv", type=Path, help="also match the original Settled CSV export")
    args = parser.parse_args()
    delivery.verify(args.scout_csv, args.base)
    outstanding, written_off = field.losses(args.live)
    print(f"Richmond outstanding USD {outstanding / 100:,.2f}. Dorset written off GBP {written_off:,}.")
    amounts = field.compare_seller()
    print("Seller SKU + one-use order (local) and vault (Testnet) agree in stroops:", amounts)
    sale, returned = field.verify_interruptions(args.live)
    print("Interrupted checkouts verified. Paid:", sale, "Returned to owner:", returned)
    for name, (doc, records) in checkout.seller_trials(args.live).items():
        fee, seconds = field.grant_metrics(records)
        print(f"{name}: grant {fee} stroops, {seconds}s after agent registration. Receipt {doc['shop']['transaction']}")


if __name__ == "__main__":
    try:
        main()
    except (csv.Error, ValueError, KeyError, IndexError, TypeError, OSError, RuntimeError, httpx.HTTPError) as exc:
        sys.exit(f"Field check stopped: {exc}")
