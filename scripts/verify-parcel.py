"""Read-only checks. Recover a public file even when the seller is offline."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import parcel_market, parcel_proof, recovery
from scripts.receipts.fulfillment import canonical


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--live", action="store_true", help="Compare with Stellar Testnet Horizon")
    cli.add_argument("--base", action="store_true", help="Check 291 public USDC transfers on Base")
    cli.add_argument("--source", type=Path, help="Rebuild the report and test payload sizes from the dated CSV")
    cli.add_argument("--save", type=Path, help="New file for recovered bytes")
    cli.add_argument("--export-order", type=Path, help="New file for the prepayment packet")
    cli.add_argument("--packet", type=Path, help="Use a saved packet and Testnet only")
    args = cli.parse_args()
    if args.packet:
        if not args.live or args.export_order or args.source or args.base:
            cli.error("Use --packet with --live and optional --save only")
        body = parcel_proof.from_packet(json.loads(args.packet.read_bytes()))
        print(f"Recovered {len(body)} bytes using the buyer's packet and Horizon")
    else:
        records = parcel_proof.load()
        body, summary = parcel_proof.verify(records, args.live)
        summary.update(parcel_market.verify_report(body, source=args.source, live=args.base))
        print(json.dumps(summary, indent=2))
        if args.export_order:
            recovery.write_once(args.export_order, canonical(records["packet"]))
    if args.save:
        recovery.write_once(args.save, body)


if __name__ == "__main__":
    main()
