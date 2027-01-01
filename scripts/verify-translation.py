"""Reopen the Rail402 response journal and compare additional signer costs. Never dispatch an order."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import relay_proof  # noqa: E402


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--live", action="store_true", help="Check the Testnet envelopes and both payer histories")
    cli.add_argument("--export", type=Path, help="Write results to a new directory")
    cli.add_argument("--journal", type=Path, help="Reopen a completed Testnet trial directory")
    cli.add_argument("--reply", choices=("es", "fr", "de"), help="Extract one complete response from a partial journal")
    args = cli.parse_args()
    if args.reply:
        if not args.journal or not args.export or args.live:
            cli.error("--reply uses --journal and --export offline")
        print(json.dumps(relay_proof.reopen(args.journal, args.reply, args.export), indent=2))
        return
    data = relay_proof.read_trial(args.journal) if args.journal else relay_proof.load()
    report = relay_proof.verify(data, args.live)
    if args.export:
        relay_proof.export(data, report, args.export)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
