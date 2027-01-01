"""Recover a pre-authorized Testnet report from a single immutable order file."""
import argparse
import json
import sqlite3
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from x402_demo.dispatch import recall, recover_report  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("bundle", nargs="?", type=Path, help="issuer's signed order file")
    source.add_argument("--from-issuer", action="store_true", help="recover using the original issuer journal")
    parser.add_argument("--issuer", required=True, help="trusted Testnet owner public key")
    parser.add_argument("--order", required=True, help="expected buyer order ID")
    parser.add_argument("--submit-same", action="store_true",
                        help="allow one broadcast of these exact bytes if the first lookup returns 404")
    args = parser.parse_args()
    try:
        bundle = (recall(issuer=args.issuer, order=args.order) if args.from_issuer
                  else json.loads(args.bundle.read_bytes()))
        response = recover_report(bundle, issuer=args.issuer, order=args.order, read_only=not args.submit_same)
    except (OSError, sqlite3.Error, EOFError, httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(2, f"Order not confirmed ({type(exc).__name__}). Keep the same order and reconcile.\n")
    print(json.dumps(response, indent=2))


if __name__ == "__main__":
    main()
