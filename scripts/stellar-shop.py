"""Export the Stellar shop receipt via the same guarded checkout as shop-checkout.py."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import runner, shop  # noqa: E402
from scripts.receipts.recovery import write_once  # noqa: E402

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--buy-testnet", action="store_true", help="buy or recover the existing order")
    mode.add_argument("--resume", action="store_true", help="reconcile and export without initiating a payment")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        if args.out.exists():
            sys.exit("Use a new receipt filename.")
        receipt = runner.run(shop.STELLAR, args.out.with_name(args.out.name + ".vault"), buy=args.buy_testnet)
        if receipt is None:
            sys.exit(2)
        write_once(args.out, (json.dumps(receipt, indent=2) + "\n").encode())
    except (ValueError, OSError) as exc:
        sys.exit(f"Shop checkout stopped: {exc}")
    except Exception as exc:
        sys.exit(f"Shop checkout stopped ({type(exc).__name__}). Reconcile the same order with --resume.")
