"""Compare a reported x402 retry with distinct purchases by the same reviewer."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.paired_retries import USDC, check_live  # noqa: E402
from scripts.receipts import invoice_recovery, return_window  # noqa: E402
from scripts.receipts.payment import require  # noqa: E402

FILE = ROOT / "docs/buyer-retry.json"
DIGEST = "085787eb03178a424c54ba0efd34d9725c8a147125c6016bc5879f0d5957c44b"


def compare(rows, seconds=30):
    """Use request labels only for scoring and for the stable-order arm."""
    require(type(seconds) is int and seconds >= 0, "Invalid time window")
    seen, last_paid = set(), {}
    gross = retry = missed = false_hold = 0
    for row in rows:
        seller, amount, now = row["recipient"], row["micros"], row["timestamp"]
        order, quote = (seller, row["order"]), (seller, amount)
        repeat = order in seen
        held = quote in last_paid and now - last_paid[quote] <= seconds
        gross += amount
        if repeat:
            retry += amount
            if not held:
                missed += amount
        elif held:
            false_hold += amount
        if not held:
            last_paid[quote] = now
        seen.add(order)
    return {"orders": len(seen), "gross": gross, "stable": gross - retry,
            "window": gross - retry + missed - false_hold, "missed_retry": missed, "valid_held": false_hold}


def verify(live=False, returns=False):
    raw = FILE.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == DIGEST, "Buyer snapshot changed")
    doc = json.loads(raw)
    rows = doc["receipts"]
    require(doc["network"] == "Base" and doc["token"] == USDC and len(rows) == 7
            and len({r["tx"] for r in rows}) == 7 and rows == sorted(rows, key=lambda r: r["timestamp"]),
            "Unexpected buyer records")
    require([r["tx"] for r in rows[:2]] == return_window.verify(live=returns), "Different payment pair")
    if live:
        check_live(rows, payer=doc["payer"], timestamps=True)
    result = compare(rows)
    require(result == {"orders": 6, "gross": 73312, "stable": 71656, "window": 56656,
                       "missed_retry": 0, "valid_held": 15000}, "Buyer comparison differs")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="read seven receipts and block times from Base")
    parser.add_argument("--returns", action="store_true", help="also query both Blockscout log directions")
    args = parser.parse_args()
    try:
        result = verify(args.live, args.returns)
        gross, recovered, written_off = invoice_recovery.verify()
    except (httpx.HTTPError, OSError, KeyError, ValueError, TypeError) as exc:
        parser.exit(1, f"Buyer check failed: {exc}\n")
    print("Base USDC, 7 transfers.", "Live receipts and blocks matched." if args.live else "Pinned snapshot.")
    print("Reconstructed orders and amounts in micro-USDC:", json.dumps(result, sort_keys=True))
    print("Direct returns:", "live log queries matched." if args.returns else "pinned query result.",
          "Other refunds and net loss unknown.")
    print("Separate council records, offline GBP pence. Duplicate / recovered / written off:",
          gross, recovered, written_off)


if __name__ == "__main__":
    main()
