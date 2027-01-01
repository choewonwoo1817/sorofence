"""Recount public USDC transfers into the Stellar recipient advertised by Agent402."""
import argparse
import base64
import hashlib
import json
from collections import Counter
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import httpx

SAVED = Path(__file__).resolve().parents[1] / "docs/market-activity.json"
OFFER = "https://agent402.tools/api/hash?text=hi"
TO = "GDNJXCKW7ZM7GEEVP674TWPU26YJNBQ2FI4ZIPRKTPTNUEJMDHFJWWRL"
ISSUER = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
URL = f"https://horizon.stellar.org/accounts/{TO}/operations"
CURSOR = "284506205715156994"
START, END = "2026-12-01T00:00:00Z", "2026-12-29T00:00:00Z"


def summarize(rows):
    seen = {}
    counts = Counter()
    transfers = []
    repeat = Counter()
    for row in sorted(rows, key=lambda r: int(r["id"])):
        date = row["created_at"]
        if not (START <= date < END and row["transaction_successful"] is True):
            continue
        for move in row.get("asset_balance_changes") or []:
            if not (move.get("type") == "transfer" and move.get("to") == TO and move.get("from") != TO
                    and move.get("asset_code") == "USDC" and move.get("asset_issuer") == ISSUER):
                continue
            sender, amount = move["from"], Decimal(move["amount"])
            if amount <= 0:
                continue
            instant = datetime.fromisoformat(date.replace("Z", "+00:00"))
            tx = row["transaction_hash"]
            key = sender, amount
            if key in seen:
                previous, last_tx = seen[key]
                if tx != last_tx:
                    for limit in (60, 300, 3600):
                        if (instant - previous).total_seconds() <= limit:
                            repeat[limit] += 1
            seen[key] = instant, tx
            counts[sender] += 1
            transfers.append([tx, date, sender, move["amount"]])
    # Publish aggregate results only. The digest fixes the ordered source data for a live recount.
    digest = hashlib.sha256(json.dumps(transfers, separators=(",", ":")).encode()).hexdigest()
    return {"quote_url": OFFER, "recipient": TO, "issuer": ISSUER, "cursor_exclusive": CURSOR,
            "start": START, "end_exclusive": END, "transfers": len(transfers),
            "transactions": len({x[0] for x in transfers}), "sender_addresses": len(counts),
            "largest_sender_transfers": max(counts.values(), default=0),
            "distinct_amounts": len({Decimal(x[3]) for x in transfers}),
            "equal_amount_recurrences_seconds": {str(n): repeat[n] for n in (60, 300, 3600)},
            "source_sha256": digest}


def recount():
    r = httpx.get(URL, params={"limit": 200, "cursor": CURSOR, "order": "desc"}, timeout=25)
    rows = r.raise_for_status().json()["_embedded"]["records"]
    if len(rows) != 200 or rows[-1]["created_at"] >= START or int(rows[0]["id"]) != int(CURSOR) - 1:
        raise ValueError("Incomplete Horizon window")
    return summarize(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--quote", action="store_true", help="check the current unpaid offer separately")
    args = parser.parse_args()
    saved = json.loads(SAVED.read_bytes())
    if args.live and recount() != saved:
        raise ValueError("Horizon results differ from the stored count")
    if args.quote:
        r = httpx.get(OFFER, timeout=20)
        if r.status_code != 402:
            raise ValueError("Current price challenge unavailable")
        terms = json.loads(base64.b64decode(r.headers["payment-required"], validate=True))
        if not any(q["payTo"] == TO and q["network"] == "stellar:pubnet" for q in terms["accepts"]):
            raise ValueError("The live recipient has changed")
    print(json.dumps(saved, indent=2))


if __name__ == "__main__":
    main()
