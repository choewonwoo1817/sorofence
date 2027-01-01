"""Reconcile public vendor recoveries and price three local checkout decisions."""
import argparse
import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from stellar_sdk import xdr

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.receipts import cost, orders  # noqa: E402
from scripts.receipts.payment import require  # noqa: E402

FILE = ROOT / "docs/vendor-recovery.json"
SHA256 = "7dc0a5a4e6ecf669f43253f28df9e6a73486e09bcee5b901b8d8c9319adda47f"


def load():
    raw = FILE.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SHA256, "Vendor transcription changed")
    data = json.loads(raw)
    for row in data["vendors"]:
        require(0 <= row["first_recovered_cents"] <= row["later_recovered_cents"] <= row["excess_cents"],
                "Invalid cumulative recovery")
    return data


def replay(rows, *, rotate=False):
    """Separate correct approvals are assumed. Case labels and payment IDs are local."""
    result = {"payment_id": [], "shared_db": []}
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE approvals (id TEXT PRIMARY KEY, seller TEXT, amount INTEGER, used INTEGER)")
        db.execute("CREATE TABLE receipts (seller TEXT, payment_id TEXT, PRIMARY KEY(seller, payment_id))")
        for row in rows:
            key, amount = row["case"], row["excess_cents"]
            db.execute("INSERT INTO approvals VALUES (?, 'approved', ?, 0)", (key, amount))
            # Both recipients are eligible sellers. Correcting a wrong seller still needs to work.
            wrong = row["kind"] == "wrong_vendor"
            first = "other" if wrong else "approved"
            retry_id = key + "-new" if rotate else key
            for seller, payment_id in [(first, key), ("approved", retry_id)]:
                paid = db.execute("INSERT INTO receipts VALUES (?, ?) ON CONFLICT DO NOTHING",
                                  (seller, payment_id)).rowcount
                claimed = db.execute(
                    "UPDATE approvals SET used = 1 WHERE id = ? AND seller = ? AND amount = ? AND used = 0",
                    (key, seller, amount)).rowcount
                result["payment_id"].append(paid)
                result["shared_db"].append(claimed)
            expected = [0, 1] if wrong else [1, 0]
            require(result["shared_db"][-2:] == expected, "Wrong shared claim")
    return result


def public_records(data):
    rows = data["vendors"]
    amounts = {field: sum(r[field] for r in rows)
               for field in ("excess_cents", "first_recovered_cents", "later_recovered_cents")}
    require(tuple(amounts.values()) == (41_659_927, 37_599_248, 41_659_927), "Different DHS totals")
    for rotate in (False, True):
        paths = replay(rows, rotate=rotate)
        expected = [[1, 1] if rotate or r["kind"] == "wrong_vendor" else [1, 0] for r in rows]
        require(paths["payment_id"] == [flag for pair in expected for flag in pair], "Wrong identifier decisions")
        amounts["rotating_id_extra" if rotate else "stable_id_extra"] = sum(paths["payment_id"]) - len(rows)
        require(sum(paths["shared_db"]) == len(rows), "Unexpected DB payments")
    note = data["essex"]
    va = data["virginia"]
    return {
        "dhs": amounts,
        "dhs_principal_after_recovery_cents": amounts["excess_cents"] - amounts["later_recovered_cents"],
        "modeled_stable_id_wrong_recipient_cents": sum(
            r["excess_cents"] for r in rows if r["kind"] == "wrong_vendor"),
        "essex_note_shortfall_cents": note["duplicate_cents"] - note["months"] * note["monthly_cents"]
                                      - note["final_cents"],
        "uk_outstanding_pence_at_report": data["united_learning"]["duplicate_pence"]
                                           - data["united_learning"]["reported_recovered_pence"],
        "virginia_mixed_recovery_fee_cents": va["mixed_recoveries_cents"] * va["fee_percent"] // 100,
    }


def verified_fees(data):
    """Use the first plain spend as the DB's one-send proxy, before any warm state."""
    doc, records = orders.load("payment-identifier", orders.IDENTIFIER)
    costs, _, seller = cost.verify(doc, records, identifier=True)
    first = next(record for tx, record in zip(doc["transactions"], records, strict=True)
                 if tx["arm"] == "identifier" and tx["kind"] == "spend")
    single = xdr.TransactionResult.from_xdr(first["resultXdr"]).fee_charged.int64
    fees = {"id_stroops": costs["identifier", 1], "vault_stroops": costs["optimized", 1],
            "single_stroops": single}
    require(fees == data["fees"], "Fee snapshot differs from signed trial")
    require(sum(seller["optimized"]) == 15_000_000 and sum(seller["identifier"]) == 30_000_000,
            "Unexpected seller totals")
    return fees


def trial(fees, refund_percent, overhead_stroops):
    """Positive amounts favor the vault. Overhead is incremental over either alternative."""
    require(type(refund_percent) is int and 0 <= refund_percent <= 100, "Expected a whole percent")
    require(type(overhead_stroops) is int, "Operating cost must be in stroops")
    vault = fees["vault_stroops"] + overhead_stroops
    return {"vs_payment_id": 150_000 * (100 - refund_percent) + fees["id_stroops"] - vault,
            "vs_shared_db": fees["single_stroops"] - vault}


def expense_delta(expenses, hourly_cents):
    """Final principal gap is zero in this cohort. Require complete per-arm period costs."""
    require(type(hourly_cents) is int and hourly_cents >= 0, "Invalid labor rate")
    fields = {"payment_fees_cents", "recovery_fees_cents", "staff_seconds", "other_cents"}
    require(isinstance(expenses, dict) and set(expenses) == {"payment_id", "shared_db", "vault"},
            "Expected all three methods")
    total = {}
    for arm, row in expenses.items():
        require(isinstance(row, dict) and set(row) == fields, "Missing expense categories")
        require(all(type(x) is int and 0 <= x <= 10**15 for x in row.values()), "Invalid expense")
        # Round half up once per method, including any time spent on recoveries.
        staff = (row["staff_seconds"] * hourly_cents + 1800) // 3600
        total[arm] = (row["payment_fees_cents"] + row["recovery_fees_cents"] + row["other_cents"]
                      + staff)
    return {f"vs_{arm}": total[arm] - total["vault"] for arm in ("payment_id", "shared_db")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refund-percent", type=int, default=100, help="Testnet wrong report refund, 0 to 100")
    parser.add_argument("--overhead-stroops", type=int, default=0, help="Testnet vault minus alternative operations")
    parser.add_argument("--expenses", type=Path, help="local USD cost assumptions for the five cases, JSON")
    parser.add_argument("--hourly-cents", type=int, help="replace the BLS wage and benefits assumption")
    args = parser.parse_args()
    try:
        data = load()
        result = public_records(data)
        result["testnet_inputs"] = {"refund_percent": args.refund_percent,
                                    "overhead_stroops": args.overhead_stroops}
        result["testnet_scenario_stroops"] = trial(verified_fees(data), args.refund_percent, args.overhead_stroops)
        result["observed_customer_savings"] = None
        result["modeled_dhs_delta_cents"] = None
        if args.expenses:
            expenses = json.loads(args.expenses.read_bytes())
            labor = data["bls"]
            hourly = args.hourly_cents
            if hourly is None:
                hourly = labor["wages_cents_per_hour"] + labor["benefits_cents_per_hour"]
            result["hourly_cents"] = hourly
            result["modeled_dhs_delta_cents"] = expense_delta(expenses, hourly)
        elif args.hourly_cents is not None:
            parser.error("--hourly-cents needs --expenses")
    except (OSError, json.JSONDecodeError, UnicodeError):
        parser.exit(2, "Cannot read the cost data. No comparison.\n")
    except (ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"Cost comparison failed: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
