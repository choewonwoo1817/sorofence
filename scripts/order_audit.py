"""Offline reconciliation for orders that allow one seller transfer. Python 3.10+, no dependencies."""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

HEADER = ["order", "approved", "requested", "status", "transfer", "delivery"]
COST_HEADER = HEADER + ["unit", "paid", "recovered", "fees", "review_cost", "review_seconds", "wait_ms"]
TOKEN = re.compile(r"[a-zA-Z0-9_.:-]{1,128}")


def _units(value, error):
    if not value:
        return None
    if not re.fullmatch(r"0|[1-9][0-9]{0,38}", value):
        raise ValueError(error)
    return int(value)


def _total(values):
    values = list(values)
    return None if None in values else sum(values)


def reconcile(stream):
    return _read(stream, HEADER)[0]


def _read(stream, header):
    """Count one event per transfer ID even when a receipt is observed more than once."""
    reader = csv.reader(stream, strict=True)
    if next(reader, None) != header:
        raise ValueError("Expected " + ",".join(header))
    approved = {}
    transfers = {}
    by_order = {}
    unresolved = set()
    wrong_item = set()
    delivered = set()
    work = {}
    payments = {}
    unit = None
    observations = 0
    for row in reader:
        observations += 1
        error = f"Invalid observation at row {reader.line_num}"
        if len(row) != len(header) or not all(TOKEN.fullmatch(field) for field in row[:3]):
            raise ValueError(error)
        order, expected, requested, status, transfer, delivery = row[:len(HEADER)]
        if header == COST_HEADER:
            currency, paid, recovered, *costs = row[len(HEADER):]
            if not TOKEN.fullmatch(currency) or unit not in (None, currency):
                raise ValueError(error)
            unit = currency
            totals = tuple(_units(v, error) for v in costs)
            if work.setdefault(order, totals) != totals:
                raise ValueError(error)
            if status == "settled":
                amount, refund = _units(paid, error), _units(recovered, error)
                if not amount or (refund is not None and refund > amount):
                    raise ValueError(error)
                if payments.setdefault(transfer, (amount, refund)) != (amount, refund):
                    raise ValueError(error)
            elif paid or recovered:
                raise ValueError(error)
        if approved.setdefault(order, expected) != expected:
            raise ValueError(f"Conflicting approval at row {reader.line_num}")
        if status in ("unknown", "declined"):
            if transfer or delivery:
                raise ValueError(error)
            if status == "unknown":
                unresolved.add(order)
            continue
        if status != "settled" or not TOKEN.fullmatch(transfer) or delivery not in ("received", "unconfirmed"):
            raise ValueError(error)
        identity = order, requested
        if transfers.setdefault(transfer, identity) != identity:
            raise ValueError(f"Conflicting transfer at row {reader.line_num}")
        by_order.setdefault(order, set()).add(transfer)
        if delivery == "received":
            delivered.add(transfer)
        if requested != expected:
            wrong_item.add(order)
    if not observations:
        raise ValueError("No observations")
    multiple = {order for order, refs in by_order.items() if len(refs) > 1}
    pending = {order for ref, (order, _) in transfers.items() if ref not in delivered}
    report = {
        "observations": observations,
        "orders": len(approved),
        "settled_transfers": len(transfers),
        "orders_with_multiple_transfers": len(multiple),
        "orders_paid_outside_approval": len(wrong_item),
        "orders_with_unknown_settlement": len(unresolved),
        "orders_with_unconfirmed_delivery": len(pending),
        "orders_to_review": len(multiple | wrong_item | unresolved | pending),
    }

    if work:
        # One invoice per transfer and one cost entry per approval, regardless of poll count.
        completed = {order for ref, (order, item) in transfers.items()
                     if ref in delivered and item == approved[order]}
        gross = sum(paid for paid, _ in payments.values())
        recovered = _total(refund for _, refund in payments.values())
        fees, labor, seconds, wait = map(_total, zip(*work.values(), strict=True))
        cost = None
        if not unresolved and None not in (recovered, fees, labor):
            cost = gross - recovered + fees + labor
        report.update(gross=gross, recovered=recovered, fees=fees, review_cost=labor,
                      review_seconds=seconds, wait_ms=wait, total_cost=cost,
                      confirmed_orders=len(completed))
    return report, unit, approved, transfers.keys()


def compare(baseline, candidate, overhead=None):
    """Compare two complete observations of the same approved purchases in one accounting unit."""
    before, unit, orders, refs = _read(baseline, COST_HEADER)
    after, other_unit, other_orders, other_refs = _read(candidate, COST_HEADER)
    if unit != other_unit or orders != other_orders or refs & other_refs:
        raise ValueError("Expected matching approvals and units with distinct transfer references")
    difference = None
    if all(r["confirmed_orders"] == len(orders) and r["total_cost"] is not None for r in (before, after)):
        difference = before["total_cost"] - after["total_cost"]
    result = {"unit": unit, "baseline": before, "candidate": after, "baseline_minus_candidate": difference}
    if overhead is not None:
        costs = _overhead(overhead, unit)
        for name in ("baseline", "candidate"):
            result[name]["overhead"] = costs[name]
            order_cost = result[name]["total_cost"]
            result[name]["all_in"] = None if order_cost is None else order_cost + sum(costs[name].values())
        result["net_difference"] = None if difference is None else before["all_in"] - after["all_in"]
    return result


def _overhead(stream, unit):
    fields = ("infrastructure", "integration", "support")
    reader = csv.reader(stream, strict=True)
    if next(reader, None) != ["route", "unit", *fields]:
        raise ValueError("Expected route,unit,infrastructure,integration,support")
    rows = {}
    for row in reader:
        if len(row) != 5 or row[0] not in ("baseline", "candidate") or row[0] in rows or row[1] != unit:
            raise ValueError("Each route needs one overhead entry in the comparison unit")
        if not all(row[2:]):
            raise ValueError("Enter actual overhead, including explicit zeros")
        rows[row[0]] = {name: _units(value, "Invalid cost") for name, value in zip(fields, row[2:], strict=True)}
    if len(rows) != 2:
        raise ValueError("Both overhead rows are required")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("log", nargs="?", type=Path, help="CSV with pseudonymous order, terms and transfer identifiers")
    source.add_argument("--example", action="store_true", help="check the bundled synthetic case")
    source.add_argument("--compare", type=Path, nargs=2, metavar=("BASELINE", "CANDIDATE"),
                        help="compare two locally reconciled exports with per-order costs")
    parser.add_argument("--overhead", type=Path, help="Same-period infrastructure, integration and support costs for --compare")
    args = parser.parse_args()
    if args.overhead and not args.compare:
        parser.error("--overhead requires --compare")
    try:
        if args.compare:
            first, second = args.compare
            with first.open(encoding="utf-8-sig", newline="") as a, second.open(encoding="utf-8-sig", newline="") as b:
                if args.overhead:
                    with args.overhead.open(encoding="utf-8-sig", newline="") as costs:
                        result = compare(a, b, costs)
                else:
                    result = compare(a, b)
            print(json.dumps(result, sort_keys=True))
            return int(result["baseline_minus_candidate"] is None)
        path = Path(__file__).resolve().parents[1] / "docs/order-observations.csv" if args.example else args.log
        with path.open(encoding="utf-8-sig", newline="") as stream:
            result = reconcile(stream)
    except (OSError, UnicodeError, csv.Error):
        print("Cannot read a UTF-8 CSV. No result.", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.example:
        expected = {"observations": 7, "orders": 4, "settled_transfers": 4, "orders_to_review": 3,
                    "orders_with_multiple_transfers": 1, "orders_with_unknown_settlement": 1,
                    "orders_paid_outside_approval": 1, "orders_with_unconfirmed_delivery": 1}
        if result != expected:
            print("Unexpected sample results.", file=sys.stderr)
            return 2
        print(json.dumps({"source": "synthetic", **result}, sort_keys=True))
        return 0
    print(json.dumps(result, sort_keys=True))
    return int(result["orders_to_review"] > 0)


if __name__ == "__main__":
    sys.exit(main())
