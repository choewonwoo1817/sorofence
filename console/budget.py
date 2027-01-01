"""Offline comparison of spending caps for one agent's settled purchases."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from collections.abc import Iterable
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sorofence_core.policy import DAY_SECONDS, I128_MAX, Policy, evaluate_rules
from x402_demo.validation import amount_to_units, normalize_tx_hash

from .audit import list_audit_receipts
from .policy_diff import format_xlm

ASSUMPTIONS = (
    "Offline simulation. Eligible merchants, sufficient funds, no opening spend. "
    "Each UTC day starts at zero. Held purchases do not consume the budget."
)
REVIEW_ASSUMPTIONS = " One review per hold, none per approval. Observed reviews are user labels."


def purchases(
    rows: Iterable[dict[str, Any]], agent: str, *, labels: dict[str, set[int]] | None = None,
) -> tuple[list[tuple[int, int, int]], Counter[str]]:
    """Retain settled rows in timestamp order, using input order to break ties."""
    excluded: Counter[str] = Counter()
    selected = []
    contracts = set()
    hashes = set()
    for i, row in enumerate(rows, 1):
        if None in row or not row.get("agent_id"):
            raise ValueError(f"Missing agent or unexpected columns in record {i}")
        if row.get("agent_id") != agent:
            excluded["other_agent"] += 1
            continue
        if "outcome" in row and row["outcome"] != "settled":
            excluded["not_settled"] += 1
            continue
        if "verified" in row and str(row["verified"]).lower() != "true":
            excluded["unverified"] += 1
            continue
        try:
            raw = str(row["created_at"])
            if not raw.isascii() or not raw.isdecimal() or not 0 <= int(raw) <= 253402300799:
                raise ValueError("expected Unix seconds through year 9999")
            units = amount_to_units(row["amount_xlm"])
            if units <= 0:
                raise ValueError("expected positive price")
            if "amount_stroops" in row and str(row["amount_stroops"]) != str(units):
                raise ValueError("inconsistent price")
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid timestamp or amount in record {i}") from exc
        contracts.add(row.get("contract_id"))
        if row.get("tx_hash"):
            try:
                tx = normalize_tx_hash(row["tx_hash"])
            except ValueError as exc:
                raise ValueError(f"Invalid transaction hash in record {i}") from exc
            if tx in hashes:
                raise ValueError(f"Repeated transaction in record {i}")
            hashes.add(tx)
        if labels is not None:
            fields = row.keys() & {"manual_review", "essential"}
            if selected and fields != labels.keys():
                raise ValueError(f"Incomplete review labels in record {i}")
            for field in sorted(fields):
                value = str(row[field]).lower()
                if value not in ("true", "false"):
                    raise ValueError(f"Expected true or false for {field} in record {i}")
                labels.setdefault(field, set())
                if value == "true":
                    labels[field].add(i)
        selected.append((int(raw), units, i))
    if not selected:
        raise ValueError("No eligible purchases for this agent")
    if len(contracts) > 1:
        raise ValueError("Select purchases for one vault at a time")
    return sorted(selected, key=lambda item: item[0]), excluded


def _utc_day(value: str) -> int:
    parsed = date.fromisoformat(value)
    if parsed.isoformat() != value:
        raise ValueError("Expected YYYY-MM-DD")
    return (parsed - date(1970, 1, 1)).days


def compare(
    rows: Iterable[dict[str, Any]], agent: str, per_tx: str, daily: list[str], *, details: bool = False,
    from_date: str | None = None, before_date: str | None = None,
) -> dict[str, Any]:
    labels: dict[str, set[int]] = {}
    history, excluded = purchases(rows, agent, labels=labels)
    return _compare_period(history, excluded, labels, agent, per_tx, daily, details=details,
                           from_date=from_date, before_date=before_date)


def _compare_period(
    history: list[tuple[int, int, int]], excluded: Counter[str], labels: dict[str, set[int]],
    agent: str, per_tx: str, daily: list[str], *, details: bool = False,
    from_date: str | None, before_date: str | None,
) -> dict[str, Any]:
    """Replay one window without modifying the shared purchase history or labels."""
    excluded = excluded.copy()
    start = _utc_day(from_date) if from_date is not None else None
    end = _utc_day(before_date) if before_date is not None else None
    if start is not None and end is not None and start >= end:
        raise ValueError("Start date must precede the exclusive end date")
    if start is not None or end is not None:
        # Validate the whole export first, including repeated transactions across periods.
        selected = [
            item for item in history
            if (start is None or item[0] // DAY_SECONDS >= start)
            and (end is None or item[0] // DAY_SECONDS < end)
        ]
        if not selected:
            raise ValueError("No eligible purchases in this UTC date range")
        if len(selected) < len(history):
            excluded["outside_period"] = len(history) - len(selected)
        history = selected
        records = {record for _, _, record in history}
        labels = {name: group & records for name, group in labels.items()}
    limit = amount_to_units(per_tx)
    caps = sorted({amount_to_units(cap) for cap in daily})
    if not caps or not 0 < limit <= caps[0]:
        raise ValueError("Each daily cap must cover the positive per-payment limit")
    totals: Counter[int] = Counter()
    eligible: Counter[int] = Counter()
    for timestamp, amount, _ in history:
        utc_day = timestamp // DAY_SECONDS
        totals[utc_day] += amount
        if amount <= limit:
            eligible[utc_day] += amount
    # A valid cap must also cover the configured per-payment limit.
    minimum = max(limit, max(eligible.values(), default=0))
    total = sum(totals.values())
    results = []
    previous_cap = None
    previous_holds: set[int] = set()
    for cap in caps:
        # All merchants are eligible here. Only the two spending limits vary.
        policy = Policy(True, limit, cap, ("eligible",))
        day = spent = approved = held = 0
        reasons: Counter[str] = Counter()
        held_records: set[int] = set()
        holds = []
        for timestamp, amount, record in history:
            decision = evaluate_rules(
                paused=False, policy=policy, spent_day=day, spent_today=spent,
                vault_balance=I128_MAX, now=timestamp, merchant="eligible", amount=amount,
            )
            day, spent = decision.day, decision.spent_today
            if decision.approved:
                approved += 1
            else:
                held_records.add(record)
                held += amount
                reasons[decision.reason] += 1
                if details:
                    holds.append({
                        "record": record, "created_at": timestamp, "amount_xlm": format_xlm(amount),
                        "remaining_xlm": format_xlm(decision.daily_remaining), "reason": decision.reason,
                    })
        change = {}
        if previous_cap is not None:
            # A larger early debit may displace a later purchase, even when
            # both caps approve the same total number of purchases.
            released = previous_holds - held_records
            displaced = held_records - previous_holds
            change = {"change": {
                "from_daily_xlm": format_xlm(previous_cap),
                "newly_approved": len(released), "newly_held": len(displaced),
                **({"newly_approved_records": sorted(released), "newly_held_records": sorted(displaced)}
                   if details else {}),
            }}
        previous_cap, previous_holds = cap, held_records
        trial = {}
        rates: dict[str, float | None] = {}
        if "manual_review" in labels:
            manual = labels["manual_review"]
            rates["observed_reviews_per_100"] = round(100 * len(manual) / len(history), 2)
            rates["modeled_reviews_per_100"] = round(100 * len(held_records) / len(history), 2)
            trial["review"] = {
                "observed": len(manual),
                "modeled": len(held_records),
                "no_longer_reviewed": len(manual - held_records),
                "new_reviews": len(held_records - manual),
                "net_fewer": len(manual) - len(held_records),
            }
        if "essential" in labels:
            essential = labels["essential"]
            essential_holds = essential & held_records
            rates["essential_held_pct"] = (
                round(100 * len(essential_holds) / len(essential), 2) if essential else None
            )
            trial["essential"] = {"total": len(essential), "held": len(essential_holds)}
            if details:
                trial["essential"]["held_records"] = sorted(essential_holds)
            if "manual_review" in labels:
                previously_reviewed = essential & labels["manual_review"]
                added = essential_holds - previously_reviewed
                removed = previously_reviewed - essential_holds
                trial["essential_review"] = {
                    "observed": len(previously_reviewed),
                    "new_reviews": len(added),
                    "no_longer_reviewed": len(removed),
                    **({"added_records": sorted(added), "removed_records": sorted(removed)} if details else {}),
                }
        results.append({
            **trial,
            **({"rates": rates} if rates else {}),
            "daily_xlm": format_xlm(cap), "approved": approved, "held": len(history) - approved,
            "approved_xlm": format_xlm(total - held), **change,
            "held_xlm": format_xlm(held), "reasons": dict(reasons),
            **({"holds": holds} if details else {}),
        })
    return {
        "period": {
            "from_inclusive": from_date, "before_exclusive": before_date,
            "first_purchase_utc": (date(1970, 1, 1) + timedelta(days=min(totals))).isoformat(),
            "last_purchase_utc": (date(1970, 1, 1) + timedelta(days=max(totals))).isoformat(),
        },
        "assumptions": ASSUMPTIONS + (REVIEW_ASSUMPTIONS if "review" in results[0] else ""),
        "excluded": dict(excluded), "input_rows": len(history) + excluded.total(),
        "mode": "offline", "agent": agent, "purchases": len(history), "utc_days": len(totals),
        "daily_coverage_floor_xlm": format_xlm(minimum),
        "total_xlm": format_xlm(total), "per_tx_xlm": format_xlm(limit),
        "largest_purchase_xlm": format_xlm(max(amount for _, amount, _ in history)),
        "peak_day_xlm": format_xlm(max(totals.values())), "comparisons": results,
    }


def _csv_records(reader: csv.DictReader) -> Iterable[dict[str, str]]:
    # DictReader fills short records with None and stores extra fields under
    # a None key. Check before filtering to distinguish missing cells from "".
    for record, row in enumerate(reader, 1):
        if None in row or None in row.values():
            raise ValueError(f"Column count does not match header in record {record}")
        yield row


def pilot_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Select aggregate counts for a single policy without copying purchase data."""
    case, = report["comparisons"]
    review, essential, rates = case["review"], case["essential"], case["rates"]
    return {
        "mode": "offline simulation",
        "assumptions": report["assumptions"],
        "purchases": report["purchases"],
        "active_utc_days": report["utc_days"],
        "excluded_rows": report["input_rows"] - report["purchases"],
        "review": {k: review[k] for k in (
            "observed", "modeled", "no_longer_reviewed", "new_reviews", "net_fewer",
        )},
        "essential": {k: essential[k] for k in ("total", "held")},
        "rates": {k: rates[k] for k in (
            "observed_reviews_per_100", "modeled_reviews_per_100", "essential_held_pct",
        )},
    }


def _trial_result(case: dict[str, Any]) -> str:
    if case["essential"]["total"] == 0:
        return "no essential sample"
    if case["essential"]["held"]:
        return "essential purchases held"
    if case["review"]["net_fewer"] <= 0:
        return "no review reduction"
    return "criteria met"


def validate_caps(
    rows: Iterable[dict[str, Any]], agent: str, per_tx: str, daily: list[str], *,
    split: str, from_date: str | None = None, before_date: str | None = None,
) -> dict[str, Any]:
    """Choose once on earlier purchases, then replay only that cap on later purchases."""
    cutoff = _utc_day(split)
    if before_date is not None and cutoff >= _utc_day(before_date):
        raise ValueError("--validate-from must precede --before-date")
    labels: dict[str, set[int]] = {}
    history, excluded = purchases(rows, agent, labels=labels)
    earlier = _compare_period(history, excluded, labels, agent, per_tx, daily,
                              from_date=from_date, before_date=split)
    if "essential_review" not in earlier["comparisons"][0]:
        raise ValueError("--validate-from requires manual_review and essential columns")
    # compare returns distinct caps sorted by the integer amount in stroops.
    chosen = None
    for case in earlier["comparisons"]:
        case["result"] = _trial_result(case)
        if chosen is None and case["result"] == "criteria met":
            chosen = case["daily_xlm"]
    later = None
    if chosen is not None:
        later = _compare_period(history, excluded, labels, agent, per_tx, [chosen],
                                from_date=split, before_date=before_date)
        test, = later["comparisons"]
        test["result"] = _trial_result(test)
    return {
        "mode": "offline simulation",
        "rule": "Lowest tested daily cap with fewer reviews, at least one essential purchase and none held.",
        "assumptions": ASSUMPTIONS + REVIEW_ASSUMPTIONS,
        "selected_daily_xlm": chosen,
        "earlier": earlier,
        "later": later,
    }


def _print_trial(report: dict[str, Any]) -> None:
    print(report["assumptions"])
    print(report["rule"])
    for key in ("earlier", "later"):
        period = report[key]
        if period is None:
            print("No qualifying cap. Later purchases were not evaluated.")
            return
        dates = period["period"]
        print(f"{key.capitalize()} UTC [{dates['from_inclusive'] or 'unbounded'}, "
              f"{dates['before_exclusive'] or 'unbounded'}) | {period['purchases']} purchases "
              f"on {period['utc_days']} active day(s) | excluded {json.dumps(period['excluded'])}")
        for case in period["comparisons"]:
            review, essential = case["review"], case["essential"]
            print(f"  Daily {case['daily_xlm']} XLM | reviews observed {review['observed']} "
                  f"vs modeled {review['modeled']} | essential held {essential['held']}/{essential['total']} "
                  f"| {case['result']}")
        if key == "earlier" and report["selected_daily_xlm"] is not None:
            print(f"Fixed daily cap {report['selected_daily_xlm']} XLM | per payment {period['per_tx_xlm']} XLM")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, help="UTF-8 purchases or console audit export")
    parser.add_argument("--agent", default="agent-research")
    parser.add_argument("--per-tx", default="5", help="XLM per purchase")
    parser.add_argument("--daily", nargs="+", default=["8", "10"], help="daily XLM caps")
    parser.add_argument("--from-date", metavar="YYYY-MM-DD", help="first UTC date to include")
    parser.add_argument("--before-date", metavar="YYYY-MM-DD", help="first UTC date to exclude")
    parser.add_argument("--json", action="store_true")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--pilot-summary", action="store_true",
                        help="aggregate JSON for one daily cap and a CSV with manual_review and essential labels")
    output.add_argument("--details", action="store_true", help="list held records with remaining daily budget")
    output.add_argument("--validate-from", metavar="YYYY-MM-DD",
                        help="select a daily cap on earlier labeled purchases and test it from this UTC date")
    args = parser.parse_args()
    if args.validate_from is not None and not args.csv:
        parser.error("--validate-from requires --csv")
    if args.pilot_summary and (not args.csv or len(args.daily) != 1):
        parser.error("--pilot-summary requires --csv and exactly one --daily cap")

    def run(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
        return compare(rows, args.agent, args.per_tx, args.daily, details=args.details,
                       from_date=args.from_date, before_date=args.before_date)

    try:
        if args.csv:
            with args.csv.open(encoding="utf-8-sig", newline="") as stream:
                reader = csv.DictReader(stream, strict=True)
                fields = reader.fieldnames or []
                if len(fields) != len(set(fields)) or not {"created_at", "agent_id", "amount_xlm"} <= set(fields):
                    raise ValueError("Expected unique columns including created_at, agent_id and amount_xlm")
                if args.pilot_summary and not {"manual_review", "essential"} <= set(fields):
                    parser.error("--pilot-summary requires manual_review and essential columns")
                if args.validate_from is not None:
                    trial = validate_caps(_csv_records(reader), args.agent, args.per_tx, args.daily,
                                          split=args.validate_from, from_date=args.from_date,
                                          before_date=args.before_date)
                    if args.json:
                        print(json.dumps(trial, indent=2))
                    else:
                        _print_trial(trial)
                    return
                report = run(_csv_records(reader))
            report["source"] = "local CSV"
        else:
            audit = list_audit_receipts(limit=None)
            report = run(audit["receipts"])
            report["source"] = audit["source"]
    except (ValueError, csv.Error, OSError) as exc:
        parser.error(str(exc))
    if args.pilot_summary:
        print(json.dumps(pilot_summary(report), indent=2))
        return
    if args.json:
        print(json.dumps(report, indent=2))
        return
    print(report["assumptions"])
    print(f"{report['source']} | {args.agent} | {report['purchases']} purchases on {report['utc_days']} active UTC day(s)")
    period = report["period"]
    if args.from_date or args.before_date:
        print(f"UTC window [{args.from_date or 'unbounded'}, {args.before_date or 'unbounded'})")
    print(f"First purchase date {period['first_purchase_utc']} | last {period['last_purchase_utc']} (UTC)")
    print(f"Input rows {report['input_rows']} | excluded {json.dumps(report['excluded'])}")
    print(f"Total {report['total_xlm']} XLM | largest purchase {report['largest_purchase_xlm']} XLM | "
          f"peak day {report['peak_day_xlm']} XLM | per payment {report['per_tx_xlm']} XLM")
    print(f"Minimum daily cap covering purchases within the per-payment limit: "
          f"{report['daily_coverage_floor_xlm']} XLM (observed days only)")
    for case in report["comparisons"]:
        print(f"Daily {case['daily_xlm']} XLM | approved {case['approved']} ({case['approved_xlm']} XLM) | held {case['held']} "
              f"({case['held_xlm']} XLM) | {json.dumps(case['reasons'])}")
        if review := case.get("review"):
            print(f"  Reviews observed {review['observed']} | modeled {review['modeled']} (one per hold) "
                  f"| removed {review['no_longer_reviewed']} | added {review['new_reviews']} "
                  f"| net reduction {review['net_fewer']:+d}")
            rates = case["rates"]
            print(f"  Reviews per 100 purchases | observed {rates['observed_reviews_per_100']:.2f} "
                  f"| modeled {rates['modeled_reviews_per_100']:.2f}")
        if essential := case.get("essential"):
            print(f"  Essential purchases held {essential['held']}/{essential['total']}"
                  + (f" | records {essential['held_records']}" if args.details else ""))
            pct = case["rates"]["essential_held_pct"]
            print("  Essential hold rate unavailable (no essential purchases)" if pct is None
                  else f"  Essential hold rate {pct:.2f}%")
            if shifts := case.get("essential_review"):
                print(f"  Essential reviews | observed {shifts['observed']} | added {shifts['new_reviews']} "
                      f"| removed {shifts['no_longer_reviewed']}")
                if args.details and (shifts["new_reviews"] or shifts["no_longer_reviewed"]):
                    print(f"  Essential review records | added {shifts['added_records']} "
                          f"| removed {shifts['removed_records']}")
        if change := case.get("change"):
            print(f"  Compared with {change['from_daily_xlm']} XLM | newly approved {change['newly_approved']} "
                  f"| newly held {change['newly_held']}")
            if args.details and (change["newly_approved"] or change["newly_held"]):
                print(f"  Newly approved records {change['newly_approved_records']} "
                      f"| newly held records {change['newly_held_records']}")
        for hold in case.get("holds", []):
            instant = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=hold["created_at"])
            print(f"  Record {hold['record']} | {instant.isoformat()} (Unix {hold['created_at']}) | {hold['amount_xlm']} XLM | "
                  f"{hold['remaining_xlm']} XLM remaining | {hold['reason']}")


if __name__ == "__main__":
    main()
