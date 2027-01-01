"""Compare owner, rehearsal or x402 spending decisions with Stellar Testnet events."""

from __future__ import annotations

import argparse
import json
from contextlib import closing
from typing import Any

import httpx

from sorofence_core.policy import DAY_SECONDS
from x402_demo.rpc import RpcError, SorobanRpcClient

from .evidence import REHEARSAL_EVIDENCE_PATH, SESSION_EVIDENCE_PATH, SUBMISSION_EVIDENCE_PATH
from .policy_diff import format_xlm


def _check_session_row(row: dict, tx: dict, event: dict) -> None:
    """Join the HTTP result to its actual ledger event, including the exact close time."""
    receipt = row["receipt"]
    if not isinstance(receipt, dict):
        raise ValueError(f"Expected an x402 receipt for {tx['scenario_id']}")
    approved = tx["approved"]
    reason = None if approved else tx["reason"]
    amount = str(event["data"]["amount"])
    expected = {
        "resource_id": tx["scenario_id"], "agent_id": tx["agent_id"], "merchant_id": tx["merchant_id"],
        "amount": amount, "amount_xlm": format_xlm(amount), "ledger": event["ledger"],
        "http_status": 200 if approved else 403, "code": "settled" if approved else "policy_denied",
        "reason": reason,
    }
    fields = {
        "transaction": event["tx_hash"], "contract_id": event["contract_id"], "ledger": event["ledger"],
        "created_at": event["ledger_close_at"], "payer": event["agent"], "merchant": event["merchant"],
        "policy_event": event["name"], "amount": amount, "amount_xlm": format_xlm(amount), "reason": reason,
    }
    if approved:
        for key in ("spent_today", "daily_remaining"):
            fields[key] = str(event["data"][key])
    errors = [key for key, value in expected.items() if row.get(key) != value]
    errors.extend(f"receipt.{key}" for key, value in fields.items() if receipt.get(key) != value)
    if receipt.get("approved") is not approved:
        errors.append("receipt.approved")
    if errors:
        raise ValueError(f"x402 {tx['scenario_id']} differs in {', '.join(errors)}")


def compare_spends(
    evidence: dict[str, Any], rpc: SorobanRpcClient, *, x402: bool = False, rehearsal: bool = False,
    history_start: int = 0,
) -> dict[str, Any]:
    """Require one matching decision per submitted spend in the recorded ledger interval."""
    if x402 and rehearsal:
        raise ValueError("Select only one vault")
    kind = "x402-session" if x402 else "rehearsal" if rehearsal else "submission"
    if evidence["status"] != "DEPLOYED" or evidence["kind"] != kind or evidence["network"] != "testnet":
        raise ValueError(f"Expected a deployed {kind} on Testnet")
    contract = evidence["contract_id"]
    accounts = evidence["accounts"]
    spends = [t for t in evidence["transactions"] if t["kind"] == "spend"]
    if not spends or len({t["hash"] for t in spends}) != len(spends):
        raise ValueError("Expected distinct transaction hashes for the recorded spends")
    scenarios = {}
    if x402:
        rows = evidence["x402"]["scenarios"]
        scenarios = {row["tx_hash"]: row for row in rows}
        if len(rows) != len(spends) or set(scenarios) != {tx["hash"] for tx in spends}:
            raise ValueError("Expected one x402 scenario per recorded spend")
    start = min(t["ledger"] for t in spends)
    end = max(t["ledger"] for t in spends)
    if start < history_start:
        from .history import horizon_spends

        events = horizon_spends(evidence, spends)
    else:
        events = rpc.get_contract_events(
            contract, start_ledger=start, end_ledger=end + 1, spend_only=True, limit=len(spends) + 1,
        )
    if len(events) != len(spends):
        raise ValueError(f"Expected {len(spends)} spend events, received {len(events)} in ledgers {start}-{end}")
    by_hash = {e["tx_hash"]: e for e in events}
    receipts = []
    for tx in spends:
        event = by_hash.get(tx["hash"])
        if event is None:
            raise ValueError(f"Missing event for transaction {tx['hash']}")
        if type(tx["approved"]) is not bool:
            raise ValueError("Expected a boolean approval decision")
        expected = {
            "contract_id": contract,
            "ledger": tx["ledger"],
            "agent": accounts[tx["agent_id"].replace("-", "_")],
            "merchant": accounts[tx["merchant_id"].replace("-", "_")],
            "name": "SpendApproved" if tx["approved"] else "SpendDenied",
        }
        payload = {"amount": int(tx["amount"])}
        if tx["approved"]:
            payload.update(spent_today=int(tx["spent_today"]), daily_remaining=int(tx["daily_remaining"]))
        else:
            payload["reason"] = tx["reason"]
        mismatches = [key for key, value in expected.items() if event.get(key) != value]
        mismatches.extend(key for key, value in payload.items() if event["data"].get(key) != value)
        if tx["approved"] and tx["reason"] != "None":
            mismatches.append("reason")
        if event["ledger_close_at"] // DAY_SECONDS != tx["day"]:
            mismatches.append("day")
        if mismatches:
            raise ValueError(f"Transaction {tx['hash']} differs in {', '.join(mismatches)}")
        if x402:
            _check_session_row(scenarios[tx["hash"]], tx, event)
        receipts.append({
            **({"resource_id": tx["scenario_id"]} if x402 else {}),
            "hash": tx["hash"], "ledger": tx["ledger"], "timestamp": event["ledger_close_at"],
            "amount_stroops": str(payload["amount"]), "decision": event["name"], "reason": tx["reason"],
        })
    approved = sum(t["approved"] for t in spends)
    report = {"contract_id": contract, "matched": len(spends), "approved": approved,
              "denied": len(spends) - approved, "receipts": receipts}
    if x402:
        paid = sum(int(row["amount_stroops"]) for row in receipts if row["decision"] == "SpendApproved")
        report["approved_xlm"] = format_xlm(paid)
    if rehearsal:
        report["kind"] = "rehearsal"
    report["source"] = "Horizon result XDR" if start < history_start else "RPC getEvents"
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="include each matched event and its UTC Unix timestamp")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--rehearsal", action="store_true", help="compare the separate deployment rehearsal")
    source.add_argument("--x402", action="store_true", help="compare the separate x402 session and its HTTP receipts")
    args = parser.parse_args()
    try:
        path = SESSION_EVIDENCE_PATH if args.x402 else SUBMISSION_EVIDENCE_PATH
        if args.rehearsal:
            path = REHEARSAL_EVIDENCE_PATH
        evidence = json.loads(path.read_text(encoding="utf-8"))
        with closing(SorobanRpcClient()) as rpc:
            report = compare_spends(evidence, rpc, x402=args.x402, rehearsal=args.rehearsal,
                                    history_start=rpc.history_start())
    except (OSError, RpcError, ValueError, KeyError, TypeError, httpx.HTTPError) as exc:
        parser.exit(1, f"Could not verify spend events: {exc}\n")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if args.rehearsal:
            print(f"Deployment rehearsal · {report['contract_id']}")
        if args.x402:
            print(f"x402 session · {report['approved_xlm']} XLM approved")
        print(f"{report['source']} · {report['matched']} Testnet spend events matched "
              f"({report['approved']} approved, {report['denied']} denied)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
