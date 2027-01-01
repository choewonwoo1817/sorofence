"""Export recorded x402 receipts and cross-check settlement evidence locally.

A settled HTTP response and a verified record are separate facts. The latter
requires a consistent transaction, receipt, settlement and set of merchant
checks. These are historical records. Exporting them never calls an RPC.

Exports: JSON (the full structured rows) and CSV (one row per receipt, UTF-8).
"""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from sorofence_core.policy import DAY_SECONDS, I128_MAX
from x402_demo.protocol import NETWORK, XLM_SAC
from x402_demo.validation import TX_HASH_PATTERN, ValidationError, amount_to_units

from .evidence import EXPLORER_BASE, load_rehearsal_evidence, load_x402_session_evidence
from .policy_diff import format_xlm

CSV_COLUMNS: tuple[str, ...] = (
    "tx_hash",
    "ledger",
    "created_at",
    "outcome",
    "http_status",
    "verified",
    "resource_id",
    "agent_id",
    "merchant_id",
    "merchant",
    "payer",
    "amount_stroops",
    "amount_xlm",
    "nonce",
    "reason",
    "checks_passed",
    "checks_total",
    "replays_blocked",
    "contract_id",
    "explorer_url",
)

SETTLEMENT_CHECKS = {"requirement_echo", "tx_status", "policy_event", "merchant", "amount", "asset", "agent", "outcome"}
ALLOWED_STATUS = ("all", "settled", "denied", "verified")


def load_audit_source(root: Path | None = None) -> tuple[str, dict[str, Any]] | None:
    for name, load in (("x402-session", load_x402_session_evidence), ("rehearsal", load_rehearsal_evidence)):
        doc = load(root)
        scenarios = _object(_object(doc).get("x402")).get("scenarios")
        if isinstance(scenarios, list) and scenarios and all(isinstance(row, dict) for row in scenarios):
            return name, doc
    return None


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _positive_int(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def _display_matches(record: dict[str, Any], amount: str) -> bool:
    if "amount_xlm" not in record:
        return True
    try:
        return str(amount_to_units(record["amount_xlm"])) == amount
    except ValidationError:
        return False


def _transactions(evidence: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """A hash must identify exactly one recorded transaction."""
    index: dict[str, dict[str, Any]] = {}
    transactions = evidence.get("transactions")
    if isinstance(transactions, list):
        for tx in transactions:
            key = _object(tx).get("hash")
            if isinstance(key, str) and TX_HASH_PATTERN.fullmatch(key):
                index[key] = tx if key not in index else {}
    return index


def _scenario_row(
    scenario: dict[str, Any], *, evidence: dict[str, Any], transactions: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    checks = scenario.get("checks")
    checks = checks if isinstance(checks, list) else []
    checks_total = len(checks)
    checks_passed = sum(1 for check in checks if _object(check).get("ok") is True)
    http_status = _positive_int(scenario.get("http_status")) or 0
    outcome = {200: "settled", 403: "denied"}.get(http_status, "unknown")
    receipt = _object(scenario.get("receipt"))
    settlement = _object(scenario.get("settlement"))
    contract_id = evidence.get("contract_id")
    accounts = _object(evidence.get("accounts"))
    tx_hash = scenario.get("tx_hash")
    tx = transactions.get(tx_hash, {}) if isinstance(tx_hash, str) else {}
    ledger = _positive_int(scenario.get("ledger"))
    created_at = _positive_int(receipt.get("created_at"))
    amount = str(scenario.get("amount", ""))
    valid_amount = 0 < len(amount) <= 39 and amount.isascii() and amount.isdigit() and 0 < int(amount) <= I128_MAX
    amount_xlm = format_xlm(amount) if valid_amount else ""
    agent = scenario.get("agent_id")
    merchant = scenario.get("merchant_id")
    resource = scenario.get("resource_id") or scenario.get("id")
    # Check independent parts of the record before counting it as a purchase.
    check_ids = {_object(check).get("id") for check in checks if isinstance(_object(check).get("id"), str)}
    merchant_checks = (
        http_status == 200
        and scenario.get("code") == "settled"
        and checks_passed == checks_total == len(check_ids)
        and SETTLEMENT_CHECKS <= check_ids
        and receipt.get("approved") is True
        and receipt.get("policy_event") == "SpendApproved"
        and settlement.get("success") is True
        and bool(scenario.get("nonce"))
        and scenario["nonce"] == receipt.get("nonce")
    )
    transaction_matches = (
        tx.get("kind") == "spend"
        and tx.get("status") == "SUCCESS"
        and tx.get("approved") is True
        and tx.get("reason") == "None"
        and tx_hash == receipt.get("transaction") == settlement.get("transaction")
        and ledger is not None
        and ledger == _positive_int(receipt.get("ledger")) == _positive_int(tx.get("ledger"))
        and created_at is not None
        and created_at // DAY_SECONDS == tx.get("day")
        and bool(resource)
        and resource == tx.get("scenario_id")
    )
    price_matches = (
        valid_amount
        and amount == str(receipt.get("amount")) == str(tx.get("amount"))
        and all(_display_matches(record, amount) for record in (tx, receipt, scenario))
        and receipt.get("asset") == _object(evidence.get("contract")).get("token") == XLM_SAC
        and receipt.get("network") == settlement.get("network") == NETWORK
    )
    parties_match = (
        bool(contract_id)
        and contract_id == receipt.get("contract_id")
        and isinstance(agent, str)
        and agent == tx.get("agent_id")
        and bool(receipt.get("payer"))
        and receipt["payer"] == settlement.get("payer") == accounts.get(agent.replace("-", "_"))
        and isinstance(merchant, str)
        and merchant == receipt.get("merchant_id") == tx.get("merchant_id")
        and bool(receipt.get("merchant"))
        and receipt["merchant"] == accounts.get(merchant.replace("-", "_"))
    )
    verified = merchant_checks and transaction_matches and price_matches and parties_match
    explorer_base = evidence.get("explorer_base") or EXPLORER_BASE
    explorer_url = f"{explorer_base}/tx/{tx_hash}" if tx_hash else None
    replay = scenario.get("replay")
    replay = replay if isinstance(replay, list) else []
    return {
        "tx_hash": tx_hash,
        "ledger": ledger,
        "created_at": created_at,
        "outcome": outcome,
        "http_status": http_status,
        "verified": verified,
        "resource_id": resource,
        "path": scenario.get("path"),
        "agent_id": scenario.get("agent_id"),
        "merchant_id": scenario.get("merchant_id"),
        "merchant": receipt.get("merchant"),
        "payer": receipt.get("payer"),
        "amount": amount,
        "amount_stroops": amount,
        "amount_xlm": amount_xlm,
        "nonce": scenario.get("nonce") or receipt.get("nonce"),
        "reason": scenario.get("reason") or receipt.get("reason"),
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "replays_blocked": sum(1 for entry in replay if _object(entry).get("ok") is True and entry.get("http_status") == 402),
        "contract_id": contract_id,
        "explorer_url": explorer_url,
        "policy_event": receipt.get("policy_event") or "",
    }


def list_audit_receipts(
    *, status: str = "all", limit: int | None = 100, offset: int = 0, root: Path | None = None
) -> dict[str, Any]:
    """Return the exportable receipt list from the recorded x402 session."""
    status_key = str(status or "all").lower()
    if status_key not in ALLOWED_STATUS:
        status_key = "all"
    source = load_audit_source(root)
    if source is None:
        return {
            "available": False,
            "source": None,
            "contract_id": None,
            "generated_at": None,
            "counts": {"total": 0, "settled": 0, "denied": 0, "verified": 0},
            "matched": 0,
            "offset": 0,
            "receipts": [],
            "csv_columns": list(CSV_COLUMNS),
        }
    source_name, evidence = source
    contract_id = evidence.get("contract_id")
    transactions = _transactions(evidence)
    scenarios = (evidence.get("x402") or {}).get("scenarios") or []
    rows = [_scenario_row(scenario, evidence=evidence, transactions=transactions) for scenario in scenarios]
    rows.sort(key=lambda row: (int(row.get("ledger") or 0), int(row.get("created_at") or 0)))
    # Preserve each scenario in the export, but count one purchase per transaction.
    credited: set[str] = set()
    for row in rows:
        if row["verified"]:
            row["verified"] = row["tx_hash"] not in credited
            credited.add(row["tx_hash"])
    counts = {
        "total": len(rows),
        "settled": sum(1 for row in rows if row["outcome"] == "settled"),
        "denied": sum(1 for row in rows if row["outcome"] == "denied"),
        "verified": sum(1 for row in rows if row["verified"]),
    }
    if status_key == "verified":
        rows = [row for row in rows if row["verified"]]
    elif status_key != "all":
        rows = [row for row in rows if row["outcome"] == status_key]
    # Internal exports pass None. Interactive API requests remain bounded.
    start = max(0, int(offset))
    end = None if limit is None else start + max(1, min(int(limit), 500))
    return {
        "available": True,
        "source": source_name,
        "contract_id": contract_id,
        "generated_at": evidence.get("generated_at"),
        "counts": counts,
        "matched": len(rows),
        "offset": start,
        "receipts": rows[start:end],
        "csv_columns": list(CSV_COLUMNS),
    }


def receipts_to_csv(receipts: list[dict[str, Any]]) -> str:
    """Serialise receipt rows to CSV, one header line followed by one line per receipt."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(CSV_COLUMNS), extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for row in receipts:
        writer.writerow({column: row.get(column) if row.get(column) is not None else "" for column in CSV_COLUMNS})
    return buffer.getvalue()
