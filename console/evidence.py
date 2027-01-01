"""Loading testnet deployment evidence for the console.

The owner submission, x402 session and rehearsal are separate deployments.
An optional recorded getEvents report supplies ledger close times for the
matching owner receipts without altering the original deployment evidence.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sorofence_core.policy import I128_MAX
from sorofence_core.resources import DATA_ROOT
from x402_demo.catalog import AGENT_ROLE_BY_ID, MERCHANT_ROLE_BY_ID
from x402_demo.validation import is_valid_account_id, is_valid_contract_id

from .policy_diff import format_xlm

logger = logging.getLogger(__name__)

ROOT = DATA_ROOT
SUBMISSION_EVIDENCE_PATH = ROOT / "deploy" / "testnet-evidence.json"
REHEARSAL_EVIDENCE_PATH = ROOT / "deploy" / "rehearsal-evidence.json"
SESSION_EVIDENCE_PATH = ROOT / "deploy" / "x402-session-evidence.json"

EXPLORER_BASE = "https://stellar.expert/explorer/testnet"

DEPLOYMENT_DEFS = (
    ("submission", "submission", SUBMISSION_EVIDENCE_PATH, "Submission deployment (owner wallet)", "제출용 배포 (소유자 지갑)"),
    ("x402-session", "x402-session", SESSION_EVIDENCE_PATH, "x402 session deployment (ephemeral keys)", "x402 세션 배포 (임시 키)"),
    ("rehearsal", "rehearsal", REHEARSAL_EVIDENCE_PATH, "Rehearsal deployment (ephemeral keys)", "리허설 배포 (임시 키)"),
)

PENDING_EVIDENCE: dict[str, Any] = {
    "schema": "orbitguard.testnet-evidence.v1",
    "kind": "submission",
    "status": "PENDING_USER_DEPLOY",
    "network": "testnet",
    "contract_id": None,
    "generated_at": None,
    "transactions": [],
    "snapshot": None,
    "parity": None,
    "verification": None,
}


def load_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else None
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        logger.warning("could not load evidence file %s: %s", path.name, type(exc).__name__)
        return None


def _recorded_audit_matches(policy: dict[str, Any]) -> bool:
    """Match the saved transactions and independently recompute their audit head."""
    from sorofence_core.capability import verify_audit_chain

    entries = policy.get("audit_chain_entries")
    verification = policy.get("audit_chain_verification")
    if not isinstance(entries, list) or not entries or not isinstance(verification, dict):
        return False
    head = policy.get("audit_head_hex")
    if not isinstance(head, str) or not re.fullmatch("[0-9a-f]{64}", head):
        return False
    if verification.get("ok") is not True or verification.get("computed_head") != head:
        return False
    if policy.get("audit_head_seq") != len(entries) or verification.get("verified_entries") != len(entries):
        return False
    receipts = {row["tx_hash"]: row["ledger"] for row in policy["steps"]}
    for seq, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or entry.get("seq") != seq:
            return False
        tx = entry.get("tx_hash")
        if not isinstance(tx, str) or tx not in receipts or receipts.pop(tx) != entry.get("ledger"):
            return False
        if not isinstance(entry.get("reason"), str) or event_units(entry.get("amount")) is None:
            return False
        if not isinstance(entry.get("new_head"), str) or not re.fullmatch("[0-9a-f]{64}", entry["new_head"]):
            return False
        if seq > 1 and entry.get("prev_head") != entries[seq - 2]["new_head"]:
            return False
    return verify_audit_chain(entries, expected_head=head, expected_seq=len(entries))["ok"]


_TRIAL_SCHEMAS = {
    "capability-onchain-benchmark": "sorofence.v6-onchain-benchmark.v1",
    "canary-onchain-proof": "sorofence.v7-onchain-proof.v1",
    "passkey-onchain-proof": "sorofence.v8-onchain-proof.v1",
}


def historical_trial(name: str) -> dict[str, Any]:
    """Check the recorded transaction inventory locally, without RPC."""
    from .verification import LIVE_RECORDS

    sections = {key: count for stem, key, count, _ in LIVE_RECORDS if stem == name}
    unavailable = {"available": False, "detail": f"Restore deploy/{name}.json from the submitted release."}
    doc = load_json(ROOT / "deploy" / f"{name}.json")
    if not sections or not doc or doc.get("network") != "testnet":
        return unavailable
    if name == "capability-onchain-benchmark" and doc.get("status") != "VERIFIED":
        return unavailable
    if name == "private-budget-onchain-proof":
        if doc.get("release") != "v9-zk-budget" or doc.get("status") != "VERIFIED":
            return unavailable
    else:
        summary = doc.get("summary")
        if name not in _TRIAL_SCHEMAS or doc.get("schema") != _TRIAL_SCHEMAS[name] or not isinstance(summary, dict):
            return unavailable
        if summary.get("all_success") is not True or summary.get("total_txs") != sum(sections.values()):
            return unavailable
        if any(summary.get(f"{key}_txs") != count for key, count in sections.items() if key):
            return unavailable

    seen = set()
    contracts = set()
    for key, count in sections.items():
        block = doc.get(key) if key else doc
        if not isinstance(block, dict):
            return unavailable
        contract = block.get("contract") if name == "private-budget-onchain-proof" else block
        cid = contract.get("contract_id") if isinstance(contract, dict) else None
        if not is_valid_contract_id(cid) or cid in contracts:
            return unavailable
        if contract.get("explorer_url") != f"{EXPLORER_BASE}/contract/{cid}":
            return unavailable
        if name == "private-budget-onchain-proof":
            size = contract.get("wasm_bytes")
        else:
            wasm = block.get("wasm")
            size = wasm.get("size") if isinstance(wasm, dict) else None
        if type(size) is not int or size <= 0:
            return unavailable
        contracts.add(cid)
        steps = block.get("steps")
        if not isinstance(steps, list) or len(steps) != count:
            return unavailable
        previous = 0
        for step in steps:
            if not isinstance(step, dict) or step.get("status") != "SUCCESS":
                return unavailable
            if not all(isinstance(step.get(k), str) and step[k] for k in ("id", "label", "method", "outcome")):
                return unavailable
            tx, ledger = step.get("tx_hash"), step.get("ledger")
            if not isinstance(tx, str) or not re.fullmatch("[0-9a-f]{64}", tx) or tx in seen:
                return unavailable
            if step.get("explorer_url") != f"{EXPLORER_BASE}/tx/{tx}":
                return unavailable
            if type(ledger) is not int or ledger <= 0 or ledger < previous:
                return unavailable
            for metric in ("fee_charged_stroops", "cpu_insns"):
                if metric not in step or (step[metric] is not None and type(step[metric]) is not int):
                    return unavailable
            previous = ledger
            seen.add(tx)
        if key == "policy_v8" and not _recorded_audit_matches(block):
            return unavailable
    return {**doc, "available": True}


def _registry_document(root: Path, single_report: bool) -> dict[str, Any] | None:
    filename = "registry-immune-onchain-proof.json" if single_report else "registry-quorum-onchain-proof.json"
    return load_json(root / "deploy" / filename)


def registry_recording(root: Path, *, single_report: bool) -> dict[str, Any] | None:
    """Read the timeline and its optional merchant from the same recording."""
    doc = _registry_document(root, single_report)
    timeline = _timeline(doc, single_report)
    if not timeline or not doc or not is_valid_contract_id(timeline["registry_id"]):
        return None
    actors = doc.get("actors")
    merchant = actors.get("attacker_merchant") if single_report and isinstance(actors, dict) else None
    return {**timeline, "reported_target": merchant if is_valid_account_id(merchant) else None}


def quorum_timeline(*, single_report: bool = False) -> dict[str, Any] | None:
    """Return the recorded sequence only when every receipt fits the selected demo."""
    return _timeline(_registry_document(ROOT, single_report), single_report)


# The two trials use different registries. Org C is a smart account in the
# first trial and a ZK subscriber in the second. Do not infer roles by index.
_SINGLE = (
    ("org_a_sentinel_policy", "spend_with_capability", "DENIED:CanaryTriggered + IMMUNITY_BROADCAST"),
    ("org_b_zk_budget", "spend_with_zk_proof", "DENIED:ImmuneBlocked"),
    ("org_d_policy", "spend", "DENIED:ImmuneBlocked"),
    ("immune_registry", "clear_threat", "THREAT_CLEARED"),
    ("org_d_policy", "spend", "APPROVED"),
)
_TWO = (
    ("org_a_sentinel", "spend_with_capability", "REPORTED_1_OF_2 (NOT_BLOCKED)"),
    ("org_a_sentinel", "spend_with_capability", "DEDUPED_STILL_1_OF_2 (ANTI_GRIEFING)"),
    ("org_b_sentinel", "spend_with_capability", "QUORUM_2_OF_2_REACHED (IMMUNITY_ACTIVE)"),
    ("org_c_zk_subscriber", "spend_with_zk_proof", "DENIED:ImmuneBlocked"),
)


def _timeline(doc: dict[str, Any] | None, single_report: bool) -> dict[str, Any] | None:
    expected_steps = _SINGLE if single_report else _TWO
    if not isinstance(doc, dict) or doc.get("network") != "testnet":
        return None
    if not single_report and doc.get("quorum") != 2:
        return None
    if doc.get("status") != "VERIFIED" or not isinstance(doc.get("generated_at"), str):
        return None
    try:
        recorded = datetime.fromisoformat(doc["generated_at"].replace("Z", "+00:00"))
    except ValueError:
        return None
    if recorded.tzinfo is None:
        return None
    contracts = doc.get("contracts")
    if not isinstance(contracts, dict):
        return None
    roles = {"immune_registry", *(role for role, _, _ in expected_steps)}
    ids = {}
    for role in roles:
        contract = contracts.get(role)
        cid = contract.get("contract_id") if isinstance(contract, dict) else None
        if not is_valid_contract_id(cid):
            return None
        ids[role] = cid
    if len(set(ids.values())) != len(ids):
        return None
    steps = doc.get("steps")
    if not isinstance(steps, list) or len(steps) != len(expected_steps):
        return None
    timeline = []
    for step, (role, method, expected) in zip(steps, expected_steps, strict=True):
        if not isinstance(step, dict) or step.get("status") != "SUCCESS":
            return None
        if step.get("contract_id") != ids[role] or step.get("method") != method:
            return None
        tx = step.get("tx_hash")
        if not isinstance(tx, str) or not re.fullmatch("[0-9a-f]{64}", tx):
            return None
        if step.get("outcome") != expected or type(step.get("ledger")) is not int:
            return None
        if step["ledger"] <= 0 or (timeline and step["ledger"] < timeline[-1]["ledger"]):
            return None
        timeline.append({"tx_hash": tx, "ledger": step["ledger"], "outcome": step["outcome"]})
    if len({step["tx_hash"] for step in timeline}) != len(timeline):
        return None
    return {
        "recorded_at": recorded.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "registry_id": ids["immune_registry"],
        "quorum": 1 if single_report else 2,
        "steps": timeline,
    }


def immune_trial() -> dict[str, Any]:
    """Separate submitted transactions from the authorization simulation."""
    doc = _registry_document(ROOT, True)
    timeline = _timeline(doc, True)
    if not doc or not timeline:
        return {"available": False, "detail": "Missing or inconsistent recorded testnet trial"}
    steps = doc["steps"]
    if any(not isinstance(step.get(key), str) or not step[key].strip() for step in steps for key in ("id", "org")):
        return {"available": False, "detail": "Missing trial step identifier or organization"}
    assertions = doc.get("cross_contract_assertions")
    rejection = assertions.get("org_c_smart_account_rejected") if isinstance(assertions, dict) else None
    observed = rejection.get("error") if isinstance(rejection, dict) else None
    return {
        **doc,
        "available": True,
        "headline": "Recorded single-report trial on Stellar Testnet",
        "steps": [
            {**step, "label": label, "explorer_url": f"{EXPLORER_BASE}/tx/{step['tx_hash']}"}
            for step, label in zip(steps, (
                "A reports to the registry", "B denies payment", "D denies payment",
                "Registry clears the report", "D approves payment",
            ), strict=True)
        ],
        "authorization_simulation": {"observed_error": observed} if isinstance(observed, str) and observed else None,
        "instruction_source": "transaction_envelope",
    }


def recorded_report(path: Path, *, testnet: bool) -> dict[str, Any]:
    """Keep a missing or incomplete recording isolated from the other panel."""
    unavailable = {"available": False, "detail": "Recorded report unavailable"}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return unavailable
    if not isinstance(data, dict):
        return unavailable
    rows, summary = data.get("scenarios"), data.get("summary")
    if not isinstance(rows, list) or not rows or not isinstance(summary, dict):
        return unavailable
    counts = dict.fromkeys(("blocked", "bypassed") if testnet else ("blocked", "partial", "bypassed"), 0)
    if not testnet and "record_verified" in summary:
        counts["record_verified"] = 0
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            return unavailable
        ident, outcome = row.get("id"), row.get("outcome")
        if not isinstance(ident, str) or not ident or ident in seen:
            return unavailable
        if not isinstance(outcome, str) or outcome not in counts:
            return unavailable
        seen.add(ident)
        counts[outcome] += 1
        if not testnet:
            limits = row.get("residual_limits")
            if not isinstance(limits, list) or not all(isinstance(x, str) for x in limits):
                return unavailable
    for key, value in {**counts, "total": len(rows)}.items():
        if type(summary.get(key)) is not int or summary[key] != value:
            return unavailable
    if testnet:
        if not isinstance(summary.get("sqlite_wal_mode"), str):
            return unavailable
        if any(type(summary.get(key)) is not bool for key in (
            "normal_settlement_approved", "sqlite_replay_survived_restart",
        )):
            return unavailable
        try:
            for url in [data.get("contract_explorer_url"), *(row.get("explorer_url") for row in rows)]:
                if url is None:
                    continue
                if not isinstance(url, str):
                    return unavailable
                parsed = urlsplit(url)
                if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                    return unavailable
        except ValueError:
            return unavailable
        steps = data.get("x402_replay", [])
        if not isinstance(steps, list) or not all(isinstance(x, dict) for x in steps):
            return unavailable
    else:
        data = report_for_display(data)
        data["summary"] = {**summary, "block_rate": counts["blocked"] / max(1, len(rows) - counts.get("record_verified", 0))}
    return {**data, "available": True, "source": f"redteam/results/{path.name}"}


def report_for_display(report: dict[str, Any]) -> dict[str, Any]:
    """Explain the recorded RT-28 result without changing its recorded verdict."""
    scenarios = report.get("scenarios")
    if not isinstance(scenarios, list):
        return report
    rows = []
    for row in scenarios:
        if not isinstance(row, dict) or row.get("id") != "RT-28" or row.get("outcome") not in ("blocked", "record_verified"):
            rows.append(row)
            continue
        trial = immune_trial()
        payload = row.get("payload")
        registry = payload.get("immune_registry") if isinstance(payload, dict) else None
        observed = "No matching recorded trial. " + str(row.get("observed", ""))
        if trial["available"] and registry == trial["contracts"]["immune_registry"]["contract_id"]:
            a, b, d, clear, resume = (step["ledger"] for step in trial["steps"])
            simulation = trial["authorization_simulation"] or {}
            error = simulation.get("observed_error", "no error recorded")
            observed = (
                f"A reported at L{a}. B denied at L{b}, D denied at L{d}. "
                f"Governance cleared at L{clear}, D approved at L{resume}. "
                f"Separate C simulation: {error}."
            )
        rows.append({
            **row,
            "title": "Registry report, payment decisions and recovery",
            "defense_layer": "SoroFenceImmuneRegistry and subscribing vaults",
            "expected": "B and D deny payment while the report is active. D resumes after clearance.",
            "observed": observed,
            "residual_limits": [
                *(row.get("residual_limits") or []),
                "The fixture verdict does not establish a specific contract error for C or measure CPU time.",
            ],
        })
    return {**report, "scenarios": rows}


def _deployment(path: Path, kind: str) -> dict[str, Any] | None:
    data = load_json(path)
    if not data or data.get("kind") != kind or data.get("network") != "testnet":
        return None
    if data.get("status") == "DEPLOYED":
        cid = data.get("contract_id")
        if not is_valid_contract_id(cid):
            return None
    return data


def load_submission_evidence(root: Path | None = None) -> dict[str, Any]:
    path = SUBMISSION_EVIDENCE_PATH
    data = _deployment(path if root is None else root / "deploy" / path.name, "submission")
    if not data or data.get("status") != "DEPLOYED":
        pending = {**PENDING_EVIDENCE, "transactions": []}
        pending["submitted_contract_id"] = (data or {}).get("contract_id")
        return pending
    return data


def load_rehearsal_evidence(root: Path | None = None) -> dict[str, Any] | None:
    path = REHEARSAL_EVIDENCE_PATH
    data = _deployment(path if root is None else root / "deploy" / path.name, "rehearsal")
    if not data or data.get("status") != "DEPLOYED":
        return None
    return data


def load_x402_session_evidence(root: Path | None = None) -> dict[str, Any] | None:
    path = SESSION_EVIDENCE_PATH
    data = _deployment(path if root is None else root / "deploy" / path.name, "x402-session")
    if not data or data.get("status") != "DEPLOYED":
        return None
    return data


def list_deployments() -> list[dict[str, Any]]:
    """Every deployment evidence file that exists, in display order."""
    items: list[dict[str, Any]] = []
    for dep_id, kind, path, label, label_ko in DEPLOYMENT_DEFS:
        data = _deployment(path, kind)
        if data is None:
            if dep_id == "submission":
                items.append(
                    {
                        "id": dep_id,
                        "kind": kind,
                        "status": "PENDING_USER_DEPLOY",
                        "contract_id": None,
                        "generated_at": None,
                        "label": label,
                        "label_ko": label_ko,
                    }
                )
            continue
        items.append(
            {
                "id": dep_id,
                "kind": kind,
                "status": data.get("status", "UNKNOWN"),
                "contract_id": data.get("contract_id"),
                "generated_at": data.get("generated_at"),
                "label": label,
                "label_ko": label_ko,
                "rpc_url": data.get("rpc_url"),
                "explorer_base": data.get("explorer_base", EXPLORER_BASE),
            }
        )
    return items


def default_live_contract(*, root: Path | None = None) -> str | None:
    """Contract the console reads live when no contract_id is supplied.

    Prefers the owner's submission deployment, then the x402 session
    deployment, then the rehearsal deployment.
    """
    submission = load_submission_evidence(root)
    if submission.get("status") == "DEPLOYED" and submission.get("contract_id"):
        return submission["contract_id"]
    for loader in (load_x402_session_evidence, load_rehearsal_evidence):
        data = loader(root)
        if data and data.get("contract_id"):
            return data["contract_id"]
    return None


def evidence_for_contract(contract_id: str | None, *, root: Path | None = None) -> dict[str, Any] | None:
    if not contract_id:
        return None
    for loader in (load_submission_evidence, load_x402_session_evidence, load_rehearsal_evidence):
        data = loader(root)
        if data and data.get("contract_id") == contract_id:
            return data
    return None


def _parity_summary(parity: dict[str, Any] | None) -> dict[str, Any] | None:
    if not parity:
        return None
    return {
        "total": parity.get("total"),
        "passed": parity.get("passed"),
        "failed": len(parity.get("failed") or []),
    }


def summarize_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    """Public-safe summary for the console API (no secrets ever live here)."""
    return {
        "status": evidence.get("status", "PENDING_USER_DEPLOY"),
        "contract_id": evidence.get("contract_id"),
        "generated_at": evidence.get("generated_at"),
        "network": evidence.get("network", "testnet"),
        "explorer_base": EXPLORER_BASE,
        "tx_count": len(evidence.get("transactions") or []),
        "parity": _parity_summary(evidence.get("parity")),
        "verification": evidence.get("verification"),
        "wasm": evidence.get("wasm"),
        "accounts": evidence.get("accounts"),
        "note": evidence.get("note") or evidence.get("notes"),
    }


def state_view_from_evidence(evidence: dict[str, Any]) -> dict[str, Any] | None:
    """The console state snapshot recorded by a deployed evidence file."""
    snapshot = evidence.get("snapshot")
    if not snapshot:
        return None
    return snapshot


def event_reason(approved: bool, reason: Any) -> str:
    if approved:
        return "None"
    return reason if isinstance(reason, str) and reason not in ("", "None") else "Unknown"


def event_units(value: Any) -> str | None:
    """Display recorded base units without truncating a float or inventing a zero."""
    if type(value) is int:
        return str(value) if 0 <= value <= I128_MAX else None
    if isinstance(value, str) and 0 < len(value) <= 39 and value.isascii() and value.isdigit():
        units = int(value)
        return str(units) if units <= I128_MAX else None
    return None


def _owner_close_times(evidence: dict[str, Any]) -> dict[str, int]:
    """Join only a complete matching report. Never infer times from ledger spacing."""
    if (evidence.get("kind"), evidence.get("status"), evidence.get("network")) != ("submission", "DEPLOYED", "testnet"):
        return {}
    doc = load_json(Path(__file__).with_name("owner-spend-events.json"))
    if not doc or not doc.get("contract_id") or doc["contract_id"] != evidence.get("contract_id"):
        return {}
    receipts = doc.get("receipts")
    spends = [t for t in evidence.get("transactions") or [] if isinstance(t, dict) and t.get("kind") == "spend"]
    if not isinstance(receipts, list) or len(receipts) != len(spends) or doc.get("matched") != len(spends):
        return {}
    times = {}
    for tx, event in zip(spends, receipts, strict=True):
        if not isinstance(event, dict) or type(tx.get("approved")) is not bool:
            return {}
        stamp = event.get("timestamp")
        key = tx.get("hash")
        if not isinstance(key, str) or key in times or type(stamp) is not int or stamp // 86400 != tx.get("day"):
            return {}
        if (event.get("hash") != key or event.get("ledger") != tx.get("ledger")
                or event.get("amount_stroops") != str(tx.get("amount")) or event.get("reason") != tx.get("reason")
                or event.get("decision") != ("SpendApproved" if tx.get("approved") else "SpendDenied")):
            return {}
        times[key] = stamp
    return times


def decisions_from_evidence(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert recorded testnet transactions into console decision records."""
    decisions: list[dict[str, Any]] = []
    times = _owner_close_times(evidence)
    accounts = evidence.get("accounts")
    if not isinstance(accounts, dict):
        accounts = {}
    spends = [
        tx for tx in evidence.get("transactions") or []
        if isinstance(tx, dict) and tx.get("kind") == "spend"
    ]
    # Preserve file order for ties or when an older export has no ledger numbers.
    if all(type(tx.get("ledger")) is int for tx in spends):
        spends.sort(key=lambda tx: tx["ledger"])
    for tx in spends:
        if type(tx.get("approved")) is not bool or tx.get("status", "SUCCESS") != "SUCCESS":
            logger.warning("Skipping an incomplete recorded spend at ledger %s", tx.get("ledger"))
            continue
        agent_id = str(tx.get("agent_id") or "")
        merchant_id = str(tx.get("merchant_id") or "")
        amount = event_units(tx.get("amount"))
        reason = event_reason(tx["approved"], tx.get("reason"))
        # These early returns precede the policy lookup. Their two zero
        # placeholders do not describe the agent's actual daily budget.
        budget_known = tx["approved"] or reason not in {"VaultPaused", "AgentNotRegistered"}
        decisions.append(
            {
                "seq": len(decisions) + 1,
                "ledger": tx.get("ledger"),
                "event": "SpendApproved" if tx.get("approved") else "SpendDenied",
                "amount_xlm": format_xlm(amount) if amount is not None else None,
                "agent": accounts.get(AGENT_ROLE_BY_ID.get(agent_id, agent_id)),
                "merchant": accounts.get(MERCHANT_ROLE_BY_ID.get(merchant_id, merchant_id)),
                "sim_tx": None,
                "tx_hash": tx.get("hash"),
                "explorer_url": f"{EXPLORER_BASE}/tx/{tx.get('hash')}" if tx.get("hash") else None,
                "timestamp": tx.get("timestamp", times.get(tx.get("hash"))),
                "day": tx.get("day"),
                "agent_id": tx.get("agent_id"),
                "agent_label": tx.get("agent_label", tx.get("agent_id", "agent")),
                "agent_label_ko": tx.get("agent_label_ko", tx.get("agent_label", tx.get("agent_id", "agent"))),
                "merchant_id": tx.get("merchant_id"),
                "merchant_label": tx.get("merchant_label", tx.get("merchant_id", "merchant")),
                "merchant_label_ko": tx.get("merchant_label_ko", tx.get("merchant_label", tx.get("merchant_id", "merchant"))),
                "amount": amount,
                "approved": tx["approved"],
                "reason": reason,
                "error": None,
                "spent_today": event_units(tx.get("spent_today")) if budget_known else None,
                "daily_remaining": event_units(tx.get("daily_remaining")) if budget_known else None,
                "note": tx.get("label", ""),
                "note_ko": tx.get("label_ko", tx.get("label", "")),
                "source": "testnet",
            }
        )
    return decisions
