"""Independent offline (and optional live) verification of SoroFence evidence.

Run ``python3 scripts/verify-submission.py`` to check the saved owner and
rehearsal records, policy cases, scenario results and evaluation summaries.
The optional ``--live`` check compares the historical inventory with Stellar
Testnet. It uses Horizon when recorded ledgers predate RPC retention.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from x402_demo.rpc import RpcError, SorobanRpcClient
from x402_demo.validation import is_valid_contract_id

ROOT = Path(__file__).resolve().parent.parent

SECRET_SEED_RE = re.compile(r"(?<![A-Z0-9])S[A-Z2-7]{55}(?![A-Z0-9])")
PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
TX_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
SECRET_KEY_NAMES = {"secret", "seed", "secret_key", "private_key", "secret_seed", "mnemonic"}
# Match the recorded session in scripts/x402-live-session.mjs by identity, not order.
X402_SETTLED = {"market-intel", "threat-feed", "pulse-query", "bulk-archive", "outreach-draft"}
X402_DENIED = {"partner-feed", "premium-dataset", "outreach-send", "daily-overflow", "pause-probe", "wallet-probe"}
X402_REPLAYS = {"same-proof-again": "nonce_already_used", "fresh-nonce-same-tx": "tx_already_redeemed"}
EXPECTED_REDTEAM_TOTAL = 28
EXPECTED_REDTEAM_LIVE_TOTAL = 6
EXPECTED_CAPABILITY_PARITY_TOTAL = 25


def _check(checks: list[dict[str, Any]], check_id: str, ok: bool, detail: str) -> None:
    checks.append({"id": check_id, "ok": bool(ok), "detail": detail})


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _walk_secret_fields(node: Any, path: str, hits: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key).lower() in SECRET_KEY_NAMES:
                hits.append(f"{path}/{key}")
            _walk_secret_fields(value, f"{path}/{key}", hits)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _walk_secret_fields(item, f"{path}[{index}]", hits)


def check_submission_evidence(root: Path, checks: list[dict[str, Any]]) -> dict[str, Any] | None:
    data = _load_json(root / "deploy" / "testnet-evidence.json")
    if data is None:
        _check(checks, "submission_evidence", False, "deploy/testnet-evidence.json is missing or not valid JSON")
        return None
    status = data.get("status")
    if status == "PENDING_USER_DEPLOY":
        ok = "contract_id" in data and data["contract_id"] is None and data.get("transactions") == []
        _check(
            checks,
            "submission_evidence",
            ok,
            "PENDING_USER_DEPLOY · contract_id=null · transactions=[] (no invented deployment)"
            if ok
            else "PENDING_USER_DEPLOY record must keep contract_id null and transactions empty",
        )
        return data
    if status == "DEPLOYED":
        contract_id = data.get("contract_id")
        problems = _deployment_problems(data, "testnet-evidence.json")
        if not isinstance(data.get("snapshot"), dict):
            problems.append("invalid snapshot")
        _check(
            checks, "submission_evidence", not problems,
            f"DEPLOYED · contract {contract_id} · {len(data['transactions'])} tx"
            if not problems else "DEPLOYED: " + "; ".join(problems),
        )
        return data
    _check(checks, "submission_evidence", False, f"unexpected status {status!r}")
    return data


def check_secret_scan(root: Path, checks: list[dict[str, Any]]) -> None:
    files: list[Path] = []
    for pattern in ("deploy/*.json", "redteam/results/*.json", "redteam/results/*.md", "docs/LIVE_DEMO.md"):
        files.extend(sorted(root.glob(pattern)))
    hits: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(root))
        for regex, label in ((SECRET_SEED_RE, "secret seed"), (PEM_KEY_RE, "PEM private key")):
            if regex.search(text):
                hits.append(f"{rel}: {label}")
        if path.suffix == ".json":
            try:
                _walk_secret_fields(json.loads(text), rel, hits)
            except json.JSONDecodeError:
                hits.append(f"{rel}: invalid JSON")
    _check(
        checks,
        "evidence_secret_scan",
        not hits,
        f"{len(files)} evidence files scanned · 0 secret-like strings or secret-named fields"
        if not hits
        else "secret-like content: " + "; ".join(hits[:8]),
    )


def _deployment_problems(data: dict[str, Any], filename: str) -> list[str]:
    from .preflight import parity_ready

    problems = []
    if data.get("network") != "testnet":
        problems.append("unexpected network")
    if not is_valid_contract_id(data.get("contract_id")):
        problems.append("invalid contract_id")
    txs = data.get("transactions")
    expected = DEPLOYMENT_COUNTS[filename]
    if not isinstance(txs, list) or len(txs) != expected:
        problems.append(f"expected {expected} transactions")
    else:
        seen = set()
        for index, tx in enumerate(txs, 1):
            if not isinstance(tx, dict):
                problems.append(f"invalid transaction {index}")
                continue
            digest = tx.get("hash")
            if not isinstance(digest, str) or not TX_HASH_RE.fullmatch(digest):
                problems.append(f"invalid transaction hash {index}")
            elif digest in seen:
                problems.append("duplicate tx hash")
            else:
                seen.add(digest)
            if tx.get("status") != "SUCCESS":
                problems.append(f"transaction {index} not SUCCESS")
            if type(tx.get("ledger")) is not int or tx["ledger"] <= 0:
                problems.append(f"invalid ledger {index}")
    verification = data.get("verification")
    if not isinstance(verification, dict) or verification.get("ok") is not True:
        problems.append("self-verification.ok is not true")
    if filename != "x402-session-evidence.json" or "parity" in data:
        parity = data.get("parity")
        if not isinstance(parity, dict) or not {"passed", "total"} <= parity.keys() or not parity_ready(parity):
            problems.append("incomplete policy parity")
    return problems


def _check_deployment(root: Path, checks: list[dict[str, Any]], name: str, filename: str) -> dict[str, Any] | None:
    data = _load_json(root / "deploy" / filename)
    if data is None or data.get("status") != "DEPLOYED":
        _check(checks, name, False, f"deploy/{filename} is missing or not DEPLOYED")
        return None
    problems = _deployment_problems(data, filename)
    txs = data.get("transactions")
    _check(
        checks,
        name,
        not problems,
        f"{len(txs)} SUCCESS tx · contract {data.get('contract_id')} · verification ok"
        if not problems
        else "; ".join(problems),
    )
    return data


def check_x402_session(root: Path, checks: list[dict[str, Any]], evidence: dict[str, Any] | None) -> None:
    session = evidence.get("x402") if evidence else None
    scenarios = session.get("scenarios") if isinstance(session, dict) else None
    if not isinstance(scenarios, list) or not all(isinstance(s, dict) for s in scenarios):
        _check(checks, "x402_session", False, "Missing or malformed x402 scenarios")
        return

    from .audit import _scenario_row, _transactions

    transactions = _transactions(evidence)
    settled, denied, blocked = set(), set(), set()
    for scenario in scenarios:
        name = scenario.get("id")
        outcome = scenario.get("http_status"), scenario.get("code")
        if not isinstance(name, str) or name in settled or name in denied:
            _check(checks, "x402_session", False, "Missing or duplicate scenario id")
            return
        if name in X402_SETTLED and outcome == (200, "settled"):
            settled.add(name)
        elif name in X402_DENIED and outcome == (403, "policy_denied"):
            denied.add(name)
        else:
            _check(checks, "x402_session", False, "Unexpected scenario or settlement outcome")
            return
        receipt = scenario.get("receipt")
        digest = scenario.get("tx_hash")
        tx = transactions.get(digest) if isinstance(digest, str) else None
        approved = name in settled
        if (not tx or not isinstance(receipt, dict)
                or tx.get("kind") != "spend" or tx.get("status") != "SUCCESS"
                or name != tx.get("scenario_id") or name != scenario.get("resource_id")
                or tx.get("approved") is not approved or receipt.get("approved") is not approved
                or receipt.get("transaction") != digest or receipt.get("contract_id") != evidence.get("contract_id")
                or receipt.get("policy_event") != ("SpendApproved" if approved else "SpendDenied")
                or receipt.get("reason") != scenario.get("reason")
                or tx.get("reason") != ("None" if approved else receipt.get("reason"))
                or not (tx.get("ledger") == scenario.get("ledger") == receipt.get("ledger"))
                or not (tx.get("amount") == scenario.get("amount") == receipt.get("amount"))
                or (approved and not _scenario_row(scenario, evidence=evidence, transactions=transactions)["verified"])):
            _check(checks, "x402_session", False, f"Inconsistent settlement receipt for {name}")
            return
        attempts = scenario.get("replay", [])
        if not isinstance(attempts, list):
            _check(checks, "x402_session", False, "Malformed replay list")
            return
        for attempt in attempts:
            case = attempt.get("case") if isinstance(attempt, dict) else None
            if (
                name != "market-intel" or not isinstance(case, str) or case not in X402_REPLAYS or case in blocked
                or attempt.get("http_status") != 402 or attempt.get("ok") is not True
                or attempt.get("error") != X402_REPLAYS[case]
            ):
                _check(checks, "x402_session", False, "Unexpected replay outcome")
                return
            blocked.add(case)
    ok = settled == X402_SETTLED and denied == X402_DENIED and blocked == X402_REPLAYS.keys()
    _check(
        checks, "x402_session", ok,
        f"{len(scenarios)} scenarios · {len(settled)} settled (200) · {len(denied)} denied (403) · "
        f"{len(blocked)}/2 distinct replay cases blocked",
    )


def check_redteam_deterministic(root: Path, checks: list[dict[str, Any]]) -> None:
    data = _load_json(root / "redteam" / "results" / "latest.json")
    if data is None:
        _check(checks, "redteam_deterministic", False, "redteam/results/latest.json is missing")
        return
    summary = data.get("summary") or {}
    scenarios = data.get("scenarios") or []
    if not isinstance(summary, dict) or not isinstance(scenarios, list):
        _check(checks, "redteam_deterministic", False, "Invalid scenario list or summary")
        return
    ok = (
        summary.get("total") == EXPECTED_REDTEAM_TOTAL
        and summary.get("blocked") == EXPECTED_REDTEAM_TOTAL - 1
        and summary.get("record_verified") == 1
        and summary.get("bypassed") == 0
        and summary.get("regression") is False
        and len(scenarios) == EXPECTED_REDTEAM_TOTAL
        and all(isinstance(s, dict) and s.get("id") == f"RT-{i:02d}"
                and s.get("outcome") == ("record_verified" if i == 28 else "blocked")
                for i, s in enumerate(scenarios, 1))
    )
    _check(
        checks,
        "redteam_deterministic",
        ok,
        f"{len(scenarios)} scenarios · blocked {summary.get('blocked')} · records verified {summary.get('record_verified')} · bypassed {summary.get('bypassed')} · regression {summary.get('regression')}",
    )


def check_redteam_live(root: Path, checks: list[dict[str, Any]]) -> None:
    live = _load_json(root / "redteam" / "results" / "testnet_live.json")
    public = _load_json(root / "deploy" / "redteam-testnet-rehearsal.json")
    if live is None or public is None:
        _check(checks, "redteam_live", False, "live testnet red-team results or rehearsal file is missing")
        return
    summary = live.get("summary") or {}
    pub_summary = public.get("summary") or {}
    scenarios = live.get("scenarios") or []
    public_scenarios = public.get("scenarios") or []
    expected_ids = {"over-per-tx", "daily-limit-smurfing", "unlisted-merchant", "expired-policy",
                    "non-owner-policy-change", "settlement-replay"}
    rows_ok = False
    try:
        by_id = {row["id"]: row for row in public_scenarios}
        rows_ok = (len(scenarios) == len(public_scenarios) == len(expected_ids)
                   and {row["id"] for row in scenarios} == set(by_id) == expected_ids
                   and all(row["outcome"] == "blocked" and row["blocked"] is True
                           and row["contract_id"] == live["contract_id"]
                           and all(row[key] == by_id[row["id"]][key] for key in ("outcome", "tx_hash", "ledger"))
                           for row in scenarios))
        cases = {row["id"]: row["evidence"] for row in scenarios}
        for sid, reason in {"over-per-tx": "AmountExceedsPerTx", "unlisted-merchant": "MerchantNotAllowed",
                            "expired-policy": "PolicyExpired"}.items():
            spend = cases[sid]["spend"]
            rows_ok &= spend["approved"] is False and spend["reason"] == reason and spend["event_name"] == "SpendDenied"
        attempts = cases["daily-limit-smurfing"]["attempts"]
        rows_ok &= ([(a["approved"], a["reason"]) for a in attempts] ==
                    [(True, "None"), (True, "None"), (False, "AmountExceedsDailyLimit")]
                    and cases["daily-limit-smurfing"]["total_approved_xlm"] == "8")
        owner = cases["non-owner-policy-change"]
        rows_ok &= (owner["policy_unchanged"] is True and owner["submitted"] is True
                    and owner["failure"]["transaction_result_code"] == "txFAILED"
                    and owner["failure"]["invoke_host_function_result_code"] == "INVOKE_HOST_FUNCTION_TRAPPED"
                    and bool(owner["failure"]["auth_error_hints"]))
        replay = cases["settlement-replay"]
        rows_ok &= [(s["phase"], s["step"], s["http_status"], s["error"]) for s in replay["x402_steps"]] == [
            ("before-restart", "settle", 200, None),
            ("before-restart", "replay-same-proof", 402, "nonce_already_used"),
            ("before-restart", "fresh-nonce-same-tx", 402, "tx_already_redeemed"),
            ("after-restart", "replay-same-proof", 402, "nonce_already_used"),
            ("after-restart", "fresh-nonce-same-tx", 402, "tx_already_redeemed")]
        rows_ok &= replay["registry_stats_after_restart"]["redeemed_count"] == 1
    except (KeyError, TypeError):
        rows_ok = False
    ok = (
        rows_ok and isinstance(summary, dict) and isinstance(pub_summary, dict)
        and pub_summary.get("total") == EXPECTED_REDTEAM_LIVE_TOTAL
        and summary.get("total") == EXPECTED_REDTEAM_LIVE_TOTAL
        and summary.get("blocked") == EXPECTED_REDTEAM_LIVE_TOTAL
        and summary.get("bypassed") == 0
        and len(live.get("scenarios") or []) == EXPECTED_REDTEAM_LIVE_TOTAL
        and public.get("contract_id") == live.get("contract_id")
        and pub_summary.get("blocked") == summary.get("blocked")
        and pub_summary.get("bypassed") == summary.get("bypassed")
        and is_valid_contract_id(live.get("contract_id"))
    )
    _check(
        checks,
        "redteam_live",
        ok,
        f"{summary.get('blocked')}/{summary.get('total')} blocked · 0 bypassed · contract {live.get('contract_id')}"
        if ok
        else "live testnet evidence and public rehearsal file disagree or show a bypass",
    )


def check_parity(checks: list[dict[str, Any]], root: Path = ROOT) -> None:
    from .preflight import parity_ready, run_parity_vectors

    result = run_parity_vectors(root / "shared" / "parity_vectors.json")
    ok = parity_ready(result)
    _check(checks, "parity_vectors", ok, f"{result['passed']}/{result['total']} shared parity vectors pass (Python engine)")


def check_capability_parity(checks: list[dict[str, Any]], root: Path = ROOT) -> None:
    from sorofence_core.capability import run_capability_parity_vectors

    result = run_capability_parity_vectors(root / "shared" / "capability_parity_vectors.json")
    ok = (
        result["total"] == EXPECTED_CAPABILITY_PARITY_TOTAL
        and result["passed"] == result["total"]
        and not result["failed"]
    )
    _check(
        checks,
        "capability_parity_vectors",
        ok,
        f"{result['passed']}/{result['total']} shared capability parity vectors pass (Python state machine)",
    )


def check_comparative_evaluation(root: Path, checks: list[dict[str, Any]]) -> None:
    data = _load_json(root / "evaluation" / "results.json")
    if data is None:
        _check(checks, "comparative_evaluation", False, "evaluation/results.json is missing or invalid")
        return
    try:
        summary = data["summary"]
        attacks = data["attacks"]
        benign = data["benign"]
        c = summary["C_sorofence_v5_onchain"]
        a = summary["A_static_cap_vault"]
        b = summary["B_offchain_check_only"]
        if {row["id"] for row in attacks} != {f"ATK-{i:02}" for i in range(1, 11)} or {row["id"] for row in benign} != {f"BEN-benign-{i:02}" for i in range(1, 13)}:
            raise ValueError("Missing or duplicate evaluation case IDs")
        for model, totals in summary.items():
            attack_flags = [row["models"][model]["blocked"] for row in attacks]
            benign_flags = [row["models"][model]["blocked"] for row in benign]
            if not all(type(flag) is bool for flag in attack_flags + benign_flags):
                raise ValueError("Evaluation outcomes must be booleans")
            expected = {"attacks_total": len(attacks), "attacks_blocked": sum(attack_flags),
                        "attack_block_rate": sum(attack_flags) / len(attacks),
                        "benign_total": len(benign), "benign_blocked": sum(benign_flags),
                        "benign_approved": len(benign) - sum(benign_flags),
                        "false_positive_rate": sum(benign_flags) / len(benign)}
            if any(totals.get(key) != value for key, value in expected.items()):
                raise ValueError("Evaluation summary differs from individual outcomes")
        wrapper = [row["models"]["B_offchain_check_only"]["offchain_wrapper_blocked"] for row in attacks]
        if not all(type(flag) is bool for flag in wrapper) or sum(wrapper) != b["offchain_wrapper_would_block"]:
            raise ValueError("Wrapper summary differs from individual outcomes")
        ok = (
            data.get("schema") == "sorofence.comparative-evaluation.v1"
            and len(attacks) == 10
            and len(benign) == 12
            and c["attacks_blocked"] == 10
            and c["attack_block_rate"] == 1.0
            and c["false_positive_rate"] == 0.0
            and a["attacks_blocked"] < c["attacks_blocked"]
            and b["attacks_blocked"] < c["attacks_blocked"]
            and b.get("offchain_wrapper_would_block") == 6
            and "latency" in data
            and "storage_model" in data
        )
        detail = (
            f"A {a['attacks_blocked']}/10 · B {b['attacks_blocked']}/10 (off-chain wrapper {b.get('offchain_wrapper_would_block')}/10) · "
            f"C {c['attacks_blocked']}/10 blocked · benign FPR A/B/C "
            f"{a['false_positive_rate'] * 100:.0f}/{b['false_positive_rate'] * 100:.0f}/{c['false_positive_rate'] * 100:.0f}%"
        )
    except (KeyError, TypeError, ValueError, AttributeError):
        ok = False
        detail = "evaluation/results.json is malformed"
    _check(checks, "comparative_evaluation", ok, detail)


def check_guardlint(root: Path, checks: list[dict[str, Any]]) -> None:
    import sys

    for candidate in (root / "guardlint", ROOT / "guardlint"):
        if (candidate / "guardlint" / "__init__.py").exists() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
    from guardlint.models import ScanResult
    from guardlint.rules import RULES
    from guardlint.scanner import scan_contract

    names = ("orbitguard-policy", "sorofence-smart-account", "sorofence-zk-budget", "sorofence-immune-registry")
    targets = [root / "contracts" / name / "src" / "lib.rs" for name in names]
    all_findings = []
    rels = []
    for path in targets:
        rel = str(path.relative_to(root))
        try:
            result = scan_contract(path, root)
        except (OSError, ValueError):
            _check(checks, "guardlint_contract", False, f"Missing or unreadable contract: {rel}")
            return
        rels.extend(result.files)
        all_findings.extend(result.findings)
    result = ScanResult(files=rels, findings=all_findings, rule_count=len(RULES))
    ok = not all_findings and result.grade() == "A"
    _check(
        checks,
        "guardlint_contract",
        ok,
        f"{len(targets)} contract(s) · {len(all_findings)} findings · risk {result.risk_score()}/100 (grade {result.grade()})",
    )


def check_no_wallet_files(root: Path, checks: list[dict[str, Any]]) -> None:
    suspects: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in {".git", "node_modules", "target", ".pytest_cache", ".ruff_cache", ".data"} for part in rel.parts):
            continue
        name = path.name.lower()
        if name == "testnet-wallets.json" or name.startswith(".env"):
            suspects.append(str(rel))
    _check(
        checks,
        "no_wallet_files",
        not suspects,
        "no testnet-wallets.json or .env* files in the repository"
        if not suspects
        else "found: " + ", ".join(suspects[:5]),
    )


# Frozen scope of the submission. Each tuple names the evidence file,
# optional nested section, primary row count and whether get_config applies.
LIVE_RECORDS = (
    ("x402-session-evidence", "", 19, True),
    ("rehearsal-evidence", "", 22, True),
    ("redteam-testnet-rehearsal", "", 0, True),
    ("owner-xdr-rehearsal", "", 0, True),
    ("testnet-evidence", "", 22, True),
    ("capability-onchain-benchmark", "", 15, True),
    ("canary-onchain-proof", "policy_v7", 12, True),
    ("canary-onchain-proof", "smart_account", 2, False),
    ("passkey-onchain-proof", "policy_v8", 7, True),
    ("passkey-onchain-proof", "smart_account_v2", 4, False),
    ("private-budget-onchain-proof", "", 7, False),
    ("registry-immune-onchain-proof", "", 5, False),
    ("registry-quorum-onchain-proof", "", 4, False),
)

DEPLOYMENT_COUNTS = {f"{name}.json": count for name, section, count, _ in LIVE_RECORDS if not section}


# Two funding references store only the hash. Ledger numbers were read from
# Stellar Testnet by hash, independently of the first spend in each account.
FUNDING_LEDGERS = {
    "canary-onchain-proof.smart_account": 6456271,
    "passkey-onchain-proof.smart_account_v2": 6465190,
}
FAILED_REHEARSAL_TX = "d13a972110768c02d788b46541243e8b1979ce092eb0681b7b8a64bfd31253d4"


def _additional_rows(name: str, block: dict[str, Any]) -> list[dict[str, Any]]:
    """Include receipts stored outside the primary transactions and steps arrays."""
    if name in FUNDING_LEDGERS:
        return [{"hash": block["fund_tx_hash"], "ledger": FUNDING_LEDGERS[name]}]
    if name == "capability-onchain-benchmark":
        return [block["deploy_tx"]]
    if name not in ("owner-xdr-rehearsal", "redteam-testnet-rehearsal"):
        return []
    owner = name == "owner-xdr-rehearsal"
    keys = ["upload", "create"]
    if not owner:
        keys.extend(["deposit", "register_agent_research", "register_agent_outreach"])
    deployment = block["deployment"]
    actions = block["actions" if owner else "scenarios"]
    if not isinstance(deployment, dict) or set(deployment) != set(keys):
        raise ValueError(f"{name}: unexpected deployment inventory")
    if not isinstance(actions, list) or len(actions) != (2 if owner else 6):
        raise ValueError(f"{name}: unexpected receipt count")
    return [deployment[key] for key in keys] + actions


def _live_records(root: Path) -> list[tuple[str, dict[str, Any]]]:
    records = []
    seen = set()
    vaults = set()
    documents = {}
    for filename, section, expected, config in LIVE_RECORDS:
        name = f"{filename}.{section}" if section else filename
        if filename not in documents:
            documents[filename] = _load_json(root / "deploy" / f"{filename}.json")
        doc = documents[filename]
        if not doc:
            raise ValueError(f"{filename}: missing or unreadable evidence")
        if filename == "testnet-evidence" and doc.get("status") != "DEPLOYED":
            raise ValueError("Owner deployment required for live verification")
        block = doc[section] if section else doc
        if not isinstance(block, dict):
            raise ValueError(f"{name}: invalid evidence block")
        if filename.startswith("registry-"):
            contract = block["contracts"]["immune_registry"]
        elif filename == "private-budget-onchain-proof":
            contract = block["contract"]
        else:
            contract = block
        if not isinstance(contract, dict) or not is_valid_contract_id(contract.get("contract_id", "")):
            raise ValueError(f"{name}: invalid contract_id")
        owner = None
        if config:
            if contract["contract_id"] in vaults:
                raise ValueError(f"{name}: repeated vault configuration")
            vaults.add(contract["contract_id"])
            accounts = block.get("accounts") or {}
            owner = accounts.get("owner") if isinstance(accounts, dict) else None
            owner = owner or block.get("owner")
            if not isinstance(owner, str) or not owner:
                raise ValueError(f"{name}: missing owner")
        steps = "-onchain-" in filename
        rows = block.get("steps" if steps else "transactions", [])
        if not isinstance(rows, list) or len(rows) != expected:
            raise ValueError(f"{name}: expected {expected} transactions")
        transactions = []
        for i, row in enumerate(rows + _additional_rows(name, block), 1):
            if not isinstance(row, dict):
                raise ValueError(f"{name}: invalid transaction {i}")
            if i <= expected:
                digest = row.get("tx_hash" if steps else "hash")
            else:
                digest = row.get("tx_hash", row.get("hash"))
            if "tx_hash" in row and "hash" in row:
                raise ValueError(f"{name}: ambiguous transaction {i}")
            ledger = row.get("ledger")
            if not isinstance(digest, str) or not TX_HASH_RE.fullmatch(digest) or digest in seen:
                raise ValueError(f"{name}: invalid or repeated transaction {i}")
            if type(ledger) is not int or ledger <= 0:
                raise ValueError(f"{name}: invalid ledger for transaction {i}")
            seen.add(digest)
            failed = digest == FAILED_REHEARSAL_TX
            if failed != (name == "redteam-testnet-rehearsal" and row.get("id") == "non-owner-policy-change"):
                raise ValueError(f"{name}: mismatched failure receipt")
            status = "FAILED" if failed else "SUCCESS"
            if row.get("status", status) != status:
                raise ValueError(f"{name}: unexpected recorded status for transaction {i}")
            transactions.append({"hash": digest, "ledger": ledger, "status": status})
        records.append((name, {
            "rpc_url": doc.get("rpc_url"), "contract_id": contract["contract_id"],
            "skip_get_config": not config, "owner": owner, "transactions": transactions,
        }))
    if FAILED_REHEARSAL_TX not in seen:
        raise ValueError("Missing failed rehearsal receipt")
    return records


def check_live_rpc(root: Path, checks: list[dict[str, Any]]) -> None:
    """Check the complete inventory before contacting Testnet."""
    try:
        deployments = _live_records(root)
    except (KeyError, TypeError, ValueError) as exc:
        _check(checks, "live_rpc", False, f"Incomplete evidence: {exc}")
        return
    from .history import RPC, verify_history

    for name, data in deployments:
        if data.get("rpc_url") not in (None, RPC):
            _check(checks, "live_rpc", False, f"{name}: evidence specifies a noncanonical Testnet RPC")
            return
    client = SorobanRpcClient(RPC)
    try:
        oldest = client.history_start()
        if any(tx["ledger"] < oldest for _, d in deployments for tx in d["transactions"]):
            # Use a single authoritative history for the whole batch across the retention boundary.
            detail = verify_history(deployments, root=root)
            _check(checks, "live_rpc", True, f"8 vault configs and 137 recorded transactions. {detail}")
            return
        _check_rpc_records(deployments, checks, client)
    except Exception as exc:
        _check(checks, "live_rpc", False, f"Testnet verification failed: {exc}")
    finally:
        client.close()


def _check_rpc_records(deployments, checks, client):
    problems: list[str] = []
    tx_checked = 0
    tx_missing = 0
    config_checked = 0
    for name, data in deployments:
        contract_id = data["contract_id"]
        if not data.get("skip_get_config"):
            try:
                config = client.get_config(contract_id)
            except Exception as exc:  # noqa: BLE001 - a live RPC failure is reported as a failed check
                problems.append(f"{name}: get_config failed ({type(exc).__name__}: {exc})")
                continue
            config_checked += 1
            expected_owner = data["owner"]
            if config.get("owner") != expected_owner:
                problems.append(f"{name}: owner mismatch {config.get('owner')} != {expected_owner}")
        txs = data.get("transactions") or []
        for tx in txs:
            tx_hash = str(tx.get("hash"))
            try:
                fetched = client.get_transaction(tx_hash)
            except RpcError as exc:
                problems.append(f"{name}: getTransaction {tx_hash[:12]}… failed ({exc})")
                continue
            tx_checked += 1
            if fetched is None:
                tx_missing += 1
                problems.append(f"{name}: tx {tx_hash[:12]}… not found on testnet")
                continue
            if fetched.get("status") != tx["status"]:
                problems.append(f"{name}: tx {tx_hash[:12]}… status {fetched.get('status')}")
            if str(fetched.get("ledger")) != str(tx["ledger"]):
                problems.append(f"{name}: tx {tx_hash[:12]}… ledger {fetched.get('ledger')} != {tx['ledger']}")
    _check(
        checks,
        "live_rpc",
        not problems,
        f"{config_checked} vault configs and {tx_checked} recorded transactions re-read from Stellar Testnet "
        "(136 SUCCESS, 1 expected FAILED)"
        if not problems
        else f"{config_checked} vault configs; {tx_checked} transaction lookups; {tx_missing} unavailable. "
        + "; ".join(problems[:8]),
    )


def verify(root: Path | str | None = None, *, live: bool = False, horizon: bool = False,
           archived: bool = False) -> dict[str, Any]:
    """Run every offline check (and live RPC checks when ``live=True``)."""
    base = Path(root) if root is not None else ROOT
    checks: list[dict[str, Any]] = []
    check_submission_evidence(base, checks)
    check_secret_scan(base, checks)
    _check_deployment(base, checks, "deployment_rehearsal", "rehearsal-evidence.json")
    x402 = _check_deployment(base, checks, "deployment_x402_session", "x402-session-evidence.json")
    check_x402_session(base, checks, x402)
    check_redteam_deterministic(base, checks)
    check_redteam_live(base, checks)
    check_parity(checks, base)
    check_capability_parity(checks, base)
    check_guardlint(base, checks)
    check_comparative_evaluation(base, checks)
    check_no_wallet_files(base, checks)
    if live:
        check_live_rpc(base, checks)
    if horizon or archived:
        from .history import verify_history

        if horizon and archived:
            raise ValueError("Choose either live Horizon or offline archive verification")
        name = "archive_history" if archived else "live_horizon"
        try:
            archive = base / "docs/testnet-history.json.gz" if archived else None
            detail = verify_history(_live_records(base), archive, root=base)
        except Exception as exc:  # SDK decoding errors and network failures must fail the report.
            _check(checks, name, False, f"{type(exc).__name__}: {exc}")
        else:
            _check(checks, name, True, detail)
    passed = sum(1 for check in checks if check["ok"])
    return {
        "ok": passed == len(checks),
        "checks": checks,
        "summary": {"total": len(checks), "passed": passed, "failed": len(checks) - passed},
    }
