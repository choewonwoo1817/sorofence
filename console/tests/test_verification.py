"""Independent evidence verification tests (console/verification.py + scripts/verify-submission.py)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from console.verification import verify

ROOT = Path(__file__).resolve().parents[2]

EXPECTED_IDS = [
    "submission_evidence",
    "evidence_secret_scan",
    "deployment_rehearsal",
    "deployment_x402_session",
    "x402_session",
    "redteam_deterministic",
    "redteam_live",
    "parity_vectors",
    "capability_parity_vectors",
    "guardlint_contract",
    "comparative_evaluation",
    "no_wallet_files",
]


def _copy_evidence_tree(tmp_path: Path) -> Path:
    """Copy the files the offline verifier reads into an isolated root."""
    shutil.copytree(ROOT / "contracts", tmp_path / "contracts")
    shutil.copytree(ROOT / "deploy", tmp_path / "deploy")
    shutil.copytree(ROOT / "shared", tmp_path / "shared")
    (tmp_path / "redteam" / "results").mkdir(parents=True)
    for name in ("latest.json", "testnet_live.json"):
        shutil.copy2(ROOT / "redteam" / "results" / name, tmp_path / "redteam" / "results" / name)
    (tmp_path / "docs").mkdir()
    shutil.copy2(ROOT / "docs" / "LIVE_DEMO.md", tmp_path / "docs" / "LIVE_DEMO.md")
    (tmp_path / "evaluation").mkdir()
    shutil.copy2(ROOT / "evaluation" / "results.json", tmp_path / "evaluation" / "results.json")
    return tmp_path


def _by_id(report):
    return {check["id"]: check for check in report["checks"]}


def test_offline_verification_passes_on_committed_evidence():
    report = verify(ROOT)
    assert report["ok"] is True
    assert report["summary"] == {"total": len(EXPECTED_IDS), "passed": len(EXPECTED_IDS), "failed": 0}
    assert [check["id"] for check in report["checks"]] == EXPECTED_IDS
    checks = _by_id(report)
    sub_detail = checks["submission_evidence"]["detail"]
    assert "PENDING_USER_DEPLOY" in sub_detail or "DEPLOYED" in sub_detail
    assert "0 secret-like" in checks["evidence_secret_scan"]["detail"]
    assert "5 settled" in checks["x402_session"]["detail"] and "6 denied" in checks["x402_session"]["detail"]
    assert checks["parity_vectors"]["detail"].startswith("26/26")
    assert checks["capability_parity_vectors"]["detail"].startswith("25/25")
    assert "grade A" in checks["guardlint_contract"]["detail"]
    assert "C 10/10 blocked" in checks["comparative_evaluation"]["detail"]


def test_secret_injection_fails_the_secret_scan(tmp_path):
    root = _copy_evidence_tree(tmp_path)
    target = root / "deploy" / "x402-session-evidence.json"
    data = json.loads(target.read_text(encoding="utf-8"))
    data["notes"] = "leaked " + "S" + "A" * 55  # matches the Stellar secret-seed shape
    target.write_text(json.dumps(data))
    report = verify(root)
    assert report["ok"] is False
    check = _by_id(report)["evidence_secret_scan"]
    assert check["ok"] is False and "secret seed" in check["detail"]


def test_secret_named_json_field_fails_the_secret_scan(tmp_path):
    root = _copy_evidence_tree(tmp_path)
    target = root / "deploy" / "owner-xdr-rehearsal.json"
    data = json.loads(target.read_text(encoding="utf-8"))
    data["accounts"] = {"secret_key": "not-a-real-key"}
    target.write_text(json.dumps(data))
    report = verify(root)
    check = _by_id(report)["evidence_secret_scan"]
    assert check["ok"] is False and "secret_key" in check["detail"]


def test_tampered_evidence_fails_its_specific_check(tmp_path):
    root = _copy_evidence_tree(tmp_path)
    # 1. x402 session scenario outcome altered.
    x402 = root / "deploy" / "x402-session-evidence.json"
    data = json.loads(x402.read_text(encoding="utf-8"))
    data["x402"]["scenarios"][0]["http_status"] = 403
    x402.write_text(json.dumps(data))
    # 2. red-team regression flipped.
    latest = root / "redteam" / "results" / "latest.json"
    rt = json.loads(latest.read_text(encoding="utf-8"))
    rt["summary"]["bypassed"] = 1
    latest.write_text(json.dumps(rt))
    # 3. submission evidence claims DEPLOYED with an invalid contract id.
    sub = root / "deploy" / "testnet-evidence.json"
    s = json.loads(sub.read_text(encoding="utf-8"))
    s.update({"status": "DEPLOYED", "contract_id": "bad", "transactions": [{"hash": "a" * 64}]})
    sub.write_text(json.dumps(s))
    # 4. a wallet file appears in the tree.
    (root / "deploy" / "testnet-wallets.json").write_text("{}")

    report = verify(root)
    checks = _by_id(report)
    assert report["ok"] is False
    assert checks["x402_session"]["ok"] is False
    assert checks["redteam_deterministic"]["ok"] is False
    assert checks["submission_evidence"]["ok"] is False
    assert checks["no_wallet_files"]["ok"] is False
    # Unrelated checks still pass.
    assert checks["parity_vectors"]["ok"] is True
    assert checks["guardlint_contract"]["ok"] is True


def test_redteam_live_and_public_rehearsal_must_agree(tmp_path):
    root = _copy_evidence_tree(tmp_path)
    public = root / "deploy" / "redteam-testnet-rehearsal.json"
    data = json.loads(public.read_text(encoding="utf-8"))
    data["contract_id"] = "C" + "A" * 55
    public.write_text(json.dumps(data))
    report = verify(root)
    assert _by_id(report)["redteam_live"]["ok"] is False


def test_verify_submission_cli_json_report():
    script = ROOT / "scripts" / "verify-submission.py"
    proc = subprocess.run(
        [sys.executable, str(script), "--json"],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(ROOT),
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report["ok"] is True and report["summary"]["failed"] == 0


@pytest.mark.skipif(os.environ.get("ORBITGUARD_LIVE_TESTS") != "1", reason="set ORBITGUARD_LIVE_TESTS=1 for live Stellar Testnet reads")
def test_live_verification_re_reads_recorded_transactions():
    report = verify(ROOT, live=True)
    assert report["ok"] is True, [c for c in report["checks"] if not c["ok"]]
    live = _by_id(report)["live_rpc"]
    assert live["ok"] is True
    assert "8 vault configs and 137 recorded transactions" in live["detail"]


@pytest.mark.parametrize("issue", ["missing", "short", "duplicate", "ledger", "owner", "section", "vault"])
def test_live_inventory_requires_complete_records_before_rpc(tmp_path, monkeypatch, issue):
    from console import verification

    shutil.copytree(ROOT / "deploy", tmp_path / "deploy")
    path = tmp_path / "deploy/passkey-onchain-proof.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    steps = doc["smart_account_v2"]["steps"]
    if issue == "missing":
        path.unlink()
    elif issue == "short":
        steps.pop()
    elif issue == "duplicate":
        steps[0]["tx_hash"] = doc["policy_v8"]["steps"][0]["tx_hash"]
    elif issue == "ledger":
        steps[0]["ledger"] = None
    elif issue == "vault":
        owner = json.loads((tmp_path / "deploy/testnet-evidence.json").read_text(encoding="utf-8"))
        doc["policy_v8"]["contract_id"] = owner["contract_id"]
    elif issue == "owner":
        del doc["policy_v8"]["owner"]
    else:
        del doc["smart_account_v2"]
    if issue != "missing":
        path.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(verification, "SorobanRpcClient", lambda url: pytest.fail("Unexpected RPC"))
    checks = []
    verification.check_live_rpc(tmp_path, checks)
    assert not checks[0]["ok"]
    assert "Incomplete evidence" in checks[0]["detail"]


@pytest.mark.parametrize("file,section,field", [
    ("owner-xdr-rehearsal", "actions", 0),
    ("redteam-testnet-rehearsal", "deployment", "upload"),
    ("canary-onchain-proof", "smart_account", "fund_tx_hash"),
    ("capability-onchain-benchmark", "deploy_tx", "ledger"),
])
def test_live_inventory_requires_auxiliary_receipts(tmp_path, file, section, field):
    from console.verification import _live_records

    shutil.copytree(ROOT / "deploy", tmp_path / "deploy")
    path = tmp_path / "deploy" / f"{file}.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    del doc[section][field]
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises((KeyError, ValueError)):
        _live_records(tmp_path)


@pytest.mark.parametrize("wrong_status", [False, True])
def test_live_inventory_covers_recorded_config_and_transaction_counts(monkeypatch, wrong_status):
    from console import verification

    records = verification._live_records(ROOT)
    owners = {d["contract_id"]: d["owner"] for _, d in records if d["owner"]}
    ledgers = {t["hash"]: t["ledger"] for _, d in records for t in d["transactions"]}
    assert len(owners) == 8 and len(ledgers) == 137

    failure = next(t for _, d in records for t in d["transactions"] if t["ledger"] == 6386486)
    assert failure["status"] == "FAILED"

    class RecordedClient:
        def __init__(self, url):
            pass

        def history_start(self):
            return 1

        def close(self):
            pass

        def get_config(self, contract):
            return {"owner": owners.pop(contract)}

        def get_transaction(self, digest):
            ledger = ledgers.pop(digest)
            status = "FAILED" if ledger == 6386486 and not wrong_status else "SUCCESS"
            return {"ledger": ledger, "status": status}

    monkeypatch.setattr(verification, "SorobanRpcClient", RecordedClient)
    checks = []
    verification.check_live_rpc(ROOT, checks)
    assert not owners and not ledgers
    if wrong_status:
        assert not checks[0]["ok"] and failure["hash"][:12] in checks[0]["detail"]
        return
    assert checks[0]["ok"]
    assert "8 vault configs and 137 recorded transactions" in checks[0]["detail"]


def test_live_evidence_cannot_select_its_own_rpc(monkeypatch):
    from console import verification
    record = {"rpc_url": "http://127.0.0.1:1/private", "contract_id": "untrusted"}
    monkeypatch.setattr(verification, "_live_records", lambda _: [("tampered", record)])
    monkeypatch.setattr(verification, "SorobanRpcClient", lambda _: pytest.fail("Untrusted RPC contacted"))
    checks = []
    verification.check_live_rpc(ROOT, checks)
    assert checks[0]["ok"] is False and "noncanonical" in checks[0]["detail"]


@pytest.mark.parametrize("kind", ["live", "live-reason", "live-replay", "live-incomplete", "evaluation"])
def test_individual_outcomes_cannot_hide_behind_unchanged_summary(tmp_path, kind):
    from console import verification
    if kind.startswith("live"):
        for source in ("redteam/results/testnet_live.json", "deploy/redteam-testnet-rehearsal.json"):
            dest = tmp_path / source
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / source, dest)
        path = tmp_path / "redteam/results/testnet_live.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        if kind == "live-incomplete":
            del doc["scenarios"][-1]["evidence"]
        elif kind == "live-reason":
            next(row for row in doc["scenarios"] if row["id"] == "over-per-tx")["evidence"]["spend"]["approved"] = True
        elif kind == "live-replay":
            next(row for row in doc["scenarios"] if row["id"] == "settlement-replay")["evidence"]["x402_steps"][-1]["http_status"] = 200
        else:
            doc["scenarios"][0].update(outcome="bypassed", blocked=False)
        check = verification.check_redteam_live
    else:
        path = tmp_path / "evaluation/results.json"
        path.parent.mkdir()
        doc = json.loads((ROOT / "evaluation/results.json").read_text(encoding="utf-8"))
        doc["attacks"][0]["models"]["C_sorofence_v5_onchain"]["blocked"] = False
        check = verification.check_comparative_evaluation
    path.write_text(json.dumps(doc), encoding="utf-8")
    checks = []
    check(tmp_path, checks)
    assert checks[0]["ok"] is False


def test_parity_checks_use_the_selected_folder(tmp_path):
    from console.verification import check_capability_parity, check_parity

    for check, filename in [(check_parity, "parity_vectors.json"),
                            (check_capability_parity, "capability_parity_vectors.json")]:
        checks = []
        check(checks, tmp_path)
        assert not checks[-1]["ok"]
        (tmp_path / "shared").mkdir(exist_ok=True)
        shutil.copyfile(ROOT / "shared" / filename, tmp_path / "shared" / filename)
        check(checks, tmp_path)
        assert checks[-1]["ok"]


@pytest.mark.parametrize(("field", "value"), [
    ("ledger", 2**32), ("capability.expiry_ledger", -1), ("spent_day", 1.2),
    ("request.amount", 20000000.5), ("capability.max_amount", str(2**127)),
    ("paused", "false"), ("capability.active", 1), ("expect.nullifier_after", "true"),
    ("expect.approved", 1), ("request.merchant", "unknown_label"),
])
def test_invalid_capability_cases_are_not_counted(tmp_path, field, value):
    from sorofence_core import run_capability_parity_vectors

    source = ROOT / "shared/capability_parity_vectors.json"
    doc = json.loads(source.read_text(encoding="utf-8"))
    case = doc["vectors"][0]
    parent, _, key = field.rpartition(".")
    (case[parent] if parent else case)[key] = value
    path = tmp_path / source.name
    path.write_text(json.dumps(doc), encoding="utf-8")
    report = run_capability_parity_vectors(path)
    assert report["passed"] == 0 and case["id"] in report["failed"][0]["error"]


def test_capability_cases_check_identity_and_settlement(tmp_path, monkeypatch):
    from sorofence_core import InMemoryCapabilityLedger, run_capability_parity_vectors

    source = ROOT / "shared/capability_parity_vectors.json"
    doc = json.loads(source.read_text(encoding="utf-8"))
    doc["vectors"][1]["id"] = doc["vectors"][0]["id"]
    path = tmp_path / source.name
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert "unique" in run_capability_parity_vectors(path)["failed"][0]["error"]

    original = InMemoryCapabilityLedger.spend_with_capability

    def missing_payment(self, **kwargs):
        decision = original(self, **kwargs)
        self.paid_out.clear()
        return decision

    monkeypatch.setattr(InMemoryCapabilityLedger, "spend_with_capability", missing_payment)
    report = run_capability_parity_vectors(source)
    assert report["failed"] and all(f["actual"]["balance_mismatch"] for f in report["failed"])


@pytest.mark.parametrize("issue", [
    "valid", "missing", "duplicate", "status", "error", "flag", "malformed", "scenario", "code", "incomplete", "extra", "wrong_receipt",
])
def test_recorded_x402_outcomes(issue):
    from console.verification import check_x402_session

    data = json.loads((ROOT / "deploy/x402-session-evidence.json").read_text(encoding="utf-8"))
    scenarios = data["x402"]["scenarios"]
    market = next(row for row in scenarios if row["id"] == "market-intel")
    attempts = market["replay"]
    if issue == "missing":
        data = None
    elif issue == "duplicate":
        attempts[1] = attempts[0]
    elif issue == "status":
        attempts[0]["http_status"] = 200
    elif issue == "error":
        attempts[0]["error"] = attempts[1]["error"]
    elif issue == "flag":
        attempts[0]["ok"] = False
    elif issue == "malformed":
        attempts[0] = None
    elif issue == "scenario":
        scenarios.append(market)
    elif issue == "code":
        market["code"] = "policy_denied"
    elif issue == "extra":
        attempts.append(dict(attempts[0]))
    elif issue == "wrong_receipt":
        market["receipt"]["transaction"] = "f" * 64
    elif issue == "incomplete":
        attempts.pop()
    scenarios.reverse()
    checks = []
    check_x402_session(ROOT, checks, data)
    assert len(checks) == 1 and checks[0]["ok"] is (issue == "valid")
    if issue == "valid":
        assert "2/2 distinct replay cases blocked" in checks[0]["detail"]


@pytest.mark.parametrize("issue", [
    "valid", "short", "row", "status", "ledger", "hash", "verification", "parity", "encoding", "pending", "empty",
])
def test_recorded_deployment_outcomes(tmp_path, issue):
    from console.verification import check_submission_evidence

    path = tmp_path / "deploy/testnet-evidence.json"
    path.parent.mkdir()
    # The rehearsal keeps a complete 22-transaction record even in a pending checkout.
    data = json.loads((ROOT / "deploy/rehearsal-evidence.json").read_text(encoding="utf-8"))
    rows = data["transactions"]
    if issue == "short":
        rows.pop()
    elif issue == "row":
        rows[0] = None
    elif issue == "status":
        rows[0]["status"] = "FAILED"
    elif issue == "ledger":
        rows[0]["ledger"] = True
    elif issue == "hash":
        rows[0]["hash"] += "\n"
    elif issue == "verification":
        data["verification"] = 1
    elif issue == "parity":
        data["parity"] = {}
    elif issue in ("pending", "empty"):
        data = {"status": "PENDING_USER_DEPLOY", "contract_id": None, "transactions": [] if issue == "pending" else False}
    path.write_bytes(b"\xff" if issue == "encoding" else json.dumps(data).encode())
    checks = []
    check_submission_evidence(tmp_path, checks)
    assert len(checks) == 1 and checks[0]["ok"] is (issue in ("valid", "pending"))


@pytest.mark.parametrize("mode", ["text", "json"])
def test_submission_report_on_legacy_windows_stream(mode):
    # Isolate formatting from the offline and live checks.
    program = r"""
import runpy
from unittest.mock import patch

report = {
    "ok": False,
    "checks": [{"id": "example", "ok": False, "detail": "invoice \u20b9"}],
    "summary": {"passed": 0, "total": 1, "failed": 1},
}
with patch("console.verification.verify", return_value=report):
    runpy.run_path("scripts/verify-submission.py", run_name="__main__")
"""
    args = ["--json"] if mode == "json" else []
    proc = subprocess.run(
        [sys.executable, "-c", program, *args], cwd=ROOT,
        env={**os.environ, "PYTHONIOENCODING": "cp949:strict"}, capture_output=True, check=False,
    )
    assert proc.returncode == 1 and b"Traceback" not in proc.stderr
    if mode == "json":
        assert json.loads(proc.stdout)["checks"][0]["detail"] == "invoice \u20b9"
    else:
        assert b"0/1 checks passed - FAILED" in proc.stdout


def test_missing_contract_fails_verification(tmp_path):
    from console.verification import check_guardlint
    root = _copy_evidence_tree(tmp_path)
    for contract in (root / "contracts").glob("*/src/lib.rs"):
        original = contract.read_bytes()
        contract.unlink()
        checks = []
        check_guardlint(root, checks)
        assert not checks[0]["ok"] and contract.parent.parent.name in checks[0]["detail"]
        contract.write_bytes(original)
