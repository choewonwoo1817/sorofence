"""Recorded deployment identity and UTC close-time joins."""

import json
from pathlib import Path

import pytest

from console import evidence


def test_owner_close_times_do_not_change_the_original_evidence():
    owner = evidence.load_submission_evidence()
    rows = evidence.decisions_from_evidence(owner)
    assert len(rows) == 13
    assert (rows[0]["timestamp"], rows[-1]["timestamp"]) == (1798402990, 1798403065)
    assert all(r["timestamp"] // 86400 == r["day"] for r in rows)
    assert owner == evidence.load_json(evidence.SUBMISSION_EVIDENCE_PATH)
    for other in (evidence.load_rehearsal_evidence(), evidence.load_x402_session_evidence()):
        assert all(row["timestamp"] is None for row in evidence.decisions_from_evidence(other))


@pytest.mark.parametrize("field", ["ledger", "hash", "reason", "amount_stroops", "decision", "timestamp"])
def test_inconsistent_report_leaves_the_original_rows_untimed(monkeypatch, field):
    owner = evidence.load_submission_evidence()
    report = evidence.load_json(Path(evidence.__file__).with_name("owner-spend-events.json"))
    report["receipts"][1][field] = None
    monkeypatch.setattr(evidence, "load_json", lambda path: report)
    rows = evidence.decisions_from_evidence(owner)
    assert len(rows) == 13 and all(r["timestamp"] is None for r in rows)


def test_rehearsal_file_in_submission_slot_is_not_an_owner_deployment(tmp_path):
    folder = tmp_path / "deploy"
    folder.mkdir()
    rehearsal = evidence.load_rehearsal_evidence()
    for filename in ("testnet-evidence.json", "rehearsal-evidence.json"):
        (folder / filename).write_text(json.dumps(rehearsal), encoding="utf-8")
    pending = evidence.load_submission_evidence(tmp_path)
    assert pending["status"] == "PENDING_USER_DEPLOY"
    pending["transactions"].append({})
    assert evidence.load_submission_evidence(tmp_path)["transactions"] == []
    assert evidence.default_live_contract(root=tmp_path) == rehearsal["contract_id"]


def test_incomplete_deployment_is_unavailable(tmp_path):
    folder = tmp_path / "deploy"
    folder.mkdir()
    path = folder / "testnet-evidence.json"
    for raw in (b"[]", bytes([0xff]), b'{"kind":"submission","network":"testnet","status":"DEPLOYED"}'):
        path.write_bytes(raw)
        assert evidence.default_live_contract(root=tmp_path) is None


def test_timeline_normalizes_the_recording_date_to_utc():
    doc = evidence.load_json(evidence.ROOT / "deploy" / "registry-quorum-onchain-proof.json")
    doc["generated_at"] = "2026-12-28T05:10:30+09:00"
    assert evidence._timeline(doc, False)["recorded_at"] == "2026-12-27T20:10:30.000Z"


@pytest.mark.parametrize("load", [
    evidence.load_submission_evidence, evidence.load_rehearsal_evidence, evidence.load_x402_session_evidence,
])
def test_decisions_use_their_own_deployment_addresses_and_ledger_order(load):
    doc = load()
    original = evidence.decisions_from_evidence(doc)
    for row in original:
        assert row["agent"] == doc["accounts"][row["agent_id"].replace("-", "_")]
        assert row["merchant"] == doc["accounts"][row["merchant_id"].replace("-", "_")]
    doc["transactions"].reverse()
    saved_order = list(doc["transactions"])
    rows = evidence.decisions_from_evidence(doc)
    assert [row["ledger"] for row in rows] == sorted(row["ledger"] for row in original)
    assert doc["transactions"] == saved_order


def test_incomplete_recorded_decisions_do_not_invent_balances_or_approvals():
    doc = {"transactions": [
        {"kind": "spend", "approved": "false"},
        {"kind": "spend", "approved": True, "status": "FAILED"},
        {"kind": "spend", "approved": False, "reason": "None", "amount": "1", "amount_xlm": "9"},
    ]}
    row, = evidence.decisions_from_evidence(doc)
    assert row["approved"] is False and row["reason"] == "Unknown"
    assert row["amount_xlm"] == "0.0000001"
    assert row["spent_today"] is None and row["daily_remaining"] is None


def test_trial_caption_distinguishes_receipts_from_simulation_without_editing_report():
    trial = evidence.immune_trial()
    original = {"id": "RT-28", "title": "historical", "outcome": "blocked",
                "payload": {"immune_registry": trial["contracts"]["immune_registry"]["contract_id"]}}
    report = {"scenarios": [{"id": "other"}, original], "summary": {"total": 2}}
    display = evidence.report_for_display(report)
    assert display["summary"] == report["summary"]
    assert display["scenarios"][0] == {"id": "other"}
    row = display["scenarios"][1]
    assert row["outcome"] == original["outcome"]
    assert "B denied at L6475639, D denied at L6475640" in row["observed"]
    assert "Separate C simulation: HostError: Error(Auth, InvalidAction)" in row["observed"]
    assert original["title"] == "historical" and "observed" not in original
    original["payload"]["immune_registry"] = None
    assert "No matching" in evidence.report_for_display(report)["scenarios"][1]["observed"]
    original.update(outcome="partial", observed="missing proof")
    assert evidence.report_for_display(report)["scenarios"][1] == original


@pytest.mark.parametrize("load", [
    evidence.load_submission_evidence, evidence.load_rehearsal_evidence, evidence.load_x402_session_evidence,
])
def test_early_denial_placeholders_are_not_budget_readings(load):
    doc = load()
    rows = evidence.decisions_from_evidence(doc)
    if doc["status"] == "PENDING_USER_DEPLOY":
        assert not rows
        return
    early = [row for row in rows if row["reason"] in {"VaultPaused", "AgentNotRegistered"}]
    assert {row["reason"] for row in early} == {"VaultPaused", "AgentNotRegistered"}
    for row in early:
        assert row["spent_today"] is None and row["daily_remaining"] is None
        raw = next(tx for tx in doc["transactions"] if tx["hash"] == row["tx_hash"])
        assert str(raw["spent_today"]) == str(raw["daily_remaining"]) == "0"
    # A real zero after spending exactly the daily allowance must still render.
    assert any(row["approved"] and row["daily_remaining"] == "0" for row in rows)
