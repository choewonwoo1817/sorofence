"""Offline exports must agree across the console, MCP and budget report."""

import csv
import io
import json
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

from console.app import create_app
from console.audit import list_audit_receipts, load_audit_source, receipts_to_csv
from console.budget import compare
from orbitguard_mcp.config import McpSettings
from orbitguard_mcp.tools import McpToolService


@pytest.fixture
def session():
    _, doc = load_audit_source()
    scenario = doc["x402"]["scenarios"][0]
    tx = next(t for t in doc["transactions"] if t["hash"] == scenario["tx_hash"])
    return doc, scenario, tx


def save(root, doc):
    path = root / "deploy" / "x402-session-evidence.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")


@pytest.mark.parametrize("part,key,value", [
    ("scenario", "agent_id", "agent-outreach"),
    ("scenario", "amount_xlm", "1.5000001"),
    ("scenario", "checks", [None]),
    ("scenario", "ledger", "unknown"),
    ("transaction", "approved", False),
    ("transaction", "day", 0),
    ("transaction", "amount", "1"),
    ("receipt", "created_at", None),
    ("receipt", "asset", None),
    ("receipt", "merchant", None),
    ("settlement", "success", False),
    ("settlement", "payer", None),
])
def test_incomplete_settlements_stay_visible_without_counting_as_verified(tmp_path, session, part, key, value):
    doc, scenario, tx = session
    record = {"scenario": scenario, "transaction": tx, "receipt": scenario["receipt"],
              "settlement": scenario["settlement"]}[part]
    record[key] = value
    save(tmp_path, doc)
    report = list_audit_receipts(root=tmp_path, status="settled")
    assert report["counts"]["settled"] == 5 and report["counts"]["verified"] == 4
    assert [r["tx_hash"] for r in report["receipts"] if not r["verified"]] == [tx["hash"]]


def test_repeated_scenarios_export_once_per_verified_purchase(tmp_path, session):
    doc, scenario, tx = session
    scenario["amount_xlm"] = "1.5000000"
    doc["x402"]["scenarios"].append(deepcopy(scenario))
    save(tmp_path, doc)
    report = list_audit_receipts(root=tmp_path)
    assert report["counts"] == {"total": 12, "settled": 6, "denied": 6, "verified": 5}
    rows = report["receipts"]
    assert [r["verified"] for r in rows if r["tx_hash"] == tx["hash"]] == [True, False]
    exported = csv.DictReader(io.StringIO(receipts_to_csv(rows)))
    result = compare(exported, "agent-research", "5", ["8", "10"])
    assert result == compare(rows, "agent-research", "5", ["8", "10"])
    assert result["purchases"] == 4 and result["total_xlm"] == "10"
    assert result["excluded"]["unverified"] == 1


def test_mcp_counts_verified_rows_only_on_the_requested_page(tmp_path, session):
    doc, _, tx = session
    doc["transactions"].append(deepcopy(tx))
    save(tmp_path, doc)
    service = McpToolService(McpSettings(root=tmp_path))
    response, text = service.get_audit_log({"outcome": "settled", "limit": 2})
    assert response["counts"]["verified"] == 4
    assert [row["verified"] for row in response["entries"]] == [False, True]
    assert "2 settled (1 verified in records)" in text


def test_no_rows_for_malformed_scenario_collection(tmp_path, session):
    doc, _, _ = session
    doc["x402"]["scenarios"] = [None]
    save(tmp_path, doc)
    assert not list_audit_receipts(root=tmp_path)["available"]


def test_filtered_pages_and_downloads_share_the_same_rows(monkeypatch, session):
    from console import audit

    doc, scenario, _ = session
    doc["x402"]["scenarios"].extend(deepcopy(scenario) for _ in range(23))
    monkeypatch.setattr(audit, "load_audit_source", lambda root=None: ("fixture", doc))
    with TestClient(create_app(db_path=":memory:")) as client:
        for status, expected in [("all", 34), ("settled", 28), ("verified", 5), ("denied", 6)]:
            params = {"status": status, "limit": 25}
            first = client.get("/api/audit/receipts", params=params).json()
            second = client.get("/api/audit/receipts", params={**params, "offset": 25}).json()
            assert first["counts"] == second["counts"] == {"total": 34, "settled": 28, "denied": 6, "verified": 5}
            assert first["matched"] == second["matched"] == expected
            assert first["offset"] == 0 and second["offset"] == 25
            rows = first["receipts"] + second["receipts"]
            assert len(rows) == expected
            assert rows == client.get(f"/api/audit/export?format=json&status={status}").json()["receipts"]
            csv_file = client.get(f"/api/audit/export?format=csv&status={status}")
            exported = list(csv.DictReader(io.StringIO(csv_file.text)))
            assert [r["tx_hash"] for r in exported] == [r["tx_hash"] for r in rows]
            if status != "all":
                assert f"-{status}.csv" in csv_file.headers["content-disposition"]
        for endpoint in ("receipts", "export"):
            assert client.get(f"/api/audit/{endpoint}?status=typo").status_code == 400
        assert client.get("/api/audit/receipts?offset=-1").status_code == 422
