"""SoroFence MCP server tests: tool units + real stdio JSON-RPC round trip."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from console.preflight import Policy, evaluate_rules
from console.tests.fakes import FakeRpc, make_evidence
from orbitguard_mcp.config import McpSettings
from orbitguard_mcp.server import (
    INVALID_PARAMS,
    LATEST_PROTOCOL_VERSION,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    McpServer,
    validate_arguments,
)
from orbitguard_mcp.tools import TOOL_DEFINITIONS, TOOLS_BY_NAME, McpToolService, ToolError
from x402_demo.catalog import X402Config

ROOT = Path(__file__).resolve().parents[2]
XLM = 10_000_000
REPO_CONFIG = X402Config.load_default(ROOT)
assert REPO_CONFIG is not None
AGENT_RESEARCH = REPO_CONFIG.agent_address("agent-research")
MERCHANT_DATA_API = REPO_CONFIG.accounts["merchant_data_api"]
MERCHANT_COMPUTE = REPO_CONFIG.accounts["merchant_compute"]


class StubRpc:
    """RPC stub that answers preview_spend from a fixed policy (for offline tool tests)."""

    def __init__(self, *, approve: bool = True, reason: str = "None", spent: int = 0):
        self.approve = approve
        self.reason = reason
        self.spent = spent
        self.calls: list[tuple[str, str, str, int]] = []

    def preview_spend(self, contract_id: str, agent: str, merchant: str, amount: int) -> dict:
        self.calls.append((contract_id, agent, merchant, amount))
        decision = evaluate_rules(
            paused=False,
            policy=Policy(
                active=True,
                per_tx_limit=5 * XLM,
                daily_limit=10 * XLM,
                allowed_merchants=(MERCHANT_DATA_API, MERCHANT_COMPUTE),
                expires_at=0,
            ),
            spent_day=20809,
            spent_today=self.spent,
            vault_balance=100 * XLM,
            now=1_797_945_000,
            merchant=merchant,
            amount=amount,
        )
        return {
            "approved": decision.approved,
            "reason": decision.reason,
            "spent_today": decision.spent_today,
            "daily_remaining": decision.daily_remaining,
            "day": decision.day,
        }


class DownRpc:
    def preview_spend(self, *args, **kwargs):
        from x402_demo.rpc import RpcError

        raise RpcError("simulated outage", retryable=True)


def _service(rpc=None, root=None) -> McpToolService:
    return McpToolService(McpSettings(root=root or ROOT), rpc=rpc)


# ---------------------------------------------------------------------------
# Tool units: orbitguard_check_policy
# ---------------------------------------------------------------------------

def test_check_policy_onchain_calls_preview_spend_with_resolved_addresses():
    rpc = StubRpc()
    service = _service(rpc)
    structured, text = service.check_policy({"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "1.5"})
    assert structured["ok"] is True and structured["mode"] == "onchain"
    assert structured["approved"] is True
    assert structured["amount"] == str(int(1.5 * XLM))
    assert rpc.calls == [(structured["contract_id"], AGENT_RESEARCH, MERCHANT_DATA_API, 15_000_000)]
    assert "APPROVED" in text and "preview_spend" in structured["authority"]


def test_check_policy_onchain_reports_denial_and_rpc_failure():
    service = _service(StubRpc(spent=9 * XLM))
    denied, _ = service.check_policy(
        {"agent": AGENT_RESEARCH, "merchant": "merchant-data-api", "amount_xlm": "2"}
    )
    assert denied["approved"] is False
    assert denied["reason"] == "AmountExceedsDailyLimit"

    down = _service(DownRpc())
    result, text = down.check_policy({"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "1"})
    assert result["ok"] is False and result["error"] == "rpc_unavailable"
    assert "snapshot" in result["hint"]


def test_check_policy_snapshot_mode_evaluates_recorded_deployment():
    service = _service(DownRpc())  # snapshot mode must not touch RPC
    allowed, _ = service.check_policy(
        {"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "1", "mode": "snapshot"}
    )
    assert allowed["ok"] is True and allowed["mode"] == "snapshot"
    assert allowed["reason"] == "AmountExceedsDailyLimit"  # session snapshot has the 10 XLM daily budget spent
    unlisted, _ = service.check_policy(
        {"agent": "agent-research", "merchant": "merchant-unlisted", "amount_xlm": "1", "mode": "snapshot"}
    )
    assert unlisted["reason"] == "MerchantNotAllowed"
    unknown, _ = service.check_policy(
        {"agent": "agent-unknown", "merchant": "merchant-data-api", "amount_xlm": "1", "mode": "snapshot"}
    )
    assert unknown["reason"] == "AgentNotRegistered"


def test_snapshot_uses_each_agents_spending_day(tmp_path):
    path = Path("deploy/x402-session-evidence.json")
    doc = json.loads((ROOT / path).read_text(encoding="utf-8"))
    agent = next(item for item in doc["snapshot"]["agents"] if item["id"] == "agent-research")
    agent["day"] -= 1
    (tmp_path / path).parent.mkdir()
    args = {"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "1", "mode": "snapshot"}
    (tmp_path / path).write_text(json.dumps(doc), encoding="utf-8")
    result, _ = _service(DownRpc(), root=tmp_path).check_policy(args)
    assert result["approved"] and result["spent_today"] == str(XLM)
    assert result["daily_remaining"] == str(9 * XLM)
    agent["policy"]["active"] = "false"
    (tmp_path / path).write_text(json.dumps(doc), encoding="utf-8")
    invalid, _ = _service(DownRpc(), root=tmp_path).check_policy(args)
    assert invalid["error"] == "invalid_snapshot"


def test_check_policy_rejects_bad_arguments():
    service = _service(StubRpc())
    with pytest.raises(ToolError) as exc:
        service.check_policy({"agent": "agent-research", "merchant": "nope", "amount_xlm": "1"})
    assert exc.value.code == "unknown_merchant" and exc.value.protocol
    with pytest.raises(ToolError) as exc:
        service.check_policy({"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "1.23456789"})
    assert exc.value.code == "invalid_amount"
    with pytest.raises(ToolError) as exc:
        service.check_policy({"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "0"})
    assert exc.value.code == "invalid_amount"
    with pytest.raises(ToolError) as exc:
        service.check_policy({"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "1", "mode": "magic"})
    assert exc.value.code == "invalid_mode"


# ---------------------------------------------------------------------------
# Tool units: orbitguard_pay_x402
# ---------------------------------------------------------------------------

def test_pay_x402_dry_run_never_signs_and_respects_ceiling():
    rpc = StubRpc()
    service = _service(rpc)
    structured, text = service.pay_x402({"resource": "market-intel", "max_amount_xlm": "2"})
    assert structured["ok"] is True and structured["mode"] == "dry_run"
    assert structured["signed"] is False and structured["funds_moved"] == "0"
    assert structured["approved"] is True and structured["reason"] == "None"
    assert structured["resource"]["amount_xlm"] == "1.5"
    requirement = structured["requirement"]
    assert requirement["amount"] == "15000000"
    assert requirement["extra"]["contract_id"] == structured["payment_required"]["extensions"]["orbitguard"]["contract_id"]
    assert structured["payment_required"]["x402Version"] == 2
    assert len(rpc.calls) == 1 and rpc.calls[0][3] == 15_000_000
    assert "PREFLIGHT APPROVED" in text and "signed=false" in text and "Local 402 example" in text
    assert "rehearsal" not in structured

    ceiling, _ = service.pay_x402({"resource": "market-intel", "max_amount_xlm": "1"})
    assert ceiling["approved"] is False and ceiling["reason"] == "AgentCeilingExceeded"
    assert ceiling["steps"][1]["step"] == "client_ceiling" and ceiling["steps"][1]["ok"] is False
    assert len(rpc.calls) == 1
    assert ceiling["policy_receipt"] is None


def test_pay_x402_preserves_buyer_identity_and_skips_over_budget_rehearsal():
    rpc = StubRpc()
    service = _service(rpc)
    request = {"resource": "market-intel", "agent": "agent-outreach"}
    preview, _ = service.pay_x402(request)
    assert preview["resource"]["proof_tx"] is None
    assert rpc.calls[0][1] == preview["resource"]["agent_address"]
    refused, _ = service.pay_x402({**request, "mode": "rehearsal"})
    assert refused["error"] == "agent_mismatch"
    blocked, _ = service.pay_x402({"resource": "market-intel", "mode": "rehearsal", "max_amount_xlm": "1"})
    assert blocked["reason"] == "AgentCeilingExceeded" and "rehearsal" not in blocked
    assert len(rpc.calls) == 1


def test_pay_x402_denied_by_policy_and_unknown_resource():
    service = _service(StubRpc())
    denied, _ = service.pay_x402({"resource": "partner-feed"})
    assert denied["approved"] is False and denied["reason"] == "MerchantNotAllowed"

    unknown, text = service.pay_x402({"resource": "does-not-exist"})
    assert unknown["ok"] is False and unknown["error"] == "unknown_resource"
    assert "market-intel" in unknown["resources"]
    assert "unknown_resource" in text


def test_pay_x402_rehearsal_replays_recorded_proof_through_merchant(tmp_path, monkeypatch):
    evidence = make_evidence()
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    (deploy / "x402-session-evidence.json").write_text(json.dumps(evidence), encoding="utf-8")
    rpc = FakeRpc(evidence)
    service = _service(rpc, root=tmp_path)

    settled, text = service.pay_x402({"resource": "market-intel", "mode": "rehearsal"})
    rehearsal = settled["rehearsal"]
    assert rehearsal["scenario"] == "normal"
    assert rehearsal["http_status"] == 200 and rehearsal["expected_http"] == 200
    assert rehearsal["matches_expected"] is True
    assert rehearsal["code"] == "settled"
    assert settled["signed"] is False and settled["funds_moved"] == "0"
    assert "rehearsal" in text

    for resource in ("pulse-query", "threat-feed"):
        purchase, _ = service.pay_x402({"resource": resource, "mode": "rehearsal"})
        assert purchase["rehearsal"]["scenario"] == resource
        assert purchase["rehearsal"]["matches_expected"] is True
        assert purchase["rehearsal"]["http_status"] == 200
        assert purchase["signed"] is False and purchase["funds_moved"] == "0"

    denied, _ = service.pay_x402({"resource": "partner-feed", "mode": "rehearsal"})
    assert denied["rehearsal"]["http_status"] == 403 and denied["rehearsal"]["code"] == "policy_denied"
    assert denied["rehearsal"]["matches_expected"] is True

    from types import SimpleNamespace

    report = {**rehearsal, "passed": False, "receipt": None}
    monkeypatch.setattr("x402_demo.agent.run_scenario", lambda *a, **kw: SimpleNamespace(to_dict=lambda: report))
    incomplete, _ = service.pay_x402({"resource": "market-intel", "mode": "rehearsal"})
    assert incomplete["rehearsal"]["http_status"] == 200
    assert incomplete["rehearsal"]["matches_expected"] is False


def test_pay_x402_live_testnet_is_refused_without_explicit_opt_in(monkeypatch):
    monkeypatch.delenv("SOROFENCE_ALLOW_LIVE_TESTNET", raising=False)
    rpc = StubRpc()
    service = _service(rpc)
    structured, text = service.pay_x402({"resource": "market-intel", "mode": "live_testnet"})
    assert structured["ok"] is False
    assert structured["error"] == "live_testnet_disabled"
    assert structured["mode"] == "live_testnet"
    assert "SOROFENCE_ALLOW_LIVE_TESTNET=1" in text
    # Refused before any RPC or key generation: the safe default stays untouched.
    assert rpc.calls == []

    # Also refused for a value other than the exact opt-in string "1".
    monkeypatch.setenv("SOROFENCE_ALLOW_LIVE_TESTNET", "true")
    again, _ = service.pay_x402({"resource": "market-intel", "mode": "live_testnet"})
    assert again["ok"] is False and again["error"] == "live_testnet_disabled"


def test_pay_x402_schema_exposes_live_testnet_mode_as_opt_in():
    tool = next(tool for tool in TOOL_DEFINITIONS if tool.name == "orbitguard_pay_x402")
    mode_schema = tool.input_schema["properties"]["mode"]
    assert mode_schema["enum"] == ["dry_run", "rehearsal", "live_testnet"]
    assert "SOROFENCE_ALLOW_LIVE_TESTNET=1" in mode_schema["description"]
    assert "SOROFENCE_ALLOW_LIVE_TESTNET=1" in tool.description
    # The default remains dry_run (safe mode).
    assert mode_schema.get("default", "dry_run") == "dry_run"


def test_pay_x402_live_testnet_opt_in_calls_mock_runner(monkeypatch, tmp_path):
    evidence = make_evidence()
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    (deploy / "x402-session-evidence.json").write_text(json.dumps(evidence), encoding="utf-8")
    monkeypatch.setenv("SOROFENCE_ALLOW_LIVE_TESTNET", "1")
    captured = {}

    def fake_run(resource_id, *, wasm_path=None, rpc_url=None, log=None):
        captured["resource_id"] = resource_id
        captured["wasm_path"] = str(wasm_path)
        return {
            "ok": True,
            "resource": {"id": resource_id, "amount_xlm": "1.5", "agent_address": "G" * 56, "merchant_address": "G" * 56},
            "contract_id": "C" * 56,
            "owner_address": "G" * 56,
            "settlement_tx": {"hash": "ab" * 32, "ledger": 123, "explorer": "https://stellar.expert/explorer/testnet/tx/" + "ab" * 32},
            "http": [{"step": "402", "status": 402}, {"step": "200", "status": 200}, {"step": "replay", "status": 402}],
            "steps": [{"id": "http-402", "title": "HTTP 402 PAYMENT-REQUIRED", "ok": True, "detail": "402"}],
            "verification_checks": [{"id": "tx_status", "ok": True, "detail": "SUCCESS"}],
            "transactions": [{"kind": "spend", "hash": "ab" * 32, "ledger": 123}],
            "elapsed_ms": 1234.5,
            "secret_scan": {"patterns": ["Stellar secret seed (S...)"], "hits": 0},
            "note": "Ephemeral keys discarded.",
        }

    monkeypatch.setattr("x402_demo.live_testnet.run_live_testnet_demo", fake_run)
    service = _service(StubRpc(), root=tmp_path)
    structured, text = service.pay_x402({"resource": "market-intel", "mode": "live_testnet", "max_amount_xlm": "2"})
    assert structured["ok"] is True and structured["mode"] == "live_testnet"
    assert structured["signed"] is True and structured["ephemeral_keys"] is True
    assert structured["funds_moved"] == "1.5"
    assert structured["settlement_tx"]["hash"] == "ab" * 32 and structured["settlement_tx"]["ledger"] == 123
    assert structured["secret_scan"]["hits"] == 0
    assert captured["resource_id"] == "market-intel"
    assert Path(captured["wasm_path"]).as_posix().endswith("target/wasm32v1-none/release/orbitguard_policy.wasm")
    assert "LIVE TESTNET SETTLED" in text and "HTTP 402 → 200 → 402" in text
    captured.clear()
    wrong_agent, _ = service.pay_x402({"resource": "market-intel", "mode": "live_testnet", "agent": "agent-research"})
    assert wrong_agent["error"] == "agent_override_unsupported" and not captured

    def incomplete_run(*args, **kwargs):
        return {**fake_run(*args, **kwargs), "ok": False}

    monkeypatch.setattr("x402_demo.live_testnet.run_live_testnet_demo", incomplete_run)
    incomplete, text = service.pay_x402({"resource": "market-intel", "mode": "live_testnet"})
    assert incomplete["ok"] is False and incomplete["funds_moved"] == "1.5"
    assert "Post-settlement checks failed" in text

    # Deny scenarios and a price above the caller's ceiling are refused before any network work.
    deny, _ = service.pay_x402({"resource": "partner-feed", "mode": "live_testnet"})
    assert deny["ok"] is False and deny["error"] == "unsupported_resource"
    ceiling, _ = service.pay_x402({"resource": "market-intel", "mode": "live_testnet", "max_amount_xlm": "1"})
    assert ceiling["ok"] is False and ceiling["error"] == "client_ceiling_exceeded"

    # A LiveDemoError becomes a structured isError result, not a crash.
    from x402_demo.live_testnet import LiveDemoError

    def failing_run(resource_id, *, wasm_path=None, rpc_url=None, log=None):
        raise LiveDemoError("friendbot_failed", "friendbot unavailable")

    monkeypatch.setattr("x402_demo.live_testnet.run_live_testnet_demo", failing_run)
    failed, failed_text = service.pay_x402({"resource": "market-intel", "mode": "live_testnet"})
    assert failed["ok"] is False and failed["error"] == "live_testnet_failed"
    assert failed["code"] == "friendbot_failed"
    assert "friendbot unavailable" in failed_text


# ---------------------------------------------------------------------------
# Tool units: orbitguard_scan_contract
# ---------------------------------------------------------------------------

def test_scan_contract_grades_clean_contract_and_vulnerable_fixture():
    service = _service()
    clean, text = service.scan_contract({"target": "orbitguard-policy"})
    assert clean["ok"] is True
    assert clean["rule_count"] == 20
    assert clean["risk"] == {"score": 0, "grade": "A"}
    assert clean["findings"] == []
    assert "grade A" in text

    smart, _ = service.scan_contract({"target": "smart-account"})
    assert smart["ok"] is True
    assert smart["risk"] == {"score": 0, "grade": "A"}
    assert smart["findings"] == []

    bad, text = service.scan_contract({"target": "vulnerable-fixture"})
    assert bad["risk"]["grade"] == "F"
    assert bad["summary"]["critical"] + bad["summary"]["high"] > 0
    assert len(bad["findings"]) >= 10
    assert "GuardLint" in text

    high_only, _ = service.scan_contract({"target": "vulnerable-fixture", "min_severity": "high"})
    assert all(f["severity"] in ("high", "critical") for f in high_only["findings"])
    assert len(high_only["findings"]) < len(bad["findings"])

    by_path, _ = service.scan_contract({"target": "contracts/orbitguard-policy/src/lib.rs"})
    assert by_path["file"] == "contracts/orbitguard-policy/src/lib.rs"
    for module in ("administration.rs", "settlement.rs"):
        sibling, _ = service.scan_contract({"target": "contracts/orbitguard-policy/src/" + module})
        assert sibling["file_count"] == by_path["file_count"] == 14
        assert sibling["findings"] == by_path["findings"] == []


def test_scan_contract_restricts_targets_to_repository_rust_sources(tmp_path):
    service = _service()
    outside = tmp_path / "outside.rs"
    outside.write_text("pub fn x() {}\n", encoding="utf-8")
    with pytest.raises(ToolError) as exc:
        service.scan_contract({"target": str(outside)})
    assert exc.value.code == "path_outside_repository"
    with pytest.raises(ToolError) as exc:
        service.scan_contract({"target": "../outside.rs"})
    assert exc.value.code in ("path_outside_repository", "unknown_target")
    with pytest.raises(ToolError) as exc:
        service.scan_contract({"target": "console/app.py"})
    assert exc.value.code == "unsupported_target"
    with pytest.raises(ToolError) as exc:
        service.scan_contract({"target": "contracts/missing.rs"})
    assert exc.value.code == "unknown_target"
    with pytest.raises(ToolError) as exc:
        service.scan_contract({"target": "orbitguard-policy", "min_severity": "extreme"})
    assert exc.value.code == "invalid_min_severity"


# ---------------------------------------------------------------------------
# Tool units: orbitguard_get_audit_log
# ---------------------------------------------------------------------------

def test_get_audit_log_returns_verified_receipts_and_denials():
    service = _service()
    all_entries, text = service.get_audit_log({})
    assert all_entries["ok"] is True
    assert all_entries["counts"]["total"] == 11
    assert all_entries["counts"]["settled"] == 5
    assert all_entries["counts"]["denied"] == 6
    assert len(all_entries["entries"]) <= 20
    settled_entries = [e for e in all_entries["entries"] if e["outcome"] == "settled"]
    assert all(e["verified"] and len(e["tx_hash"]) == 64 for e in settled_entries)
    assert "audit log" in text

    limited, _ = service.get_audit_log({"outcome": "settled", "limit": 2})
    assert len(limited["entries"]) == 2
    assert all(e["outcome"] == "settled" for e in limited["entries"])

    with pytest.raises(ToolError) as exc:
        service.get_audit_log({"limit": 0})
    assert exc.value.code == "invalid_limit"
    with pytest.raises(ToolError) as exc:
        service.get_audit_log({"outcome": "maybe"})
    assert exc.value.code == "invalid_outcome"


# ---------------------------------------------------------------------------
# JSON-RPC protocol handling
# ---------------------------------------------------------------------------

def _rpc(method: str, params: dict | None = None, request_id: int = 1, **extra) -> dict:
    message = {"jsonrpc": "2.0", "id": request_id, "method": method, **extra}
    if params is not None:
        message["params"] = params
    return message


def test_initialize_negotiates_protocol_and_advertises_tools_capability():
    server = McpServer(_service(StubRpc()))
    response = server.handle(
        _rpc(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1"}},
        )
    )
    result = response["result"]
    assert response["jsonrpc"] == "2.0" and response["id"] == 1
    assert result["protocolVersion"] == "2025-06-18"
    assert result["serverInfo"]["name"] == "sorofence"
    assert result["serverInfo"]["version"] == "1.0.0"
    assert result["capabilities"]["tools"] == {"listChanged": False}
    assert "orbitguard_check_policy" in result["instructions"]

    older = server.handle(_rpc("initialize", {"protocolVersion": "2024-11-05"}))
    assert older["result"]["protocolVersion"] == "2024-11-05"
    future = server.handle(_rpc("initialize", {"protocolVersion": "2099-01-01"}))
    assert future["result"]["protocolVersion"] == LATEST_PROTOCOL_VERSION

    # notifications get no response
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.initialized is True
    assert server.handle(_rpc("ping"))["result"] == {}


def test_tools_list_and_tools_call_roundtrip_in_process():
    server = McpServer(_service(StubRpc()))
    listed = server.handle(_rpc("tools/list", {}, request_id=2))
    tools = listed["result"]["tools"]
    assert [t["name"] for t in tools] == [
        "orbitguard_check_policy",
        "orbitguard_pay_x402",
        "orbitguard_capability",
        "orbitguard_capability_redteam",
        "orbitguard_scan_contract",
        "orbitguard_get_audit_log",
        "orbitguard_delegate_capability",
        "orbitguard_active_defense",
        "orbitguard_zk_budget_prove",
        "orbitguard_immune_check",
    ]
    assert all(t["inputSchema"]["type"] == "object" for t in tools)
    assert len(TOOL_DEFINITIONS) == 10

    called = server.handle(
        _rpc("tools/call", {"name": "orbitguard_check_policy", "arguments": {"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "1"}}, request_id=3)
    )
    result = called["result"]
    assert result["isError"] is False
    assert result["structuredContent"]["approved"] is True
    assert result["content"][0]["type"] == "text" and "APPROVED" in result["content"][0]["text"]

    scan = server.handle(_rpc("tools/call", {"name": "orbitguard_scan_contract", "arguments": {"target": "orbitguard-policy"}}, request_id=4))
    assert scan["result"]["structuredContent"]["risk"]["grade"] == "A"

    audit = server.handle(_rpc("tools/call", {"name": "orbitguard_get_audit_log", "arguments": {"limit": 3}}, request_id=5))
    assert len(audit["result"]["structuredContent"]["entries"]) == 3


def test_protocol_errors_follow_jsonrpc_codes():
    server = McpServer(_service(StubRpc()))
    unknown_method = server.handle(_rpc("does/not/exist"))
    assert unknown_method["error"]["code"] == METHOD_NOT_FOUND

    bad_tool = server.handle(_rpc("tools/call", {"name": "nope", "arguments": {}}))
    assert bad_tool["error"]["code"] == INVALID_PARAMS
    assert "orbitguard_check_policy" in bad_tool["error"]["data"]["tools"]

    missing = server.handle(_rpc("tools/call", {"name": "orbitguard_check_policy", "arguments": {"agent": "agent-research"}}))
    assert missing["error"]["code"] == INVALID_PARAMS
    assert "merchant" in missing["error"]["message"]

    unexpected = server.handle(_rpc("tools/call", {"name": "orbitguard_get_audit_log", "arguments": {"bogus": 1}}))
    assert unexpected["error"]["code"] == INVALID_PARAMS
    assert "unexpected argument: bogus" in unexpected["error"]["message"]

    bad_enum = server.handle(_rpc("tools/call", {"name": "orbitguard_pay_x402", "arguments": {"resource": "market-intel", "mode": "live"}}))
    assert bad_enum["error"]["code"] == INVALID_PARAMS
    assert "mode must be one of" in bad_enum["error"]["message"]

    domain_error = server.handle(_rpc("tools/call", {"name": "orbitguard_pay_x402", "arguments": {"resource": "nope"}}))
    assert domain_error["result"]["isError"] is True
    assert domain_error["result"]["structuredContent"]["error"] == "unknown_resource"

    bad_request = server.handle({"jsonrpc": "1.0", "id": 9, "method": "ping"})
    assert bad_request["error"]["code"] == -32600
    assert server.handle("not an object")["error"]["code"] == -32600
    assert server.handle([])["error"]["code"] == -32600


def test_validate_arguments_reports_types_required_and_enums():
    schema = TOOLS_BY_NAME["orbitguard_get_audit_log"].input_schema
    assert validate_arguments(schema, {}) == []
    assert validate_arguments(schema, {"limit": 5, "outcome": "settled"}) == []
    assert validate_arguments(schema, {"limit": True}) == ["limit must be an integer"]
    assert validate_arguments(schema, {"limit": 0}) == ["limit must be >= 1"]
    assert validate_arguments(schema, {"limit": 101}) == ["limit must be <= 100"]
    assert validate_arguments(schema, {"outcome": "x"}) == ["outcome must be one of all, settled, denied"]
    assert validate_arguments(schema, "nope") == ["arguments must be an object"]


def test_serve_handles_parse_error_notifications_and_batches():
    import io

    server = McpServer(_service(StubRpc()))
    lines = [
        "{not json}\n",
        "\n",
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n",
        json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]) + "\n",
    ]
    stdout = io.StringIO()
    server.serve(lines, stdout)
    out = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert len(out) == 2
    assert out[0]["error"]["code"] == PARSE_ERROR and out[0]["id"] is None
    batch = out[1]
    assert isinstance(batch, list) and len(batch) == 2
    assert batch[0]["result"] == {}
    assert len(batch[1]["result"]["tools"]) == 10


# ---------------------------------------------------------------------------
# Real subprocess: stdio JSON-RPC initialize -> tools/list -> tools/call
# ---------------------------------------------------------------------------

def _send(proc: subprocess.Popen[str], message: dict) -> None:
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()


def _recv(proc: subprocess.Popen[str]) -> dict:
    assert proc.stdout is not None
    line = proc.stdout.readline()
    assert line, "server closed stdout without a response"
    message = json.loads(line)
    assert message["jsonrpc"] == "2.0"
    return message


def test_stdio_subprocess_initialize_tools_list_and_tools_call():
    proc = subprocess.Popen(
        [sys.executable, "-m", "orbitguard_mcp", "--root", str(ROOT)],
        cwd=str(ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    try:
        _send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-stdio", "version": "1.0"},
                },
            },
        )
        init = _recv(proc)
        assert init["id"] == 1
        assert init["result"]["protocolVersion"] == "2025-06-18"
        assert init["result"]["serverInfo"]["name"] == "sorofence"
        assert "tools" in init["result"]["capabilities"]

        _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

        _send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listed = _recv(proc)
        assert listed["id"] == 2
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert names == [
            "orbitguard_check_policy",
            "orbitguard_pay_x402",
            "orbitguard_capability",
            "orbitguard_capability_redteam",
            "orbitguard_scan_contract",
            "orbitguard_get_audit_log",
            "orbitguard_delegate_capability",
            "orbitguard_active_defense",
            "orbitguard_zk_budget_prove",
            "orbitguard_immune_check",
        ]
        scan_schema = listed["result"]["tools"][4]["inputSchema"]
        assert scan_schema["required"] == ["target"]

        # tools/call: GuardLint scan (offline, real contract source)
        _send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "orbitguard_scan_contract", "arguments": {"target": "orbitguard-policy"}},
            },
        )
        scan = _recv(proc)
        assert scan["id"] == 3
        assert scan["result"]["isError"] is False
        assert scan["result"]["structuredContent"]["risk"] == {"score": 0, "grade": "A"}
        assert scan["result"]["structuredContent"]["rule_count"] == 20
        assert "grade A" in scan["result"]["content"][0]["text"]

        # tools/call: audit log from the recorded x402 session evidence (offline)
        _send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "orbitguard_get_audit_log", "arguments": {"outcome": "settled", "limit": 5}},
            },
        )
        audit = _recv(proc)
        assert audit["id"] == 4
        entries = audit["result"]["structuredContent"]["entries"]
        assert len(entries) == 5 and all(e["verified"] for e in entries)

        # tools/call: snapshot policy check against the recorded deployment (offline)
        _send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "orbitguard_check_policy",
                    "arguments": {
                        "agent": "agent-research",
                        "merchant": "merchant-unlisted",
                        "amount_xlm": "1",
                        "mode": "snapshot",
                    },
                },
            },
        )
        policy = _recv(proc)
        assert policy["id"] == 5
        assert policy["result"]["isError"] is False
        assert policy["result"]["structuredContent"]["approved"] is False
        assert policy["result"]["structuredContent"]["reason"] == "MerchantNotAllowed"

        # unknown tool -> JSON-RPC error, server keeps serving
        _send(proc, {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "nope"}})
        err = _recv(proc)
        assert err["id"] == 6 and err["error"]["code"] == INVALID_PARAMS

        _send(proc, {"jsonrpc": "2.0", "id": 7, "method": "ping"})
        assert _recv(proc)["id"] == 7
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()
            proc.wait(timeout=5)
        stderr = proc.stderr.read() if proc.stderr is not None else ""
    assert proc.returncode == 0
    assert "sorofence" in stderr  # diagnostics stay on stderr, never on stdout


def test_module_version_flag():
    result = subprocess.run(
        [sys.executable, "-m", "orbitguard_mcp", "--version"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "sorofence 1.0.0"


def test_check_policy_snapshot_resolves_ids_against_the_queried_deployment():
    """contract_id selects the deployment's account table, not the default one."""
    rehearsal = json.loads((ROOT / "deploy" / "rehearsal-evidence.json").read_text(encoding="utf-8"))
    contract_id = rehearsal["contract_id"]
    service = _service(DownRpc())
    result, _ = service.check_policy(
        {
            "agent": "agent-research",
            "merchant": "merchant-data-api",
            "amount_xlm": "0.1",
            "mode": "snapshot",
            "contract_id": contract_id,
        }
    )
    assert result["ok"] is True
    assert result["contract_id"] == contract_id
    # Resolved to the rehearsal deployment's accounts, not the x402-session addresses.
    assert result["agent"] == rehearsal["accounts"]["agent_research"]
    assert result["merchant"] == rehearsal["accounts"]["merchant_data_api"]
    assert result["reason"] == "AmountExceedsDailyLimit"  # same rehearsal snapshot as the default agent budget
    assert result["reason"] not in ("MerchantNotAllowed", "AgentNotRegistered")


# ---------------------------------------------------------------------------
# Tool units: orbitguard_capability + orbitguard_capability_redteam
# ---------------------------------------------------------------------------


def test_capability_tool_mint_inspect_redeem_swap_replay_and_revoke():
    service = _service(StubRpc())
    minted, mint_text = service.capability({"action": "mint", "resource": "market-intel", "max_amount_xlm": "1.5"})
    assert minted["ok"] is True and minted["status"] == "active"
    cap_id = minted["cap_id"]
    assert len(cap_id) == 64
    assert minted["capability"]["intent_hash"] == minted["intent_hash"]
    assert minted["intent"]["resource"] == "market-intel" and minted["amount_xlm"] == "1.5"
    assert "minted capability" in mint_text

    inspected, _ = service.capability({"action": "inspect", "cap_id": cap_id})
    assert inspected["status"] == "active" and inspected["nullifier"] is None
    assert inspected["capability"]["max_amount"] == "15000000"

    # Same-merchant intent swap under the capability cap.
    swapped, swap_text = service.capability(
        {
            "action": "redeem",
            "cap_id": cap_id,
            "attempt_resource": "threat-feed",
            "attempt_max_unit_price_xlm": "4",
            "amount_xlm": "1.5",
        }
    )
    assert swapped["receipt"]["approved"] is False and swapped["receipt"]["reason"] == "IntentMismatch"
    assert swapped["intent_matches_capability"] is False
    assert {f["field"] for f in swapped["intent_diff"]["fields"]} == {"resource", "max_unit_price"}
    assert swapped["status"] == "active" and swapped["nullifier"] is None
    assert "IntentMismatch" in swap_text and "intent diff" in swap_text

    # Exact authorized redemption succeeds once, then replay is denied.
    ok, _ = service.capability({"action": "redeem", "cap_id": cap_id, "amount_xlm": "1.5"})
    assert ok["receipt"]["approved"] is True
    assert ok["status"] == "consumed" and ok["nullifier"] is not None
    replay, replay_text = service.capability({"action": "redeem", "cap_id": cap_id, "amount_xlm": "1.5"})
    assert replay["receipt"]["reason"] == "CapabilityReplayed" and "CapabilityReplayed" in replay_text

    # Cross-agent hijack, amount above cap, revoke and missing capability.
    minted2, _ = service.capability({"action": "mint", "task_id": "second-order", "resource": "threat-feed", "max_amount_xlm": "1.5"})
    cap2 = minted2["cap_id"]
    hijack, _ = service.capability({"action": "redeem", "cap_id": cap2, "agent": "agent-outreach"})
    assert hijack["receipt"]["reason"] == "CapabilityAgentMismatch"
    over, _ = service.capability({"action": "redeem", "cap_id": cap2, "amount_xlm": "4"})
    assert over["receipt"]["reason"] == "CapabilityAmountExceeds"
    revoked, _ = service.capability({"action": "revoke", "cap_id": cap2})
    assert revoked["status"] == "revoked" and revoked["capability"]["active"] is False
    after_revoke, _ = service.capability({"action": "redeem", "cap_id": cap2})
    assert after_revoke["receipt"]["reason"] == "CapabilityRevoked"
    missing, missing_text = service.capability({"action": "redeem", "cap_id": "0" * 64})
    assert missing["ok"] is False and missing["error"] == "capability_not_found"
    assert "capability_not_found" in missing_text

    with pytest.raises(ToolError):
        service.capability({"action": "burn"})
    with pytest.raises(ToolError):
        service.capability({"action": "mint", "max_amount_xlm": "0"})
    with pytest.raises(ToolError):
        service.capability({"action": "mint", "expiry_offset_ledgers": 0})


def test_capability_redteam_tool_runs_all_or_one_scenario():
    service = _service(StubRpc())
    structured, text = service.capability_redteam({"scenario": "all"})
    assert structured["ok"] is True
    assert structured["summary"] == {"total": 5, "blocked": 5, "bypassed": 0, "block_rate": 1.0}
    assert [s["id"] for s in structured["scenarios"]] == ["RT-12", "RT-13", "RT-14", "RT-15", "RT-16"]
    assert all(s["outcome"] == "blocked" for s in structured["scenarios"])
    assert "5/5 capability scenarios blocked" in text
    assert structured["scenarios"][0]["evidence"]["intent_diff"]["matches"] is False

    one, one_text = service.capability_redteam({"scenario": "RT-13"})
    assert [s["id"] for s in one["scenarios"]] == ["RT-13"]
    assert "1/1 capability scenarios blocked" in one_text
    with pytest.raises(ToolError):
        service.capability_redteam({"scenario": "RT-01"})


def test_delegation_reports_only_new_cascades():
    service = _service(StubRpc())
    for index in range(2):
        root, _ = service.capability({"action": "mint", "task_id": f"order-{index}", "expiry_offset_ledgers": 7})
        service.delegate_capability({"action": "enable"})
        child, _ = service.delegate_capability({"action": "delegate", "task_id": f"child-{index}"})
        assert child["child"]["expiry_ledger"] == root["ledger"] + 7
        parent, _ = service.delegate_capability({"action": "inspect"})
        assert parent["capability"]["max_amount"] == child["parent_remaining_amount"] == str(XLM)
        grandchild, _ = service.delegate_capability({
            "action": "delegate", "parent_cap_id": child["child_cap_id"],
            "sub_agent": "agent-research", "child_max_amount_xlm": "0.25", "task_id": "grandchild",
        })
        revoked, _ = service.delegate_capability({"action": "revoke_root"})
        assert grandchild["error"] == "SelfDelegationNotAllowed"
        assert revoked["cascaded_children"] == [child["child_cap_id"]]
    repeated, _ = service.delegate_capability({"action": "revoke_root"})
    assert repeated["cascaded_children"] == []


def test_mcp_delegate_and_active_defense_tools(monkeypatch):
    service = _service(StubRpc())
    minted, _ = service.capability({"action": "mint", "resource": "market-intel", "max_amount_xlm": "3"})
    root_id = minted["cap_id"]

    with monkeypatch.context() as patch:
        accounts = dict(service._accounts_for(service._default_contract()))
        accounts.pop("owner", None)
        patch.setattr(service, "_accounts_for", lambda contract: accounts)
        for action in ("configure_breaker", "clear_quarantine"):
            result, _ = service.active_defense({"action": action})
            assert result["error"] == "missing_owner"
    en, _ = service.delegate_capability({"action": "enable", "parent_cap_id": root_id, "max_depth": 2})
    assert en["ok"] is True and en["delegation"]["max_depth"] == 2

    deleg, _ = service.delegate_capability(
        {"action": "delegate", "parent_cap_id": root_id, "sub_agent": "agent-outreach", "child_max_amount_xlm": "1"}
    )
    assert deleg["ok"] is True
    assert deleg["parent_remaining_amount"] == str(2 * XLM)

    rev, _ = service.delegate_capability({"action": "revoke_root", "parent_cap_id": root_id})
    assert deleg["child_cap_id"] in rev["cascaded_children"]

    # Active defense: canary trap + instant quarantine + cryptographic audit hash-chain verification.
    armed, _ = service.active_defense({"action": "register_canary", "agent": "agent-research", "amount_xlm": "1"})
    assert armed["ok"] is True
    probed, _ = service.active_defense({"action": "probe_canary", "cap_id": armed["cap_id"]})
    assert probed["receipt"]["reason"] == "CanaryTriggered"
    assert probed["circuit_breaker"]["quarantined"] is True
    assert probed["funds_moved"] == "0"

    verified, _ = service.active_defense({"action": "verify_audit_chain"})
    assert verified["ok"] is True
    assert verified["verification"]["ok"] is True
    assert verified["head"]["seq"] >= 2

    cleared, _ = service.active_defense({"action": "clear_quarantine", "agent": "agent-research"})
    assert cleared["circuit_breaker"]["quarantined"] is False


def test_public_catalog_names_the_live_mode_exception():
    from orbitguard_mcp.tools import mcp_catalog

    info = mcp_catalog()
    assert "live_testnet" in info["safety_scope"]
    assert not any(info["safety"].values())


def test_registry_recording_scope():
    recovery = json.loads((ROOT / "deploy/registry-immune-onchain-proof.json").read_text(encoding="utf-8"))
    quorum = json.loads((ROOT / "deploy/registry-quorum-onchain-proof.json").read_text(encoding="utf-8"))
    target = recovery["actors"]["attacker_merchant"]
    rpc = StubRpc()
    server = McpServer(_service(rpc))

    def query(**args):
        request = _rpc("tools/call", {"name": "orbitguard_immune_check", "arguments": args})
        result = server.handle(request)["result"]
        return result["structuredContent"], result["content"][0]["text"]

    reported, text = query(target=target)
    assert reported["mode"] == "recorded" and reported["blocked_now"] is None
    assert reported["flagged_in_v10_proof"] is True and "later cleared" in text
    assert reported["quorum"] == 1 and reported["live_cross_contract_steps"] == 5
    assert reported["last_ledger"] == recovery["steps"][-1]["ledger"]
    other, _ = query(target=MERCHANT_DATA_API)
    assert other["flagged_in_v10_proof"] is False and other["blocked_now"] is None

    second, text = query(target=target, registry_id=quorum["contracts"]["immune_registry"]["contract_id"])
    assert second["quorum"] == 2 and second["live_cross_contract_steps"] == 4
    assert second["first_ledger"] == quorum["steps"][0]["ledger"]
    assert second["flagged_in_v10_proof"] is None and "Current block status unknown" in text
    assert second["target_hash"] == reported["target_hash"]
    unknown, _ = query(registry_id=recovery["contracts"]["org_d_policy"]["contract_id"])
    assert unknown["error"] == "no_registry_evidence" and unknown["blocked_now"] is None
    assert not rpc.calls


def test_registry_requires_local_evidence(tmp_path):
    service = _service(StubRpc(), root=tmp_path)
    args = {"target": MERCHANT_DATA_API}
    assert service.immune_check(args)[0]["error"] == "no_registry_evidence"
    path = Path("deploy/registry-immune-onchain-proof.json")
    (tmp_path / path).parent.mkdir()
    doc = json.loads((ROOT / path).read_text(encoding="utf-8"))
    for invalid in ([], {**doc, "steps": doc["steps"][:-1]}, {**doc, "network": "other"}):
        (tmp_path / path).write_text(json.dumps(invalid), encoding="utf-8")
        assert service.immune_check(args)[0]["error"] == "no_registry_evidence"
    (tmp_path / path).write_text(json.dumps(doc), encoding="utf-8")
    selected, _ = service.immune_check(args)
    assert selected["v10_collective_immune_verified"] is True
    assert selected["v10_federated_quorum2_verified"] is False


def test_mcp_previews_hide_provider_errors():
    service = _service(DownRpc())
    policy = service.check_policy({"agent": AGENT_RESEARCH, "merchant": MERCHANT_DATA_API, "amount_xlm": "1"})
    preview = service.pay_x402({"resource": "market-intel"})
    assert policy[0]["error"] == "rpc_unavailable"
    assert preview[0]["reason"] == "PolicyUnavailable" and not preview[0]["approved"]
    assert "PREFLIGHT UNAVAILABLE" in preview[1]
    assert "simulated outage" not in json.dumps([policy, preview])


@pytest.mark.parametrize("field,value", [
    ("limit_units", 0), ("spent_before_units", 65536), ("spend_amount_units", 65536),
    ("spent_before_units", -1), ("spend_amount_units", True),
])
def test_budget_arguments_match_schema(field, value):
    service = _service(DownRpc())
    args = {field: value}
    with pytest.raises(ToolError, match=field) as exc:
        service.zk_budget_prove(args)
    assert exc.value.protocol
    params = {"name": "orbitguard_zk_budget_prove", "arguments": args}
    assert McpServer(service).handle(_rpc("tools/call", params))["error"]["code"] == INVALID_PARAMS


def test_budget_decision_is_distinct_from_tool_failure(monkeypatch):
    server = McpServer(_service(DownRpc()))

    def check(amount):
        params = {"name": "orbitguard_zk_budget_prove", "arguments": {"spend_amount_units": amount}}
        return server.handle(_rpc("tools/call", params))["result"]

    for amount, remaining, status in [(60, 0, "verified"), (61, -1, "not_generated")]:
        result = check(amount)
        assert result["isError"] is False
        body = result["structuredContent"]
        assert body["approved"] is (remaining == 0)
        assert body["remaining_units"] == remaining
        assert body["proof_status"] == status

    monkeypatch.setattr("sorofence_core.zk_budget.verify_zk_budget_proof", lambda **kwargs: False)
    failed = check(60)
    assert failed["isError"] is True
    assert failed["structuredContent"]["approved"] is False
    assert failed["structuredContent"]["error"] == "ZkProofInvalid"


def test_mcp_zk_budget_and_immune_check_tools():
    service = _service(StubRpc())

    # 1. Valid BN254 ZK proof (4.0 + 5.0 <= hidden 10.0 XLM) -> verified
    zk_ok, zk_text = service.zk_budget_prove(
        {"limit_units": 100, "spent_before_units": 40, "spend_amount_units": 50}
    )
    assert zk_ok["ok"] is True
    assert zk_ok["approved"] is True
    assert zk_ok["plaintext_budget_bytes_onchain"] == 0
    assert "16-bit" in zk_text and "VERIFIED" in zk_text
    maximum, _ = service.zk_budget_prove({"limit_units": 65535, "spent_before_units": 65534, "spend_amount_units": 1})
    assert maximum["approved"] and maximum["bit_width"] == 16
    with pytest.raises(ToolError):
        service.zk_budget_prove({"limit_units": 65536})

    # 2. Over-budget attempt (9.0 + 2.0 > hidden 10.0 XLM) -> denied
    zk_deny, _ = service.zk_budget_prove(
        {"limit_units": 100, "spent_before_units": 90, "spend_amount_units": 20}
    )
    assert zk_deny["ok"] is True
    assert zk_deny["approved"] is False
    assert zk_deny["reason"] == "AmountExceedsDailyLimit"

    # 3. Collective Immune System check computes SF_THREAT_V1 hash and reports + Quorum=2 proofs
    imm, imm_text = service.immune_check({"target": "merchant-data-api"})
    assert imm["ok"] is True
    assert len(imm["target_hash"]) == 64
    assert imm["v10_collective_immune_verified"] is True
    assert imm["v10_federated_quorum2_verified"] is True
    assert "SoroFenceImmuneRegistry" in imm_text


def test_audit_mcp_cap_id_default_null_validation_and_nested_batch():
    service = _service(StubRpc())
    server = McpServer(service)

    # 1. orbitguard_capability inspect defaults cap_id to last minted capability
    minted, _ = service.capability({"action": "mint", "resource": "market-intel", "max_amount_xlm": "1.5"})
    inspected, _ = service.capability({"action": "inspect"})
    assert inspected["cap_id"] == minted["cap_id"]

    # 2. null integer argument rejected as -32602 Invalid params (never -32603 TypeError)
    resp = server.handle(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "orbitguard_zk_budget_prove", "arguments": {"limit_units": None}},
        }
    )
    assert resp["error"]["code"] == -32602

    # 3. Nested batch array rejected as -32600 (no recursion DoS)
    nested = server.handle([[{"jsonrpc": "2.0", "id": 1, "method": "ping"}]])
    assert isinstance(nested, list) and nested[0]["error"]["code"] == -32600


def test_check_policy_and_get_audit_log_use_only_explicit_root(tmp_path):
    service = _service(DownRpc(), root=tmp_path)
    assert service._default_contract() is None
    assert service.get_audit_log({})[0]["ok"] is False
    path = Path("deploy/x402-session-evidence.json")
    evidence = json.loads((ROOT / path).read_text(encoding="utf-8"))
    evidence["snapshot"]["paused"] = True
    evidence["generated_at"] = "2026-01-01T00:00:00Z"
    (tmp_path / path).parent.mkdir()
    (tmp_path / path).write_text(json.dumps(evidence), encoding="utf-8")
    decision, _ = service.check_policy(
        {"agent": "agent-research", "merchant": "merchant-data-api", "amount_xlm": "1", "mode": "snapshot"}
    )
    assert decision["contract_id"] == evidence["contract_id"]
    assert decision["reason"] == "VaultPaused"
    assert service.get_audit_log({})[0]["generated_at"] == evidence["generated_at"]


def test_client_config_launches_from_another_directory(tmp_path):
    output = subprocess.check_output(
        [sys.executable, "-m", "orbitguard_mcp", "--print-config", "--root", str(tmp_path)],
        cwd=ROOT, text=True, timeout=30,
    )
    config = json.loads(output)["mcpServers"]["sorofence"]
    assert config["command"] == sys.executable
    assert config["env"] == {"PYTHONPATH": str(ROOT), "SOROFENCE_ROOT": str(tmp_path.resolve())}

    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": LATEST_PROTOCOL_VERSION}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "orbitguard_get_audit_log", "arguments": {}}},
    ]
    replies = subprocess.check_output(
        [config["command"], *config["args"]],
        input="".join(json.dumps(message) + "\n" for message in messages),
        env={**os.environ, **config["env"]}, cwd=tmp_path, text=True, encoding="utf-8", timeout=30,
    )
    init, listing, audit = [json.loads(line)["result"] for line in replies.splitlines()]
    assert init["serverInfo"]["name"] == "sorofence"
    assert {tool["name"] for tool in listing["tools"]} == set(TOOLS_BY_NAME)
    assert audit["isError"] is True  # The selected empty directory has no bundled receipts.


@pytest.mark.parametrize("field,value", [("task_id", " "), ("resource", " "), ("task_id", "\ud800")])
def test_invalid_capability_text_is_protocol_error_without_allocating_id(field, value):
    service = _service(StubRpc())
    server = McpServer(service)
    reply = server.handle(_rpc("tools/call", {"name": "orbitguard_capability", "arguments": {"action": "mint", field: value}}))
    assert reply["error"]["code"] == INVALID_PARAMS
    assert service._capability_counter == 0
    assert service._last_capability_id is None


def test_disabling_a_tripped_breaker_records_the_vault_owner():
    service = _service(StubRpc())
    armed, _ = service.active_defense({"action": "register_canary", "agent": "agent-research", "amount_xlm": "1"})
    probed, _ = service.active_defense({"action": "probe_canary", "cap_id": armed["cap_id"]})
    assert probed["circuit_breaker"]["quarantined"] is True
    service.active_defense({"action": "configure_breaker", "agent": "agent-research", "max_consecutive_denials": 0})
    owner = service._accounts_for(service._default_contract())["owner"]
    assert service._capability_state().audit_chain_entries[-1]["merchant"] == owner


def test_mcp_rejects_new_ids_for_a_previously_issued_order():
    from concurrent.futures import ThreadPoolExecutor

    service = _service(StubRpc())
    args = {"action": "mint", "task_id": "original"}
    with ThreadPoolExecutor(max_workers=5) as pool:
        replies = list(pool.map(lambda _: service.capability(args)[0], range(10)))
    first, = [item for item in replies if item["ok"]]
    assert {item["cap_id"] for item in replies} == {first["cap_id"]}
    service.capability({"action": "revoke", "cap_id": first["cap_id"]})
    other, _ = service.capability({**args, "cap_id": "ab" * 32, "resource": "another"})
    assert other["error"] == "order_already_issued" and other["cap_id"] == first["cap_id"]
