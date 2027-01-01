"""Owner approval queue (escalation) and audit export tests (offline, fake RPC)."""

from __future__ import annotations

import csv
import hashlib
import io
import json

import pytest
from fastapi.testclient import TestClient
from stellar_sdk import StrKey

from console.app import SimulationRuntime, create_app
from console.app import TestnetRuntime as RecordedRuntime
from console.audit import CSV_COLUMNS, list_audit_receipts, receipts_to_csv
from console.escalation import (
    ESCALATABLE_REASONS,
    EscalationError,
    EscalationQueue,
    propose_policy_change,
)
from console.live import LiveRpcService
from console.preflight import Policy, evaluate_rules
from console.tests.fakes import (
    AGENT_ADDR,
    CONTRACT,
    MERCHANT_ADDR,
    OWNER,
    FakeRpc,
    make_evidence,
)
from x402_demo.agent import DirectTransport, run_scenario
from x402_demo.catalog import X402Config
from x402_demo.merchant import MerchantService
from x402_demo.registry import X402State

XLM = 10_000_000
NOW = 1_797_945_000
DAY = NOW // 86_400


class Clock:
    def __init__(self, now: float = float(NOW)):
        self.now = now

    def __call__(self) -> float:
        return self.now


def _snapshot(*, spent_today: int = 0, expires_at: int = 0) -> dict:
    return {
        "title": "test snapshot",
        "title_ko": "test snapshot",
        "paused": False,
        "now": NOW,
        "day": DAY,
        "vault_balance": str(20 * XLM),
        "stats": {},
        "agents": [
            {
                "id": "agent-research",
                "address": AGENT_ADDR["agent-research"],
                "status": "active",
                "policy": {
                    "active": True,
                    "per_tx_limit": str(5 * XLM),
                    "daily_limit": str(10 * XLM),
                    "allowed_merchants": ["merchant-data-api", "merchant-compute"],
                    "expires_at": expires_at,
                },
                "spent_today": str(spent_today),
                "daily_remaining": str(max(10 * XLM - spent_today, 0)),
                "day": DAY,
            },
            {
                "id": "agent-outreach",
                "address": AGENT_ADDR["agent-outreach"],
                "status": "revoked",
                "policy": {
                    "active": False,
                    "per_tx_limit": str(2 * XLM),
                    "daily_limit": str(4 * XLM),
                    "allowed_merchants": ["merchant-email-api"],
                    "expires_at": 0,
                },
                "spent_today": "0",
                "daily_remaining": "0",
                "day": DAY,
            },
        ],
        "merchants": [
            {"id": "merchant-data-api", "label": "Data API", "label_ko": "데이터 API"},
            {"id": "merchant-unlisted", "label": "Unlisted merchant", "label_ko": "미등록 가맹점"},
        ],
    }


def _evidence_with_snapshot(**snapshot_kwargs):
    evidence = make_evidence()
    evidence["snapshot"] = _snapshot(**snapshot_kwargs)
    return evidence


def _env(evidence: dict | None = None, *, clock: Clock | None = None):
    evidence = evidence or _evidence_with_snapshot()
    rpc = FakeRpc(evidence)
    config = X402Config.from_evidence(evidence, source="test")
    clock = clock or Clock()
    state = X402State(ttl_seconds=300, clock=clock, db_path=":memory:")
    service = MerchantService(config, rpc=rpc, state=state, clock=clock)
    live = LiveRpcService(rpc, ttl_seconds=60, clock=lambda: 0.0)
    app = create_app(runtime=SimulationRuntime(), x402_service=service, live_service=live, db_path=":memory:")
    return {
        "app": app,
        "client": TestClient(app),
        "service": service,
        "config": config,
        "rpc": rpc,
        "clock": clock,
        "console": app.state.console,
    }


# ---------------------------------------------------------------------------
# Proposal builder
# ---------------------------------------------------------------------------

BASE_CONTEXT = {
    "policy": {
        "active": True,
        "per_tx_limit": str(5 * XLM),
        "daily_limit": str(10 * XLM),
        "allowed_merchants": [MERCHANT_ADDR["merchant-data-api"], MERCHANT_ADDR["merchant-compute"]],
        "expires_at": 0,
    },
    "spent_day": DAY,
    "spent_today": 0,
    "now": NOW,
    "vault_balance": 20 * XLM,
}


def _propose(**overrides):
    args = {
        "reason": "MerchantNotAllowed",
        "policy": BASE_CONTEXT["policy"],
        "spent_day": DAY,
        "spent_today": 0,
        "now": NOW,
        "vault_balance": 20 * XLM,
        "merchant_address": MERCHANT_ADDR["merchant-unlisted"],
        "amount": 1 * XLM,
    }
    args.update(overrides)
    return propose_policy_change(**args)


def test_proposal_adds_unlisted_merchant_and_projects_approval():
    proposal = _propose()
    assert proposal is not None
    policy = proposal["policy"]
    assert MERCHANT_ADDR["merchant-unlisted"] in policy["allowed_merchants"]
    assert [c["field"] for c in proposal["changes"]] == ["allowed_merchants"]
    assert proposal["projected_decision"]["approved"] is True


def test_proposal_raises_per_tx_and_daily_limits_for_over_limit_spend():
    over_tx = _propose(
        reason="AmountExceedsPerTx",
        merchant_address=MERCHANT_ADDR["merchant-data-api"],
        amount=6 * XLM,
    )
    assert over_tx is not None
    assert over_tx["policy"]["per_tx_limit"] == str(6 * XLM)
    assert {c["field"] for c in over_tx["changes"]} == {"per_tx_limit"}
    assert over_tx["projected_decision"]["approved"] is True

    over_daily = _propose(
        reason="AmountExceedsDailyLimit",
        merchant_address=MERCHANT_ADDR["merchant-data-api"],
        spent_today=9 * XLM,
        amount=5 * XLM,
    )
    assert over_daily is not None
    assert over_daily["policy"]["daily_limit"] == str(14 * XLM)
    assert {c["field"] for c in over_daily["changes"]} == {"daily_limit"}
    assert over_daily["projected_decision"]["approved"] is True


def test_proposal_extends_expired_policy():
    expired = dict(BASE_CONTEXT["policy"], expires_at=NOW - 10)
    proposal = _propose(
        reason="PolicyExpired",
        policy=expired,
        merchant_address=MERCHANT_ADDR["merchant-data-api"],
        amount=1 * XLM,
    )
    assert proposal is not None
    assert proposal["policy"]["expires_at"] > NOW
    assert "expires_at" in {c["field"] for c in proposal["changes"]}
    assert proposal["projected_decision"]["approved"] is True


def test_proposal_rejects_non_escalatable_or_impossible_cases():
    assert _propose(reason="VaultPaused") is None
    assert _propose(reason="AgentRevoked") is None
    assert _propose(reason="AgentNotRegistered", policy=None) is None
    # Vault balance short: update_policy alone cannot approve the spend.
    assert _propose(merchant_address=MERCHANT_ADDR["merchant-data-api"], amount=5 * XLM, vault_balance=1 * XLM) is None
    # Allowlist full (32 merchants): do not silently drop or exceed the cap.
    full = dict(BASE_CONTEXT["policy"])
    full["allowed_merchants"] = [
        StrKey.encode_ed25519_public_key(hashlib.sha256(f"allowlist-{i}".encode()).digest()) for i in range(32)
    ]
    assert _propose(policy=full, merchant_address=MERCHANT_ADDR["merchant-data-api"]) is None


# ---------------------------------------------------------------------------
# Queue mechanics
# ---------------------------------------------------------------------------

def _denial(**overrides):
    data = {
        "source": "x402",
        "resource_id": "partner-feed",
        "agent_id": "agent-research",
        "agent_address": AGENT_ADDR["agent-research"],
        "merchant_id": "merchant-unlisted",
        "merchant_address": MERCHANT_ADDR["merchant-unlisted"],
        "merchant_label": "Partner feed",
        "amount": 1 * XLM,
        "amount_xlm": "1",
        "reason": "MerchantNotAllowed",
        "tx_hash": "ab" * 32,
    }
    data.update(overrides)
    return data


def test_queue_creates_dedupes_and_transitions_items():
    queue = EscalationQueue(clock=Clock(), db_path=":memory:")
    first = queue.create_from_denial(_denial(), BASE_CONTEXT)
    assert first["outcome"] == "escalated"
    item = first["item"]
    assert item["status"] == "open"
    assert item["proposal"]["action"] == "update_policy"
    assert item["proposal"]["params"]["agent"] == AGENT_ADDR["agent-research"]
    assert item["reason"] == "MerchantNotAllowed"
    assert item["policy_source"] is None

    again = queue.create_from_denial(_denial(), BASE_CONTEXT)
    assert again["outcome"] == "escalated" and again["deduplicated"] is True
    assert again["item"]["id"] == item["id"]
    assert queue.list_items()["total"] == 1

    prepared = queue.mark_prepared(item["id"], {"owner": OWNER, "xdr": "AAAA", "method": "update_policy"})
    assert prepared["status"] == "prepared"
    resolved = queue.resolve(item["id"], tx_hash="cd" * 32, note="signed in Freighter")
    assert resolved["status"] == "resolved"
    assert queue.create_from_denial(_denial(), BASE_CONTEXT)["outcome"] == "already_reviewed"
    assert resolved["resolution"]["tx_hash"] == "cd" * 32
    with pytest.raises(EscalationError) as exc:
        queue.mark_prepared(item["id"], {"owner": OWNER})
    assert exc.value.code == "escalation_closed"

    not_escalatable = queue.create_from_denial(_denial(reason="AgentRevoked"), BASE_CONTEXT)
    assert not_escalatable["outcome"] == "not_escalatable" and not_escalatable["item"] is None
    assert "MerchantNotAllowed" in ESCALATABLE_REASONS


# ---------------------------------------------------------------------------
# API: denial -> escalation -> prepare (stubbed) -> resolve
# ---------------------------------------------------------------------------

def test_x402_policy_denial_queues_escalation_and_prepare_endpoint(monkeypatch):
    env = _env()
    result = run_scenario(
        DirectTransport(env["service"]),
        env["config"],
        "rogue-unlisted",
        rpc=env["rpc"],
        merchant_service=env["service"],
    )
    assert result.http_status == 403
    listed = env["client"].get("/api/escalations").json()
    assert listed["total"] == 1
    item = listed["items"][0]
    assert item["status"] == "open"
    assert item["reason"] == "MerchantNotAllowed"
    assert item["agent_id"] == "agent-research"
    assert item["merchant_id"] == "merchant-unlisted"
    assert item["merchant_address"] == MERCHANT_ADDR["merchant-unlisted"]
    assert item["proposal"]["params"]["policy"]["allowed_merchants"][-1] == MERCHANT_ADDR["merchant-unlisted"]

    captured = {}

    def fake_prepare(*, contract_id, owner, action, params, rpc=None, rpc_url=None):
        captured.update({"contract_id": contract_id, "owner": owner, "action": action, "params": params})
        return {
            "ok": True,
            "contract_id": contract_id,
            "owner": owner,
            "action": action,
            "method": "update_policy",
            "summary": {"agent": params["agent"], "policy": params["policy"]},
            "network": "stellar:testnet",
            "network_passphrase": "Test SDF Network ; September 2015",
            "xdr": "AAAAunsigned",
        }

    monkeypatch.setattr("console.app.prepare_owner_tx", fake_prepare)

    other = StrKey.encode_contract(bytes(32))
    assert other != CONTRACT
    mismatch = env["client"].post(
        f"/api/escalations/{item['id']}/prepare", json={"owner": OWNER, "contract_id": other},
    )
    assert mismatch.status_code == 409 and mismatch.json()["detail"]["code"] == "contract_mismatch"
    assert not captured

    res = env["client"].post(
        f"/api/escalations/{item['id']}/prepare",
        json={"owner": OWNER, "contract_id": CONTRACT},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["item"]["status"] == "prepared"
    assert body["item"]["prepared"]["xdr"] == "AAAAunsigned"
    assert captured["action"] == "update_policy"
    assert captured["owner"] == OWNER
    assert captured["contract_id"] == CONTRACT
    assert captured["params"]["agent"] == AGENT_ADDR["agent-research"]

    resolved = env["client"].post(
        f"/api/escalations/{item['id']}/resolve",
        json={"tx_hash": "ef" * 32, "note": "signed and submitted"},
    )
    assert resolved.status_code == 200
    assert resolved.json()["item"]["status"] == "resolved"
    assert env["client"].post("/api/escalations/esc-missing/resolve", json={}).status_code == 404
    again = env["client"].post(f"/api/escalations/{item['id']}/resolve", json={"tx_hash": "ef" * 32})
    assert again.status_code == 409


def test_manual_escalation_endpoint_and_dismiss_and_validation():
    env = _env()
    client = env["client"]

    created = client.post(
        "/api/escalations",
        json={"agent_id": "agent-research", "merchant_id": "merchant-unlisted", "amount_xlm": "1"},
    )
    assert created.status_code == 200, created.text
    body = created.json()
    assert body["outcome"] == "escalated"
    item = body["item"]
    assert item["source"] == "console"
    assert item["policy_source"] == "simulation state" and item["contract_id"] is None
    assert item["proposal"]["projected_decision"]["spent_today"] == str(6 * XLM)
    for payload in ({"owner": OWNER}, {"owner": OWNER, "contract_id": CONTRACT}):
        preview = client.post(f"/api/escalations/{item['id']}/prepare", json=payload)
        assert preview.status_code == 409 and preview.json()["detail"]["code"] == "no_deployed_contract"
    assert item["amount"] == str(1 * XLM)

    bad_hash = client.post(f"/api/escalations/{item['id']}/resolve", json={"tx_hash": "zz"})
    assert bad_hash.status_code == 400
    assert bad_hash.json()["detail"]["code"] == "invalid_tx_hash"

    dismissed = client.post(f"/api/escalations/{item['id']}/dismiss", json={"note": "not now"})
    assert dismissed.status_code == 200
    assert dismissed.json()["item"]["status"] == "dismissed"

    approved = client.post(
        "/api/escalations",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "1"},
    ).json()
    assert approved["outcome"] == "approved" and approved["item"] is None

    bad_amount = client.post(
        "/api/escalations",
        json={"agent_id": "agent-research", "merchant_id": "merchant-unlisted", "amount_xlm": "0"},
    )
    assert bad_amount.status_code == 422
    bad_agent = client.post(
        "/api/escalations",
        json={"agent_id": "BAD AGENT", "merchant_id": "merchant-unlisted", "amount_xlm": "1"},
    )
    assert bad_agent.status_code == 400
    unknown_prepare = client.post("/api/escalations/esc-missing/prepare", json={"owner": OWNER})
    assert unknown_prepare.status_code == 404
    unknown_dismiss = client.post("/api/escalations/esc-missing/dismiss", json={})
    assert unknown_dismiss.status_code == 404

    reset = client.post("/api/escalations/reset").json()
    assert reset["ok"] is True and reset["total"] == 0


def test_missing_x402_snapshot_does_not_borrow_console_policy():
    env = _env()
    console = env["console"]
    console.runtime = RecordedRuntime(_evidence_with_snapshot())
    env["config"].evidence.pop("snapshot")
    assert console.escalation_context("agent-research")["policy"] is not None
    result = console.record_denial_escalation(_denial())
    assert result["outcome"] == "not_escalatable" and result["item"] is None
    assert console.escalations.list_items()["total"] == 0


def test_proposal_resets_yesterdays_agent_spend_like_preflight():
    evidence = _evidence_with_snapshot(spent_today=10 * XLM)
    evidence["snapshot"]["agents"][0]["day"] = DAY - 1
    app = create_app(runtime=RecordedRuntime(evidence), db_path=":memory:")
    with TestClient(app) as client:
        request = {"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "1"}
        assert client.post("/api/escalations", json=request).json()["outcome"] == "approved"
        request["merchant_id"] = "merchant-unlisted"
        item = client.post("/api/escalations", json=request).json()["item"]
        assert item["contract_id"] == CONTRACT
        assert [c["field"] for c in item["proposal"]["changes"]] == ["allowed_merchants"]
        assert item["proposal"]["projected_decision"]["daily_remaining"] == str(9 * XLM)


def test_escalation_context_uses_evidence_snapshot_and_maps_merchant_ids():
    env = _env()
    ctx = env["console"].escalation_context("agent-research", source="x402")
    assert ctx["policy_source"] == "test evidence snapshot"
    assert ctx["agent_address"] == AGENT_ADDR["agent-research"]
    assert set(ctx["policy"]["allowed_merchants"]) == {
        MERCHANT_ADDR["merchant-data-api"],
        MERCHANT_ADDR["merchant-compute"],
    }
    assert ctx["spent_today"] == 0
    assert ctx["vault_balance"] == 20 * XLM
    # Projected decision matches the real rule engine.
    decision = evaluate_rules(
        paused=ctx["paused"],
        policy=Policy.from_dict(ctx["policy"]),
        spent_day=ctx["spent_day"],
        spent_today=ctx["spent_today"],
        vault_balance=ctx["vault_balance"],
        now=ctx["now"],
        merchant=MERCHANT_ADDR["merchant-unlisted"],
        amount=1 * XLM,
    )
    assert decision.reason == "MerchantNotAllowed"


# ---------------------------------------------------------------------------
# Audit receipts
# ---------------------------------------------------------------------------

def test_audit_receipts_come_from_recorded_x402_session_evidence():
    payload = list_audit_receipts(status="all")
    assert payload["available"] is True
    assert payload["source"] in ("x402-session", "rehearsal")
    counts = payload["counts"]
    assert counts["total"] == 11
    assert counts["settled"] == 5
    assert counts["denied"] == 6
    assert counts["verified"] == 5
    assert len(payload["receipts"]) == 11
    settled = [row for row in payload["receipts"] if row["outcome"] == "settled"]
    assert all(row["verified"] and row["http_status"] == 200 for row in settled)
    assert all(row["policy_event"] == "SpendApproved" for row in settled)
    assert all(len(row["tx_hash"]) == 64 for row in settled)
    assert any(row["replays_blocked"] == 2 for row in settled)
    denied = [row for row in payload["receipts"] if row["outcome"] == "denied"]
    assert all(row["http_status"] == 403 and row["verified"] is False for row in denied)
    assert {row["reason"] for row in denied} >= {"MerchantNotAllowed", "AmountExceedsPerTx", "AgentRevoked"}

    settled_only = list_audit_receipts(status="settled")
    assert len(settled_only["receipts"]) == 5
    denied_only = list_audit_receipts(status="denied")
    assert len(denied_only["receipts"]) == 6
    # Unknown status falls back to all rather than failing.
    assert len(list_audit_receipts(status="bogus")["receipts"]) == 11


def test_audit_csv_export_has_header_and_every_receipt():
    payload = list_audit_receipts(status="all")
    text = receipts_to_csv(payload["receipts"])
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == 11
    assert tuple(rows[0].keys()) == CSV_COLUMNS
    assert sum(1 for row in rows if row["outcome"] == "settled") == 5
    assert all(row["verified"] in ("True", "False") for row in rows)


def test_audit_export_endpoints():
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:")
    client = TestClient(app)

    receipts = client.get("/api/audit/receipts?status=settled")
    assert receipts.status_code == 200
    assert len(receipts.json()["receipts"]) == 5

    csv_res = client.get("/api/audit/export?format=csv")
    assert csv_res.status_code == 200
    assert csv_res.headers["content-type"].startswith("text/csv")
    assert "attachment" in csv_res.headers["content-disposition"]
    assert "sorofence-audit-receipts.csv" in csv_res.headers["content-disposition"]
    parsed = list(csv.DictReader(io.StringIO(csv_res.text)))
    assert len(parsed) == 11 and tuple(parsed[0].keys()) == CSV_COLUMNS

    json_res = client.get("/api/audit/export?format=json&status=denied")
    assert json_res.status_code == 200
    assert json_res.headers["content-type"].startswith("application/json")
    body = json.loads(json_res.content)
    assert len(body["receipts"]) == 6
    assert body["counts"]["settled"] == 5

    bad = client.get("/api/audit/export?format=xml")
    assert bad.status_code == 400
    assert bad.json()["detail"]["code"] == "invalid_format"


# ---------------------------------------------------------------------------
# Red-team results and MCP catalog endpoints
# ---------------------------------------------------------------------------

def test_redteam_and_mcp_info_endpoints():
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:")
    client = TestClient(app)

    recorded = client.get("/api/redteam")
    assert recorded.status_code == 200
    payload = recorded.json()
    assert payload["available"] is True
    assert payload["summary"]["total"] == 28
    assert payload["summary"]["blocked"] == 27
    assert payload["summary"]["record_verified"] == 1
    assert payload["summary"]["partial"] == 0
    assert payload["summary"]["bypassed"] == 0
    assert len(payload["scenarios"]) == 28
    live = payload["live_testnet"]
    assert live["available"] is True
    assert live["source"] == "redteam/results/testnet_live.json"
    assert live["summary"]["total"] == 6 and live["summary"]["blocked"] == 6
    assert live["summary"]["sqlite_wal_mode"] == "wal"
    assert len(live["scenarios"]) == 6
    assert all(s["blocked"] and s["explorer_url"] for s in live["scenarios"])
    assert len(live["x402_replay"]) == 5

    fresh = client.post("/api/redteam/run").json()
    assert fresh["available"] is True
    assert fresh["summary"] == payload["summary"]
    assert [s["id"] for s in fresh["scenarios"]] == [s["id"] for s in payload["scenarios"]]
    assert fresh["live_testnet"]["contract_id"] == live["contract_id"]

    info = client.get("/api/mcp/info").json()
    assert info["server"]["name"] == "sorofence"
    assert info["server"]["transport"] == "stdio"
    assert info["server"]["entry_point"] == "orbitguard-mcp"
    assert [t["name"] for t in info["tools"]] == [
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
    assert info["safety"] == {
        "signs_transactions": False,
        "submits_transactions": False,
        "moves_funds": False,
        "holds_keys": False,
    }
    assert info["configs"]["claude_desktop"]["mcpServers"]["sorofence"]["args"] == ["-m", "orbitguard_mcp"]


def test_queue_capacity_preserves_pending_work():
    with pytest.raises(ValueError, match="max_items"):
        EscalationQueue(db_path=":memory:", max_items=0)
    with EscalationQueue(db_path=":memory:", max_items=2) as queue:
        def submit(n):
            return queue.create_from_denial(_denial(amount=n * XLM, amount_xlm=str(n), tx_hash=f"{n:064x}"), BASE_CONTEXT)

        first = submit(1)["item"]["id"]
        queue.mark_prepared(first, {"xdr": "demo"})
        second = submit(2)["item"]["id"]
        assert submit(1)["deduplicated"]
        assert submit(3)["outcome"] == "queue_full"
        assert queue.get(second)["status"] == "open"
        queue.dismiss(second)
        assert submit(2)["outcome"] == "already_reviewed"
        third = submit(3)["item"]["id"]
        assert submit(2)["outcome"] == "already_reviewed"
        assert queue.get(first)["prepared"]["xdr"] == "demo"
        assert {row["id"] for row in queue.list_items()["items"]} == {first, third}


def test_audit_requires_consistent_recorded_receipt(monkeypatch):
    from copy import deepcopy

    from console import audit

    _, source = audit.load_audit_source()
    original = next(row for row in source["x402"]["scenarios"] if row["http_status"] == 200)
    rows = [deepcopy(original) for _ in range(4)]
    rows[1].pop("receipt")
    rows[2]["amount"] = "1"
    rows[3]["checks"] = rows[3]["checks"][:1]
    monkeypatch.setattr(audit, "load_audit_source", lambda root=None: ("fixture", {**source, "x402": {"scenarios": rows}}))
    payload = list_audit_receipts()
    assert payload["counts"]["verified"] == 1
    assert all(row["policy_event"] == "" for row in payload["receipts"] if not row["created_at"])
    assert next(row["amount_xlm"] for row in payload["receipts"] if row["amount"] == "1") == "0.0000001"


def test_audit_export_includes_records_after_page_limit(monkeypatch):
    from console import audit

    rows = [{"ledger": i, "http_status": 403, "tx_hash": f"{i:064x}"} for i in range(1, 503)]
    monkeypatch.setattr(audit, "load_audit_source", lambda root=None: ("fixture", {"x402": {"scenarios": rows}}))
    with TestClient(create_app(db_path=":memory:")) as client:
        assert len(client.get("/api/audit/receipts?limit=500").json()["receipts"]) == 500
        json_rows = client.get("/api/audit/export?format=json").json()["receipts"]
        csv_rows = list(csv.DictReader(io.StringIO(client.get("/api/audit/export?format=csv").text)))
    assert len(json_rows) == len(csv_rows) == 502
    assert csv_rows[-1]["tx_hash"] == json_rows[-1]["tx_hash"] == rows[-1]["tx_hash"]


def test_audit_empty_rehearsal_is_not_a_receipt_source(monkeypatch):
    from console import audit

    monkeypatch.setattr(audit, "load_x402_session_evidence", lambda root=None: None)
    monkeypatch.setattr(audit, "load_rehearsal_evidence", lambda root=None: {"transactions": []})
    assert list_audit_receipts()["available"] is False


def test_proposal_must_be_valid_for_policy_update_at_same_second():
    policy = BASE_CONTEXT["policy"]
    assert _propose(policy={**policy, "expires_at": NOW}) is None
    assert _propose(policy={**policy, "expires_at": NOW + 1}) is not None
    assert _propose(policy={**policy, "expires_at": 1 << 64}) is None
    assert _propose(policy={**policy, "active": "false"}) is None


def test_escalation_display_amount_uses_integer_stroops():
    with EscalationQueue(db_path=":memory:") as queue:
        item = queue.create_from_denial(_denial(amount=1, amount_xlm="1"), BASE_CONTEXT)["item"]
        assert item["amount"] == "1"
        assert item["amount_xlm"] == "0.0000001"


def test_queue_reuses_only_matching_contract_policy_and_projection(tmp_path):
    path = tmp_path / "queue.sqlite"
    a = {**BASE_CONTEXT, "contract_id": CONTRACT}
    b = {**a, "contract_id": "other-vault"}
    changed = {**a, "policy": {**a["policy"], "daily_limit": str(12 * XLM)}}
    contexts = [a, b, changed, {**a, "spent_today": XLM}, {**a, "now": NOW + 86400}]
    with EscalationQueue(clock=Clock(), db_path=path) as queue:
        items = [queue.create_from_denial(_denial(), ctx)["item"] for ctx in contexts]
        assert len({item["id"] for item in items}) == len(contexts)
        queue.mark_prepared(items[1]["id"], {"owner": OWNER, "method": "update_policy"})
    with EscalationQueue(clock=Clock(), db_path=path) as queue:
        for item, ctx in zip(items, contexts, strict=True):
            again = queue.create_from_denial(_denial(), ctx)
            assert again["deduplicated"] is True
            assert again["item"]["id"] == item["id"]
        assert queue.list_items()["total"] == len(contexts)
