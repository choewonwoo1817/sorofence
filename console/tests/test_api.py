"""API, simulation runtime and evidence tests for the SoroFence console."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from console.app import ROOT, UI_DIST_DIR, SimulationRuntime, create_app, to_base_units
from console.app import TestnetRuntime as LiveRuntime
from console.evidence import (
    PENDING_EVIDENCE,
    decisions_from_evidence,
    load_submission_evidence,
    summarize_evidence,
)
from console.preflight import DENY_REASONS

XLM = 10_000_000


@pytest.fixture()
def client():
    # Always exercise the deterministic simulation runtime in tests.
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:")
    with TestClient(app) as active:
        yield active


@pytest.mark.parametrize(("path", "field"), [
    ("preflight", "agent_id"),
    ("x402/demo/run", "scenario"),
    ("owner/prepare", "owner"),
    ("owner/submit", "signed_xdr"),
    ("escalations", "agent_id"),
    ("escalations/demo/prepare", "owner"),
    ("escalations/demo/resolve", "note"),
    ("escalations/demo/dismiss", "note"),
    ("capabilities/mint", "agent_id"),
    ("capabilities/demo/redeem", "attempt_resource"),
    ("capabilities/demo/delegate", "sub_agent_id"),
])
def test_validation_errors_are_utf8_without_echoing_input(client, path, field):
    response = client.post("/api/" + path, content=json.dumps({field: "private-input\ud800"}),
                           headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert "private-input" not in response.content.decode("utf-8")
    assert any(error["loc"] == ["body", field] for error in response.json()["detail"])


# ---------------------------------------------------------------------------
# Static UI & health
# ---------------------------------------------------------------------------


def test_health_and_index_serves_react_spa(client):
    health = client.get("/api/health").json()
    assert health["status"] == "ok"
    assert health["mode"] == "simulation"
    assert health["parity"]["total"] == health["parity"]["passed"] >= 26
    # The default app is configured with the x402 merchant when deployment evidence exists.
    assert health["x402"] is not None
    assert health["x402"]["resources"] == 11

    index = client.get("/")
    assert index.status_code == 200
    assert "SoroFence Console" in index.text
    assert '<div id="root"></div>' in index.text
    assert "/assets/" in index.text

    import re

    js_match = re.search(r'src="(/assets/[^"]+\.js)"', index.text)
    css_match = re.search(r'href="(/assets/[^"]+\.css)"', index.text)
    assert js_match and css_match
    js = client.get(js_match.group(1))
    assert js.status_code == 200
    assert "SoroFence" in js.text
    css = client.get(css_match.group(1))
    assert css.status_code == 200
    assert "--accent" in css.text


def test_console_distributes_third_party_notices(client):
    path = "/assets/third-party-notices.txt"
    assert f'<link rel="license" href="{path}"' in client.get("/").text
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    for marker in (
        "The Inter Project Authors", "The JetBrains Mono Project Authors",
        "Lucide Contributors", "Facebook, Inc.", "Stellar Development Foundation",
        "Apache License", "END OF TERMS AND CONDITIONS",
    ):
        assert marker in response.text


def test_spa_entry_is_available_at_both_paths(client):
    for path in ("/", "/index.html"):
        page = client.get(path)
        assert page.status_code == 200
        assert page.content == (UI_DIST_DIR / "index.html").read_bytes()


def test_react_ui_sources_and_i18n_dictionaries():
    import re

    ui = ROOT / "console" / "ui"
    pkg = json.loads((ui / "package.json").read_text(encoding="utf-8"))
    assert "react" in pkg["dependencies"]
    assert "vite" in pkg["devDependencies"]
    assert "typescript" in pkg["devDependencies"]
    assert "@stellar/varial-sdk" in pkg["dependencies"]
    for component in ("Overview", "X402Lab", "GuardLintView", "WalletControl", "DecisionTable", "Shell", "primitives"):
        assert (ui / "src" / "components" / f"{component}.tsx").exists()
    assert (UI_DIST_DIR / "index.html").exists()

    i18n = (ui / "src" / "i18n.ts").read_text(encoding="utf-8")
    en_block = i18n.split("const EN: Dict = {")[1].split("};")[0]
    ko_block = i18n.split("const KO: Dict = {")[1].split("};")[0]
    en_keys = set(re.findall(r'"([A-Za-z0-9_.]+)":', en_block))
    ko_keys = set(re.findall(r'"([A-Za-z0-9_.]+)":', ko_block))
    assert en_keys == ko_keys
    assert len(en_keys) > 100
    for component in (ui / "src").rglob("*.tsx"):
        literals = re.findall(r'\bt\((?:lang, )?"([A-Za-z0-9_.]+)"', component.read_text(encoding="utf-8"))
        assert not set(literals) - en_keys, component
    for code in DENY_REASONS:
        assert f'"reason.{code}"' in en_block
        assert f'"reason.{code}"' in ko_block
    # Check the production React entry point.
    assert not (ROOT / "console" / "static" / "app.js").exists()


# ---------------------------------------------------------------------------
# State & scenario replay
# ---------------------------------------------------------------------------


def test_state_reflects_replayed_scenario(client):
    data = client.get("/api/state").json()
    assert data["mode"] == "simulation"
    assert data["token"]["symbol"] == "XLM"
    st = data["state"]
    assert st["paused"] is False
    assert st["day"] == 20801
    assert st["vault_balance"] == str(34 * XLM)
    assert st["stats"]["approved_count"] == "6"
    assert st["stats"]["denied_count"] == "7"
    assert st["stats"]["total_spent"] == str(16 * XLM)

    agents = {a["id"]: a for a in st["agents"]}
    assert set(agents) == {"agent-research", "agent-outreach"}
    assert agents["agent-research"]["status"] == "active"
    assert agents["agent-research"]["spent_today"] == str(5 * XLM)
    assert agents["agent-research"]["daily_remaining"] == str(5 * XLM)
    assert agents["agent-outreach"]["status"] == "revoked"
    assert agents["agent-outreach"]["spent_today"] == "0"

    decisions = data["decisions"]
    assert len(decisions) == 13
    assert sum(1 for d in decisions if d["approved"]) == 6
    assert sum(1 for d in decisions if not d["approved"]) == 7
    assert [d["seq"] for d in decisions] == list(range(1, 14))
    assert decisions[0]["sim_tx"] == "SIM-0001"
    assert decisions[0]["amount_xlm"] == "1.5"
    assert decisions[0]["event"] == "SpendApproved"
    assert decisions[2]["event"] == "SpendDenied"
    assert all(row["ledger"] is None and row["explorer_url"] is None and row["tx_hash"] is None for row in decisions)
    assert decisions[2]["reason"] == "MerchantNotAllowed"
    assert decisions[3]["reason"] == "AmountExceedsPerTx"
    assert decisions[5]["reason"] == "AmountExceedsDailyLimit"
    assert decisions[8]["reason"] == "AgentNotRegistered"
    assert decisions[10]["reason"] == "AgentRevoked"
    assert decisions[11]["reason"] == "VaultPaused"
    # Day rollover in the feed: step 10 onward is day 20801
    assert decisions[8]["day"] == 20800
    assert decisions[9]["day"] == 20801

    # Localized labels travel with the data.
    assert decisions[0]["agent_label_ko"] == "리서치 에이전트"
    assert decisions[0]["merchant_label_ko"].startswith("데이터 API")

    parity = data["parity"]
    assert parity["total"] == parity["passed"] >= 26
    assert data["evidence"]["status"] in {"PENDING_USER_DEPLOY", "DEPLOYED"}


# ---------------------------------------------------------------------------
# Preflight endpoint
# ---------------------------------------------------------------------------


def test_preflight_approved_against_final_state(client):
    res = client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "4.9"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["amount"] == str(49_000_000)
    assert body["amount_xlm"] == "4.9"
    d = body["decision"]
    assert d["approved"] is True
    assert d["reason"] == "None"
    assert d["spent_today"] == str(99_000_000)
    assert d["daily_remaining"] == str(1_000_000)  # 0.1 XLM left
    assert "simulation" in body["authority"]


def test_preflight_denials_and_boundaries(client):
    def ask(agent="agent-research", merchant="merchant-data-api", amount="1"):
        res = client.post("/api/preflight", json={"agent_id": agent, "merchant_id": merchant, "amount_xlm": amount})
        assert res.status_code == 200, res.text
        return res.json()["decision"]

    # Exactly the remaining daily budget is allowed.
    exact = ask(amount="5")
    assert exact["approved"] is True
    assert exact["daily_remaining"] == "0"

    # One extra stroop exceeds both limits. The per-payment check runs first.
    over_daily = ask(amount="5.0000001")
    assert over_daily["approved"] is False
    assert over_daily["reason"] == "AmountExceedsPerTx"
    over_tx = ask(amount="5.1")
    assert over_tx["reason"] == "AmountExceedsPerTx"

    # Merchant allowlist
    assert ask(merchant="merchant-unlisted")["reason"] == "MerchantNotAllowed"
    # Revoked agent
    assert ask(agent="agent-outreach", merchant="merchant-email-api")["reason"] == "AgentRevoked"
    # Unknown agent
    assert ask(agent="agent-nobody")["reason"] == "AgentNotRegistered"
    # Zero amount is an argument error, mirroring the contract Err(InvalidAmount)
    zero = ask(amount="0")
    assert zero["approved"] is False
    assert zero["error"] == "InvalidAmount"
    assert zero["reason"] == "InvalidAmount"

    # Preflight is read-only, so to exercise the daily-limit reason below the per-tx
    # limit we advance a fresh simulation by 7 XLM first (3 XLM left of 10; per-tx 5).
    runtime = SimulationRuntime()
    runtime.reset()  # start of scenario: nothing spent yet, full 10 XLM daily budget
    assert runtime.state.spend("agent-research", "merchant-data-api", 4 * XLM).approved
    assert runtime.state.spend("agent-research", "merchant-data-api", 3 * XLM).approved  # 7 of 10 spent
    fresh_client = TestClient(create_app(runtime=runtime))
    daily = fresh_client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "4"},
    ).json()["decision"]
    assert daily["approved"] is False
    assert daily["reason"] == "AmountExceedsDailyLimit"
    assert daily["spent_today"] == str(7 * XLM)
    assert daily["daily_remaining"] == str(3 * XLM)
    fits = fresh_client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "3"},
    ).json()["decision"]
    assert fits["approved"] is True
    assert fits["daily_remaining"] == "0"


def test_preflight_amount_parsing_errors(client):
    bad = client.post("/api/preflight", json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "abc"})
    assert bad.status_code == 422
    too_precise = client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "0.000000001"},
    )
    assert too_precise.status_code == 422
    negative = client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "-1"},
    )
    assert negative.status_code == 200
    assert negative.json()["decision"]["error"] == "InvalidAmount"

    assert to_base_units("1", 7) == 10_000_000
    assert to_base_units("0.0000001", 7) == 1
    assert to_base_units("12.3456789", 7) == 123_456_789


def test_reset_restores_start_of_scenario(client):
    before = client.get("/api/state").json()
    assert before["state"]["vault_balance"] == str(34 * XLM)

    res = client.post("/api/reset")
    assert res.status_code == 200
    st = res.json()["state"]
    assert st["vault_balance"] == str(50 * XLM)
    assert st["day"] == 20800
    assert st["paused"] is False
    agents = {a["id"]: a for a in st["agents"]}
    assert agents["agent-research"]["spent_today"] == "0"
    assert agents["agent-research"]["daily_remaining"] == str(10 * XLM)
    assert agents["agent-outreach"]["status"] == "active"
    assert st["stats"]["approved_count"] == "0"

    # The decision feed (the scenario log) stays visible, but the preflight state is fresh.
    state = client.get("/api/state").json()
    assert len(state["decisions"]) == 13
    fresh = client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "5"},
    ).json()["decision"]
    assert fresh["approved"] is True
    assert fresh["spent_today"] == str(5 * XLM)


# ---------------------------------------------------------------------------
# GuardLint scan endpoint & parity endpoint
# ---------------------------------------------------------------------------


def test_scan_endpoint_contract_is_clean_and_fixture_is_flagged(client):
    clean = client.get("/api/scan?target=contract").json()
    assert clean["risk"] == {"score": 0, "grade": "A"}
    assert clean["findings"] == []
    assert clean["summary"] == {"critical": 0, "high": 0, "medium": 0, "low": 0}
    assert clean["file"] == "contracts/orbitguard-policy/src/lib.rs"
    assert clean["scan_path"] == "contracts/orbitguard-policy/src"
    assert clean["file_count"] == 14

    vuln = client.get("/api/scan?target=vulnerable").json()
    assert vuln["risk"] == {"score": 100, "grade": "F"}
    assert len(vuln["findings"]) >= 20  # all 20 rules fire (OG001..OG020)
    assert {f["rule_id"] for f in vuln["findings"]} == {f"OG{i:03d}" for i in range(1, 21)}
    assert vuln["summary"]["critical"] >= 1


@pytest.mark.parametrize("route,filename,section", [
    ("v6/onchain-benchmark", "capability-onchain-benchmark.json", ""),
    ("v7/onchain-proof", "canary-onchain-proof.json", "smart_account"),
    ("v8/onchain-proof", "passkey-onchain-proof.json", "smart_account_v2"),
    ("v9/zk-proof", "private-budget-onchain-proof.json", ""),
])
def test_historical_trial_requires_complete_testnet_records(client, tmp_path, monkeypatch, route, filename, section):
    from console import evidence

    monkeypatch.setattr(evidence, "ROOT", tmp_path)
    path = tmp_path / "deploy" / filename
    path.parent.mkdir()
    original = (ROOT / "deploy" / filename).read_bytes()

    def read_trial():
        response = client.get("/api/" + route)
        assert response.status_code == 200
        return response.json()

    unavailable = {"available": False, "detail": f"Restore deploy/{filename} from the submitted release."}
    assert read_trial() == unavailable
    for content in (b"[]", b"{", b"\xff"):
        path.write_bytes(content)
        assert read_trial() == unavailable
    path.write_bytes(original)
    assert read_trial() == {**json.loads(original), "available": True}
    for change in ("network", "count", "duplicate", "ledger", "failed", "link", "metadata"):
        doc = json.loads(original)
        block = doc[section] if section else doc
        steps = block["steps"]
        if change == "network":
            doc["network"] = "other"
        elif change == "count":
            steps.pop()
        elif change == "duplicate":
            source = doc["policy_" + route.split("/")[0]]["steps"][0] if section else steps[0]
            for key in ("tx_hash", "explorer_url"):
                steps[-1][key] = source[key]
        elif change == "ledger":
            steps[-1]["ledger"] = steps[0]["ledger"] - 1
        elif change == "failed":
            steps[0]["status"] = "FAILED"
        elif change == "link":
            steps[0]["explorer_url"] = steps[1]["explorer_url"]
        elif "summary" in doc:
            doc["summary"]["total_txs"] += 1
        else:
            doc["contract"].pop("wasm_bytes")
        path.write_text(json.dumps(doc), encoding="utf-8")
        assert read_trial() == unavailable, change


@pytest.mark.parametrize("field", ["seq", "ledger", "amount", "new_head", "prev_head", "tx_hash"])
def test_v8_display_requires_consistent_audit_rows(client, monkeypatch, field):
    from console import evidence

    doc = json.loads((ROOT / "deploy/passkey-onchain-proof.json").read_bytes())
    doc["policy_v8"]["audit_chain_entries"][1][field] = None
    monkeypatch.setattr(evidence, "load_json", lambda _: doc)
    assert client.get("/api/v8/onchain-proof").json()["available"] is False


def test_recorded_audit_is_recomputed_before_display(monkeypatch):
    from console import evidence

    doc = json.loads((ROOT / "deploy/passkey-onchain-proof.json").read_bytes())
    doc["policy_v8"]["audit_chain_entries"][0]["amount"] = "10000001"
    monkeypatch.setattr(evidence, "load_json", lambda _: doc)
    assert not evidence.historical_trial("passkey-onchain-proof")["available"]


def test_v8_onchain_proof_endpoint_serves_merkle_cosigner_and_webauthn_evidence(client):
    res = client.get("/api/v8/onchain-proof")
    assert res.status_code == 200
    data = res.json()
    assert data["available"] is True
    assert data["policy_v8"]["plaintext_allowed_merchants_count"] == 0
    assert data["policy_v8"]["audit_chain_verification"]["ok"] is True
    assert data["smart_account_v2"]["contract_id"].startswith("C")
    assert data["summary"]["total_txs"] == 11

    assert client.get("/api/scan?target=nope").status_code == 404


def test_parity_endpoint(client):
    parity = client.get("/api/parity").json()
    assert parity["total"] == parity["passed"] >= 26
    assert parity["failed"] == []


# ---------------------------------------------------------------------------
# Evidence & testnet runtime
# ---------------------------------------------------------------------------


def test_committed_submission_evidence_is_valid_pending_or_deployed():
    """Submission evidence stays PENDING_USER_DEPLOY until the owner deploys, then
    transitions cleanly to DEPLOYED with a valid contract ID and transactions."""
    evidence = load_submission_evidence()
    status = evidence["status"]
    assert status in {"PENDING_USER_DEPLOY", "DEPLOYED"}
    if status == "PENDING_USER_DEPLOY":
        assert evidence["contract_id"] is None
        assert evidence["transactions"] == []
    else:
        assert isinstance(evidence["contract_id"], str) and evidence["contract_id"].startswith("C")
        assert len(evidence["transactions"]) > 0
    summary = summarize_evidence(evidence)
    assert summary["status"] == status
    assert summary["explorer_base"] == "https://stellar.expert/explorer/testnet"
    assert summarize_evidence(PENDING_EVIDENCE)["status"] == "PENDING_USER_DEPLOY"


def _fake_deployed_evidence() -> dict:
    return {
        "schema": "orbitguard.testnet-evidence.v1",
        "kind": "rehearsal-or-test",
        "status": "DEPLOYED",
        "network": "testnet",
        "contract_id": "CAAAAAAAABBBBBBBBCCCCCCCCDDDDDDDDEEEEEEEEFFFFFFFFFFGGGGGGGGHHHH",
        "generated_at": "2026-12-23T01:00:00Z",
        "title": "SoroFence testnet deployment",
        "token": {"symbol": "XLM", "decimals": 7, "name": "Stellar native asset"},
        "owner": {"id": "owner", "label": "Owner", "label_ko": "소유자"},
        "parity": {"total": 26, "passed": 26},
        "verification": {"ok": True},
        "snapshot": {
            "paused": False,
            "now": 1797249600,
            "day": 20801,
            "vault_balance": str(44 * XLM),
            "stats": {
                "approved_count": "2",
                "denied_count": "1",
                "total_spent": str(6 * XLM),
                "total_deposited": str(50 * XLM),
                "total_withdrawn": "0",
            },
            "agents": [
                {
                    "id": "agent-research",
                    "label": "Research Agent",
                    "label_ko": "리서치 에이전트",
                    "address": "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                    "policy": {
                        "active": True,
                        "per_tx_limit": str(5 * XLM),
                        "daily_limit": str(10 * XLM),
                        "allowed_merchants": ["merchant-data-api"],
                        "expires_at": 0,
                    },
                    "merchant_labels": [{"id": "merchant-data-api", "label": "Data API", "label_ko": "데이터 API"}],
                    "spent_today": str(3 * XLM),
                    "daily_remaining": str(7 * XLM),
                    "day": 20801,
                    "status": "active",
                }
            ],
            "merchants": [
                {"id": "merchant-data-api", "label": "Data API", "label_ko": "데이터 API"},
                {"id": "merchant-unlisted", "label": "Unlisted", "label_ko": "미등록"},
            ],
        },
        "transactions": [
            {"kind": "deploy", "hash": "aa11", "status": "SUCCESS"},
            {
                "kind": "spend",
                "hash": "bb22",
                "timestamp": 1797249000,
                "day": 20801,
                "agent_id": "agent-research",
                "agent_label": "Research Agent",
                "merchant_id": "merchant-data-api",
                "merchant_label": "Data API",
                "amount": str(3 * XLM),
                "approved": True,
                "reason": "None",
                "spent_today": str(3 * XLM),
                "daily_remaining": str(7 * XLM),
                "label": "spend 3 XLM",
            },
            {"kind": "spend", "hash": "cc33", "timestamp": 1797249100, "day": 20801, "agent_id": "agent-research", "merchant_id": "merchant-unlisted", "agent_label": "Research Agent", "merchant_label": "Unlisted", "amount": str(XLM), "approved": False, "reason": "MerchantNotAllowed", "spent_today": str(3 * XLM), "daily_remaining": str(7 * XLM), "label": "unlisted"},
        ],
    }


def test_testnet_runtime_serves_evidence_snapshot_and_decisions():
    evidence = _fake_deployed_evidence()
    app = create_app(runtime=LiveRuntime(evidence))
    client = TestClient(app)

    state = client.get("/api/state").json()
    assert state["mode"] == "testnet"
    assert state["evidence"]["contract_id"] == evidence["contract_id"]
    decisions = state["decisions"]
    assert [d["tx_hash"] for d in decisions] == ["bb22", "cc33"]
    assert decisions[0]["explorer_url"] == "https://stellar.expert/explorer/testnet/tx/bb22"
    assert decisions[1]["approved"] is False
    assert decisions[1]["reason"] == "MerchantNotAllowed"
    assert decisions[0]["source"] == "testnet"

    ok = client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "5"},
    ).json()
    assert ok["decision"]["approved"] is True
    assert ok["decision"]["spent_today"] == str(8 * XLM)
    assert ok["decision"]["daily_remaining"] == str(2 * XLM)
    assert ok["authority"] == "off-chain mirror (recorded testnet snapshot)"

    denied = client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "5.1"},
    ).json()["decision"]
    assert denied["reason"] == "AmountExceedsPerTx"  # per-tx limit is 5 XLM

    # reset in testnet mode is a no-op that returns the snapshot
    assert client.post("/api/reset").json()["state"]["vault_balance"] == str(44 * XLM)


def test_decisions_from_evidence_skips_non_spend_transactions():
    evidence = _fake_deployed_evidence()
    decisions = decisions_from_evidence(evidence)
    assert len(decisions) == 2
    assert decisions[0]["seq"] == 1 and decisions[1]["seq"] == 2
    assert decisions[0]["amount"] == str(3 * XLM)


def test_default_create_app_matches_submission_evidence_state():
    app = create_app()
    client = TestClient(app)
    data = client.get("/api/state").json()
    status = data["evidence"]["status"]
    assert status in {"PENDING_USER_DEPLOY", "DEPLOYED"}
    if status == "PENDING_USER_DEPLOY":
        assert data["mode"] == "simulation"
    else:
        assert data["mode"] == "testnet"
        assert str(data["evidence"]["contract_id"]).startswith("C")
    # The rehearsal evidence may or may not exist in the workspace; if it does it is DEPLOYED.
    assert data["rehearsal"]["status"] in {"NONE", "DEPLOYED"}


def test_readme_and_checklist_exist_and_distinguish_rehearsal_from_submission():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    checklist = (ROOT / "SUBMISSION_CHECKLIST.md").read_text(encoding="utf-8")
    owner = json.loads((ROOT / "deploy/testnet-evidence.json").read_bytes())
    trial = json.loads((ROOT / "deploy/rehearsal-evidence.json").read_bytes())
    assert owner["status"] == trial["status"] == "DEPLOYED"
    assert owner["contract_id"] != trial["contract_id"]
    for guide in (readme, checklist):
        assert "deploy/testnet-evidence.json" in guide
        assert "deploy/rehearsal-evidence.json" in guide
        assert "deploy-testnet.mjs" in guide
        assert "PENDING_USER_DEPLOY" not in guide


def test_optional_api_token_guards_writes_and_forced_reads(monkeypatch):
    """The compatibility token covers API writes and explicit live refreshes."""
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:")
    client = TestClient(app)

    # Default: no token configured -> POST works as before.
    assert client.post("/api/reset").status_code == 200

    monkeypatch.setenv("ORBITGUARD_API_TOKEN", "s3cret-token")
    denied = client.post("/api/reset")
    assert denied.status_code == 401
    assert denied.json()["detail"]["code"] == "unauthorized"
    wrong = client.post("/api/reset", headers={"X-API-Token": "wrong"})
    assert wrong.status_code == 401
    assert client.post("/api/reset", headers={"X-API-Token": "s3cret-token"}).status_code == 200
    assert client.post("/api/reset", headers={"Authorization": "Bearer s3cret-token"}).status_code == 200

    assert client.get("/api/live/events?refresh=1").status_code == 401
    # Ordinary reads stay open, and CORS still applies to the 401 response.
    assert client.get("/api/health").status_code == 200
    for origin in ("http://localhost:8787", "https://example.test"):
        response = client.post("/api/reset", headers={"Origin": origin})
        assert response.status_code == 401
        expected = origin if origin == "http://localhost:8787" else None
        assert response.headers.get("access-control-allow-origin") == expected
    # The paid x402 resource route is not an /api/ path and is unaffected by the token guard.
    assert client.get("/x402/market-intel").status_code == 402


def test_v9_zk_budget_endpoints_and_guardlint_scan():
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:")
    client = TestClient(app)

    # 1. GuardLint scans SoroFenceZKBudget clean (Grade A, 0 findings)
    zk_scan = client.get("/api/scan?target=zk-budget").json()
    assert zk_scan["risk"] == {"score": 0, "grade": "A"}
    assert zk_scan["findings"] == []

    # 2. Committed live Testnet BN254 proof JSON is served cleanly
    proof = client.get("/api/v9/zk-proof").json()
    assert proof["available"] is True
    assert proof["status"] == "VERIFIED"
    assert proof["demo_scenario"]["has_plaintext_daily_limit_field"] is False
    assert len(proof["steps"]) == 7

    # 3. Interactive prover approves valid spend (4+5 <= hidden 10) and denies over-budget (9+2 > 10)
    ok_res = client.post(
        "/api/v9/zk-prove",
        json={"limit_units": 100, "spent_before_units": 40, "spend_amount_units": 50},
    ).json()
    assert ok_res["ok"] is True
    assert ok_res["approved"] is True
    assert ok_res["plaintext_budget_onchain_bytes"] == 0

    deny_res = client.post(
        "/api/v9/zk-prove",
        json={"limit_units": 100, "spent_before_units": 90, "spend_amount_units": 20},
    ).json()
    assert deny_res["ok"] is False
    assert deny_res["approved"] is False


def test_v10_collective_immune_endpoints_and_guardlint_scan():
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:")
    client = TestClient(app)

    # 1. GuardLint scans SoroFenceImmuneRegistry clean (Grade A, 0 findings)
    imm_scan = client.get("/api/scan?target=immune-registry").json()
    assert imm_scan["risk"] == {"score": 0, "grade": "A"}
    assert imm_scan["findings"] == []

    # 2. Committed live Testnet 4-contract cross-contract immunity proof is served cleanly
    proof = client.get("/api/v10/immune-proof").json()
    assert proof["available"] is True
    assert proof["status"] == "VERIFIED"
    assert proof["cross_contract_assertions"]["blocked_after_canary"] is True
    assert proof["cross_contract_assertions"]["org_b_zk_auto_blocked_before_bn254"] is True
    assert len(proof["steps"]) == 5


def test_recorded_decisions_keep_original_ledger_hash_and_display_amount():
    evidence = load_submission_evidence()
    if evidence["status"] != "DEPLOYED":
        pytest.skip("No submission receipts")
    state = TestClient(create_app()).get("/api/state").json()
    spends = [tx for tx in evidence["transactions"] if tx["kind"] == "spend"]
    assert len(state["decisions"]) == len(spends) > 0
    for row, tx in zip(state["decisions"], spends, strict=True):
        assert (row["ledger"], row["tx_hash"], row["amount_xlm"]) == (tx["ledger"], tx["hash"], tx["amount_xlm"])
        assert row["event"] == ("SpendApproved" if tx["approved"] else "SpendDenied")


def test_quorum_timeline_uses_recorded_receipts(client):
    proof = json.loads((ROOT / "deploy/registry-quorum-onchain-proof.json").read_text(encoding="utf-8"))
    timeline = client.get("/api/state").json()["quorum_timeline"]
    assert timeline["quorum"] == proof["quorum"] == 2
    assert timeline["recorded_at"] == proof["generated_at"]
    assert timeline["steps"] == [{key: row[key] for key in ("tx_hash", "ledger", "outcome")} for row in proof["steps"]]
    assert timeline["steps"][-1]["outcome"] == "DENIED:ImmuneBlocked"


@pytest.mark.parametrize("bad", [None, {}, {"network": "testnet", "quorum": 2, "steps": [None] * 4}])
def test_unavailable_quorum_does_not_break_state(client, monkeypatch, bad):
    from console import evidence

    load = evidence.load_json
    monkeypatch.setattr(evidence, "load_json", lambda p: bad if p.name == "registry-quorum-onchain-proof.json" else load(p))
    assert client.get("/api/state").json()["quorum_timeline"] is None


def test_recovery_receipts_stay_separate_from_two_vote_trial(client):
    state = client.get("/api/state").json()
    recovery = state["recovery_timeline"]
    assert recovery["quorum"] == 1
    assert [row["outcome"] for row in recovery["steps"]][-2:] == ["THREAT_CLEARED", "APPROVED"]
    assert recovery["steps"][-1]["ledger"] == recovery["steps"][-2]["ledger"] + 1
    assert {row["tx_hash"] for row in recovery["steps"]}.isdisjoint(
        row["tx_hash"] for row in state["quorum_timeline"]["steps"]
    )


@pytest.mark.parametrize("field", ["ledger", "tx_hash", "outcome"])
def test_inconsistent_timeline_is_not_presented_as_recorded(field, monkeypatch):
    from console import evidence

    doc = json.loads((ROOT / "deploy/registry-quorum-onchain-proof.json").read_text(encoding="utf-8"))
    doc["steps"][2][field] = doc["steps"][0][field]
    monkeypatch.setattr(evidence, "load_json", lambda _: doc)
    assert evidence.quorum_timeline() is None


def test_recorded_trials_keep_registry_roles_and_simulation_separate(client):
    state = client.get("/api/state").json()
    recovery = state["recovery_timeline"]
    assert recovery["registry_id"] != state["quorum_timeline"]["registry_id"]
    doc = json.loads((ROOT / "deploy/registry-immune-onchain-proof.json").read_text(encoding="utf-8"))
    proof = client.get("/api/v10/immune-proof").json()
    assert recovery["registry_id"] == doc["contracts"]["immune_registry"]["contract_id"]
    assert [s["tx_hash"] for s in proof["steps"]] == [s["tx_hash"] for s in recovery["steps"]]
    assert proof["authorization_simulation"] == {"observed_error": "HostError: Error(Auth, InvalidAction)"}
    assert proof["instruction_source"] == "transaction_envelope"
    assert "CPU saved" not in proof["steps"][1]["label"]
    assert "ledger" not in proof["headline"]


@pytest.mark.parametrize("change", ["role", "registry", "method", "ledger", "time"])
def test_inconsistent_recovery_metadata_is_not_displayed(client, monkeypatch, change):
    from console import evidence

    doc = json.loads((ROOT / "deploy/registry-immune-onchain-proof.json").read_text(encoding="utf-8"))
    if change == "role":
        doc["steps"][1]["contract_id"] = doc["steps"][2]["contract_id"]
    elif change == "registry":
        del doc["contracts"]["immune_registry"]
    elif change == "method":
        doc["steps"][3]["method"] = "spend"
    elif change == "ledger":
        doc["steps"][0]["ledger"] = 0
    elif change == "time":
        doc["generated_at"] = "unknown"
    original = evidence.load_json
    monkeypatch.setattr(evidence, "load_json", lambda p: doc if p.name == "registry-immune-onchain-proof.json" else original(p))
    assert client.get("/api/state").json()["recovery_timeline"] is None
    assert client.get("/api/v10/immune-proof").json()["available"] is False


@pytest.mark.parametrize("key", ["org", "id"])
def test_immune_table_requires_display_fields(monkeypatch, key):
    from console import evidence

    doc = json.loads((ROOT / "deploy/registry-immune-onchain-proof.json").read_text(encoding="utf-8"))
    del doc["steps"][0][key]
    monkeypatch.setattr(evidence, "load_json", lambda _: doc)
    assert evidence.immune_trial()["available"] is False


def test_preflight_returns_reusable_decimal_for_one_stroop(client):
    request = {"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "0.0000001"}
    result = client.post("/api/preflight", json=request)
    assert result.status_code == 200
    body = result.json()
    assert body["amount"] == "1"
    assert body["amount_xlm"] == request["amount_xlm"]
    repeated = client.post("/api/preflight", json={**request, "amount_xlm": body["amount_xlm"]})
    assert repeated.json() == body


def test_scenario_reset_keeps_the_same_input_as_the_decision_feed(tmp_path):
    path = tmp_path / "scenario.json"
    scenario = SimulationRuntime().scenario
    path.write_text(json.dumps(scenario), encoding="utf-8")
    runtime = SimulationRuntime(path)
    original = runtime.decisions()
    scenario["vault_deposit"] = str(XLM)
    path.write_text(json.dumps(scenario), encoding="utf-8")
    assert runtime.reset()["vault_balance"] == str(50 * XLM)
    assert runtime.decisions() == original


def test_invalid_scenario_payment_does_not_produce_a_denial(tmp_path):
    path = tmp_path / "scenario.json"
    scenario = SimulationRuntime().scenario
    scenario["steps"][0]["amount"] = "0"
    path.write_text(json.dumps(scenario), encoding="utf-8")
    with pytest.raises(ValueError, match="step 1: InvalidAmount"):
        SimulationRuntime(path)


def test_ready_checks_the_actual_entry_files_and_policy_results(tmp_path):
    assets = tmp_path / "assets"
    assets.mkdir()
    index = tmp_path / "index.html"
    index.write_text(
        '<div id="root"></div><script type="module" src="/assets/main.js"></script>'
        '<link rel="stylesheet" href="/assets/main.css">',
        encoding="utf-8",
    )
    (assets / "main.css").write_text("body {}", encoding="utf-8")
    app = create_app(runtime=SimulationRuntime(), ui_dist_dir=tmp_path, db_path=":memory:")
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        missing = client.get("/api/ready")
        assert missing.status_code == 503
        assert missing.json()["checks"] == {"ui": False, "parity": True}
        script = assets / "main.js"
        script.touch()
        assert client.get("/api/ready").status_code == 503
        script.write_text("export {};", encoding="utf-8")
        ready = client.get("/api/ready")
        assert ready.status_code == 200
        assert ready.json()["status"] == "ready"
        assert ready.json()["mode"] == "simulation"
        app.state.console.parity = {"passed": 0, "total": 0}
        assert client.get("/api/ready").status_code == 503
        app.state.console.parity = {"passed": 25, "total": 26}
        assert client.get("/api/ready").json()["checks"] == {"ui": True, "parity": False}


def test_readiness_does_not_mount_assets_added_after_startup(tmp_path):
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:", ui_dist_dir=tmp_path)
    with TestClient(app) as client:
        assert client.get("/").status_code == 503
        assert client.get("/api/ready").status_code == 503
        from shutil import copytree

        from console.readiness import ui_ready

        copytree(UI_DIST_DIR, tmp_path, dirs_exist_ok=True)
        assert ui_ready(tmp_path)
        assert client.get("/api/ready").status_code == 503


@pytest.mark.parametrize("mode", ["subset", "missing", "malformed"])
def test_startup_checks_do_not_inherit_recorded_results(tmp_path, monkeypatch, mode):
    from console import preflight

    doc = preflight.load_parity_vectors()
    path = tmp_path / "cases.json"
    if mode == "subset":
        doc["vectors"] = doc["vectors"][:1]
        path.write_text(json.dumps(doc), encoding="utf-8")
    elif mode == "malformed":
        path.write_text("{", encoding="utf-8")
    monkeypatch.setattr(preflight, "PARITY_VECTORS_PATH", path)
    app = create_app(runtime=LiveRuntime(_fake_deployed_evidence()), db_path=":memory:")
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        ready = client.get("/api/ready")
        assert ready.status_code == 503 and ready.json()["checks"]["parity"] is False
        state = client.get("/api/state").json()
        assert state["evidence"]["parity"]["passed"] == 26
        local = state["parity"]
        assert local["expected"] == 26 and not local["ready"]
        assert local["passed"] == local["total"] == (1 if mode == "subset" else 0)
        detail = client.get("/api/parity").json()
        assert detail["passed"] == local["passed"]
        if mode != "subset":
            assert detail["failed"][0]["id"] == "parity_vectors"
