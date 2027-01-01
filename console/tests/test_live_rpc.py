"""Live RPC read endpoints: fake-RPC unit tests plus optional real testnet checks."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import pytest
from fastapi.testclient import TestClient

from console.app import SimulationRuntime, create_app
from console.live import LiveRpcService, xlm_to_units
from console.tests.fakes import AGENT_ADDR, CONTRACT, FakeRpc, make_evidence
from x402_demo.rpc import RpcError

REHEARSAL_CONTRACT = "CDZV4FDC7MVNGL63T6D2GCLERT3D5ZWA6AC5FAMBDS3WUHSPWSOG4ZAZ"
REHEARSAL_TX = "07f7bdcc5b6423cee54fa0ce15919f9d4765f90867f60674919aa6aa68101259"


class Tick:
    def __init__(self):
        self.t = 0.0

    def __call__(self) -> float:
        self.t += 1.0
        return self.t


@pytest.fixture()
def env(monkeypatch):
    import console.live as live_module

    evidence = make_evidence()
    original = live_module.evidence_for_contract
    monkeypatch.setattr(
        live_module,
        "evidence_for_contract",
        lambda cid: evidence if cid == CONTRACT else original(cid),
    )
    rpc = FakeRpc(evidence)
    tick = Tick()
    live = LiveRpcService(rpc, ttl_seconds=60, clock=tick)
    app = create_app(runtime=SimulationRuntime(), live_service=live, db_path=":memory:")
    # Restore the app's own RPC client before its lifespan closes the service.
    with TestClient(app) as client, pytest.MonkeyPatch.context() as services:
        services.setattr(app.state.console.x402, "rpc", rpc)
        services.setattr(app.state.console.x402.verifier, "rpc", rpc)
        yield {"client": client, "rpc": rpc, "live": live, "tick": tick}


def test_live_status_reads_contract_state_through_rpc(env):
    res = env["client"].get(f"/api/live/status?contract_id={CONTRACT}")
    assert res.status_code == 200
    data = res.json()
    assert data["ok"] is True and data["source"] == "soroban-rpc"
    assert data["contract_id"] == CONTRACT
    assert data["paused"] is False
    assert data["vault_balance"] == "200000000"
    assert data["stats"]["approved_count"] == "5"
    assert data["stats"]["denied_count"] == "6"
    assert data["latest_ledger"]["sequence"] == 6_385_301
    agents = {a["id"]: a for a in data["agents"]}
    assert set(agents) == {"agent-research", "agent-outreach"}
    research = agents["agent-research"]
    assert research["status"] == "active"
    assert research["policy"]["per_tx_limit"] == "50000000"
    assert research["spent_today"] == "100000000"
    assert research["daily_remaining"] == "0"
    assert agents["agent-outreach"]["status"] == "revoked"
    assert agents["agent-outreach"]["spent_today"] == "15000000"


def test_live_status_and_events_are_cached_until_forced(env):
    client, rpc = env["client"], env["rpc"]
    client.get(f"/api/live/status?contract_id={CONTRACT}")
    first_calls = rpc.calls["get_config"]
    client.get(f"/api/live/status?contract_id={CONTRACT}")
    assert rpc.calls["get_config"] == first_calls  # served from cache
    client.get(f"/api/live/status?contract_id={CONTRACT}&refresh=1")
    assert rpc.calls["get_config"] == first_calls + 1
    client.get(f"/api/live/status?contract_id={CONTRACT}&refresh=1")
    assert rpc.calls["get_config"] == first_calls + 1

    client.get(f"/api/live/events?contract_id={CONTRACT}&limit=5")
    event_calls = rpc.calls["get_contract_events"]
    client.get(f"/api/live/events?contract_id={CONTRACT}&limit=5")
    assert rpc.calls["get_contract_events"] == event_calls
    client.get(f"/api/live/events?contract_id={CONTRACT}&limit=5&refresh=1")
    assert rpc.calls["get_contract_events"] == event_calls + 1


def test_unknown_account_can_be_looked_up_by_its_displayed_row_id(env, monkeypatch):
    live = env["live"]
    address = AGENT_ADDR["agent-research"]
    monkeypatch.setattr(live, "_accounts_for", lambda _: {})
    row = live.status(CONTRACT)["agents"][0]
    assert row["id"] == address
    assert live.agent(CONTRACT, row["id"])["agent"]["address"] == address


def test_concurrent_readers_share_one_refresh(env, monkeypatch):
    from concurrent.futures import Future

    live = env["live"]
    started, waiting, finish = Event(), Event(), Event()

    class ObservedFuture(Future):
        def result(self, timeout=None):
            waiting.set()
            return super().result(timeout=5)

    monkeypatch.setattr("console.live.Future", ObservedFuture)

    def slow():
        started.set()
        assert finish.wait(5)
        return {"ok": True, "ledger": 102}

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(live._cached, "status", True, slow)
        try:
            assert started.wait(5)
            second = pool.submit(live._cached, "status", False, lambda: pytest.fail("second fetch"))
            assert waiting.wait(5)
        finally:
            finish.set()
        assert first.result() == second.result() == {"ok": True, "ledger": 102}


def test_forced_outage_invalidates_prior_live_result(env):
    live = env["live"]
    assert live.status(CONTRACT)["ok"]
    env["rpc"].fail = True
    assert not live.status(CONTRACT, force=True)["ok"]
    assert not live.status(CONTRACT)["ok"]
    env["rpc"].fail = False
    assert live.status(CONTRACT)["ok"]


def test_late_completion_cannot_replace_newer_refresh(env):
    live = env["live"]
    started = Event()
    finish = Event()

    def delayed():
        started.set()
        assert finish.wait(5)
        return {"ok": True, "ledger": 100}

    with ThreadPoolExecutor(max_workers=1) as pool:
        earlier = pool.submit(live._cached, "status:sample", False, delayed)
        try:
            assert started.wait(5)
            live._cached("status:sample", True, lambda: {"ok": True, "ledger": 101})
        finally:
            finish.set()
        earlier.result()
    assert live._cached("status:sample", False, lambda: pytest.fail("expected cache hit"))["ledger"] == 101


def test_failed_read_is_released_before_retry(env):
    live = env["live"]

    def fail():
        raise RuntimeError("interrupted")

    with pytest.raises(RuntimeError, match="interrupted"):
        live._cached("x", False, fail)
    assert not live._pending
    assert live._cached("x", False, lambda: {"ok": True})["ok"]


def test_cache_refresh_preserves_other_entries_and_supports_disabled_cache():
    live = LiveRpcService(max_cache_entries=2)
    for key in ("first", "second"):
        live._cached(key, False, lambda: {"ok": True})
    live._cached("second", True, lambda: {"ok": True})
    assert set(live._cache) == {"first", "second"}
    disabled = LiveRpcService(max_cache_entries=0)
    assert disabled._cached("x", False, lambda: {"ok": True})["ok"]
    assert not disabled._cache


def test_live_agent_distinguishes_recorded_events_and_recovers(env, monkeypatch):
    def offline(*args, **kwargs):
        raise RpcError("events offline", retryable=True)

    url = f"/api/live/agent?contract_id={CONTRACT}&agent=agent-research"
    with monkeypatch.context() as patch:
        patch.setattr(env["rpc"], "get_contract_events", offline)
        data = env["client"].get(url).json()
    assert data["ok"] and data["degraded"]
    assert data["events_source"] == "evidence"
    assert data["events_recorded_at"] == "2026-12-22T14:30:00.000Z"
    assert data["events_error"] == "Events unavailable"
    assert data["events"] and all(e["agent_id"] == "agent-research" for e in data["events"])
    current = env["client"].get(url).json()
    assert current["ok"] and not current["degraded"]
    assert current["events_source"] == "soroban-rpc"
    assert current["events_error"] is None and current["events_recorded_at"] is None


@pytest.mark.parametrize("offline", [False, True])
def test_quiet_agent_is_not_hidden_by_other_agents_recent_spends(env, monkeypatch, offline):
    rpc = env["rpc"]
    rows = rpc.evidence["transactions"]
    expected = [tx["hash"] for tx in reversed(rows) if tx["agent_id"] == "agent-outreach"]
    template = next(tx for tx in rows if tx["agent_id"] == "agent-research")
    rows.extend(dict(template, hash=f"{i:064x}", ledger=2000 + i) for i in range(120))
    if offline:
        def unavailable(*args, **kwargs):
            raise RpcError("events offline")

        monkeypatch.setattr(rpc, "get_contract_events", unavailable)
    live = env["live"]
    recent = live.events(CONTRACT, limit=100)
    assert len(recent["events"]) == 100
    assert all(e["agent_id"] == "agent-research" for e in recent["events"])
    outreach = live.agent(CONTRACT, "agent-outreach")
    assert outreach["degraded"] == offline
    assert [e["tx_hash"] for e in outreach["events"]] == expected
    research = live.agent(CONTRACT, "agent-research")
    assert [e["ledger"] for e in research["events"]] == list(range(2119, 2109, -1))
    assert live.events(CONTRACT, limit=100)["events"] == recent["events"]


def test_live_events_decode_approved_and_denied(env):
    data = env["client"].get(f"/api/live/events?contract_id={CONTRACT}&limit=20").json()
    assert data["ok"] is True and data["count"] == 11
    events = data["events"]
    approved = [e for e in events if e["approved"]]
    denied = [e for e in events if not e["approved"]]
    assert len(approved) == 5 and len(denied) == 6
    assert approved[0]["event"] == "SpendApproved" and approved[0]["reason"] == "None"
    denied_reasons = {e["reason"] for e in denied}
    assert denied_reasons == {
        "MerchantNotAllowed",
        "AmountExceedsPerTx",
        "AgentRevoked",
        "AmountExceedsDailyLimit",
        "VaultPaused",
        "AgentNotRegistered",
    }
    assert all(e["tx_hash"] and e["explorer_url"] and e["amount_xlm"] for e in events)


def test_live_agent_and_preview(env):
    client = env["client"]
    agent = client.get(f"/api/live/agent?contract_id={CONTRACT}&agent=agent-research").json()
    assert agent["ok"] is True
    assert agent["agent"]["id"] == "agent-research"
    assert agent["agent"]["status"] == "active"
    assert agent["agent"]["spent_today"] == "100000000"
    assert len(agent["events"]) >= 5
    assert all(e["agent"] == AGENT_ADDR["agent-research"] for e in agent["events"])

    unknown = client.get(f"/api/live/agent?contract_id={CONTRACT}&agent=nobody").json()
    assert unknown["ok"] is False and unknown["code"] == "unknown_agent"

    preview = client.get(
        f"/api/live/preview?contract_id={CONTRACT}&agent=agent-research&merchant=merchant-data-api&amount_xlm=1.5"
    ).json()
    assert preview["ok"] is True
    assert preview["receipt"]["approved"] is False
    assert preview["receipt"]["reason"] == "AmountExceedsDailyLimit"
    assert preview["amount"] == "15000000"
    assert preview["receipt"]["spent_today_stroops"] == "100000000"
    assert preview["receipt"]["daily_remaining_stroops"] == "0"

    bad_amount = client.get(
        f"/api/live/preview?contract_id={CONTRACT}&agent=agent-research&merchant=merchant-data-api&amount_xlm=abc"
    ).json()
    assert bad_amount["ok"] is False and bad_amount["code"] == "invalid_amount"

    bad_merchant = client.get(
        f"/api/live/preview?contract_id={CONTRACT}&agent=agent-research&merchant=nope&amount_xlm=1"
    ).json()
    assert bad_merchant["ok"] is False and bad_merchant["code"] == "unknown_merchant"


def test_degraded_rpc_returns_recorded_snapshot_fallback():
    rpc = FakeRpc(make_evidence(), fail=True)
    live = LiveRpcService(rpc, ttl_seconds=60, clock=lambda: 0.0)
    app = create_app(runtime=SimulationRuntime(), live_service=live)
    app.state.console.x402.rpc = rpc
    client = TestClient(app)

    status = client.get(f"/api/live/status?contract_id={REHEARSAL_CONTRACT}").json()
    assert status["ok"] is False and status["degraded"] is True
    assert status["fallback"] == "evidence-snapshot"
    assert status["snapshot"]["vault_balance"] == "785000000"
    assert status["error"]

    events = client.get(f"/api/live/events?contract_id={REHEARSAL_CONTRACT}").json()
    assert events["ok"] is False and events["degraded"] is True
    assert events["source"] == "evidence"
    assert len(events["events"]) > 0
    assert events["recorded_at"]


def test_xlm_to_units_is_exact():
    assert xlm_to_units("1.5") == 15_000_000
    assert xlm_to_units("0.0000001") == 1
    assert xlm_to_units("5") == 50_000_000
    for bad in ("0.00000001", "-1", "nan", "abc", ""):
        with pytest.raises(ValueError):
            xlm_to_units(bad)


# ---------------------------------------------------------------------------
# Optional real Stellar testnet checks (set ORBITGUARD_LIVE_TESTS=1)
# ---------------------------------------------------------------------------

LIVE = os.environ.get("ORBITGUARD_LIVE_TESTS") == "1"


@pytest.mark.skipif(not LIVE, reason="set ORBITGUARD_LIVE_TESTS=1 to run real testnet RPC checks")
@pytest.mark.parametrize("tx_hash,ledger,contract,agent,merchant", [
    pytest.param(
        REHEARSAL_TX, 6384293, REHEARSAL_CONTRACT,
        "GCNS5UU524LMN7GFNZIPFHYG47FD7LFBKVS7NZFEFCIDKK6WAP7L3W73",
        "GALSFSQ5SG42XXXWIM6A77GIIQ43KDTS2TATZKMVU5SPGVJC5677BM3E", id="rehearsal",
    ),
    pytest.param(
        "61297337db8eba878496e779f21e51a66dd9d5f9db8e4da146fed24e8c37e0eb", 6506493,
        "CCJKWJ4DOTG2I7YADFB5QKFMREDXHFD5CW6BGYOTR6FWMNKVABP4P4TC",
        "GBNHYZHA2VCS5L6RGZMJJZYHUAXCJAVVHJG45XOCYZMRVX6CFOVWA2IZ",
        "GC5L6VDL5Y4B7L6NR32CZAK6LKFFFL5I4HY76SCZIPKEPECAHB2SDWOQ", id="x402-capability",
    ),
])
def test_live_testnet_rpc_decodes_spend_approved_event(tx_hash, ledger, contract, agent, merchant):
    tx = _live_receipt(tx_hash, ledger)
    events = [e for e in tx["events"] if e["name"] == "SpendApproved"]
    assert len(events) == 1
    event = events[0]
    assert event["contract_id"] == contract
    assert event["merchant"] == merchant
    assert event["agent"] == agent
    assert event["data"]["amount"] == 15_000_000
    assert event["data"]["spent_today"] == 15_000_000


def _live_receipt(tx_hash, ledger):
    from x402_demo.rpc import SorobanRpcClient

    rpc = SorobanRpcClient()
    try:
        tx = rpc.get_transaction(tx_hash)
        if tx is None and ledger < rpc.history_start():
            from console.history import horizon_receipt

            tx = horizon_receipt(tx_hash, ledger)
        assert tx is not None and tx["status"] == "SUCCESS" and tx["ledger"] == ledger
        return tx
    finally:
        rpc.close()


@pytest.mark.parametrize("status,oldest", [("healthy", 100), ("unhealthy", 101)])
def test_missing_live_receipt_requires_confirmed_expiry(monkeypatch, status, oldest):
    from types import SimpleNamespace

    from x402_demo.rpc import SorobanRpcClient

    health = SimpleNamespace(status=status, oldest_ledger=oldest, latest_ledger=120)
    monkeypatch.setattr(SorobanRpcClient, "get_transaction", lambda self, tx_hash: None)
    monkeypatch.setattr(SorobanRpcClient, "_s", lambda self: SimpleNamespace(get_health=lambda: health))
    with pytest.raises(AssertionError if status == "healthy" else RpcError):
        _live_receipt(REHEARSAL_TX, 100)


@pytest.mark.skipif(not LIVE, reason="set ORBITGUARD_LIVE_TESTS=1 to run real testnet RPC checks")
@pytest.mark.parametrize("tx_hash,ledger,contract", [
    pytest.param(
        "cd5f5043929d8107c53d945c3d2ca6eddda727bf769440b0fe977646525a77cf", 6384295,
        REHEARSAL_CONTRACT, id="rehearsal",
    ),
    pytest.param(
        "9df6a4ad17fe2cd4669ff4d9d9436fcb0e6750d469e1c5e83f01cff1a51b2bc6", 6475868,
        "CAY3NGCDVHNE5CS76ZJ5WW5AHGRTD6LN27J36QYKLMG6MJOFELQBYPP7", id="owner",
    ),
])
def test_live_testnet_rpc_decodes_spend_denied_event(tx_hash, ledger, contract):
    denied = _live_receipt(tx_hash, ledger)
    deny_events = [e for e in denied["events"] if e["name"] == "SpendDenied"]
    assert len(deny_events) == 1 and deny_events[0]["contract_id"] == contract
    assert deny_events[0]["data"]["reason"] == "MerchantNotAllowed"


@pytest.mark.skipif(not LIVE, reason="set ORBITGUARD_LIVE_TESTS=1 to run real testnet RPC checks")
def test_live_testnet_rpc_rehearsal_vault():
    from x402_demo.rpc import SorobanRpcClient

    rpc = SorobanRpcClient()
    with closing(rpc):
        config = rpc.get_config(REHEARSAL_CONTRACT)
        assert config["token"] == "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
        assert rpc.get_vault_balance(REHEARSAL_CONTRACT) == 785_000_000
        stats = rpc.get_stats(REHEARSAL_CONTRACT)
        assert stats["approved_count"] == 5 and stats["denied_count"] == 8


@pytest.mark.skipif(not LIVE, reason="set ORBITGUARD_LIVE_TESTS=1 to run real testnet RPC checks")
def test_live_testnet_redteam_rehearsal_contract_matches_committed_evidence():
    import json
    from pathlib import Path

    from x402_demo.rpc import SorobanRpcClient

    root = Path(__file__).resolve().parents[2]
    report = json.loads((root / "redteam" / "results" / "testnet_live.json").read_text(encoding="utf-8"))
    contract_id = report["contract_id"]
    rpc = SorobanRpcClient()

    with closing(rpc):
        config = rpc.get_config(contract_id)
        assert config["owner"] == report["accounts"]["owner"]
        assert config["token"] == "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
        assert config["paused"] is False
        stats = rpc.get_stats(contract_id)
        assert stats == report["final_state"]["stats"]
        assert rpc.get_vault_balance(contract_id) == int(report["final_state"]["vault_balance"])
        policy = rpc.get_policy(contract_id, report["accounts"]["agent_research"])
        assert policy is not None
        assert policy["per_tx_limit"] == 50_000_000 and policy["daily_limit"] == 100_000_000
        # Non-owner policy change failed: the allowlist was not widened.
        assert policy["allowed_merchants"] == [
            report["accounts"]["merchant_data_api"],
            report["accounts"]["merchant_compute"],
        ]

        normal = report["normal_settlement"]
    normal_tx = _live_receipt(normal["tx_hash"], normal["ledger"])
    assert normal_tx is not None and normal_tx["status"] == "SUCCESS"
    approved = [e for e in normal_tx["events"] if e["name"] == "SpendApproved"]
    assert approved and approved[0]["contract_id"] == contract_id
    assert approved[0]["data"]["amount"] == 15_000_000

    scenario = report["scenarios"][0]
    denied_tx = _live_receipt(scenario["tx_hash"], scenario["ledger"])
    assert denied_tx is not None and denied_tx["status"] == "SUCCESS"
    denied = [e for e in denied_tx["events"] if e["name"] == "SpendDenied"]
    assert denied and denied[0]["data"]["reason"] == "AmountExceedsPerTx"


@pytest.mark.parametrize("amount", [None, False, 1.5, "1.0", str(1 << 127)])
def test_partial_rpc_event_does_not_invent_zero_or_truncate_stroops(env, monkeypatch, amount):
    event = env["rpc"].get_contract_events(CONTRACT)[0]
    event.update(name="SpendDenied", data={"amount": amount, "reason": "None", "spent_today": 0})
    monkeypatch.setattr(env["rpc"], "get_contract_events", lambda *a, **kw: [event])
    row, = env["live"].events(CONTRACT)["events"]
    assert row["amount"] is None and row["amount_xlm"] is None
    assert row["reason"] == "Unknown" and not row["approved"]
    assert row["spent_today"] == "0" and row["daily_remaining"] is None


@pytest.mark.parametrize("change", [
    {"approved": "false"}, {"approved": True, "reason": 5}, {"reason": False},
    {"reason": None}, {"spent_today": 1.2}, {"daily_remaining": -1}, {"day": None},
])
def test_simulation_requires_complete_consistent_receipt(change):
    from x402_demo.rpc import SorobanRpcClient

    row = dict(approved=True, reason=0, spent_today=10, daily_remaining=15, day=1)
    assert SorobanRpcClient._receipt(row)["reason"] == "None"
    with pytest.raises(RpcError):
        SorobanRpcClient._receipt({**row, **change})


def test_transaction_reader_requires_matching_reported_hash(monkeypatch):
    from types import SimpleNamespace

    from x402_demo.rpc import SorobanRpcClient

    rpc = SorobanRpcClient()
    response = SimpleNamespace(status="SUCCESS", transaction_hash="a" * 64)
    monkeypatch.setattr(rpc, "_s", lambda: SimpleNamespace(get_transaction=lambda _: response))
    with pytest.raises(RpcError, match="another transaction"):
        rpc.get_transaction(REHEARSAL_TX)
