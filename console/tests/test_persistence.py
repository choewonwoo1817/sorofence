"""Persistence and restart-survival tests for the SQLite (WAL) state stores.

Covers the two stores that must survive a process restart:
  * x402 replay registry (``x402_demo.registry.X402State``) — nonces and
    redeemed transaction hashes
  * owner approval queue (``console.escalation.EscalationQueue``) — escalation
    items and their transitions
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from console.app import SimulationRuntime, create_app
from console.escalation import EscalationError, EscalationQueue
from console.live import LiveRpcService
from console.tests.fakes import AGENT_ADDR, MERCHANT_ADDR, FakeRpc, make_evidence, tx_hash_for
from x402_demo.catalog import SPECS_BY_ID, X402Config
from x402_demo.merchant import MerchantService
from x402_demo.protocol import (
    HEADER_REQUIRED,
    HEADER_SIGNATURE,
    build_payment_payload,
    decode_header,
    encode_header,
)
from x402_demo.registry import ReplayError, X402State
from x402_demo.storage import DB_PATH_ENV, connect, default_db_path, is_memory_path

NOW = 1_797_945_000  # matches console.tests.fakes.FakeRpc created_at


class Clock:
    def __init__(self, now: float = float(NOW)):
        self.now = float(now)

    def __call__(self) -> float:
        return self.now


def _service(db_path: Path, clock: Clock, *, rpc: FakeRpc | None = None):
    evidence = rpc.evidence if rpc is not None else make_evidence()
    rpc = rpc or FakeRpc(evidence)
    config = X402Config.from_evidence(evidence, source="persistence-test")
    state = X402State(ttl_seconds=300, clock=clock, db_path=db_path)
    service = MerchantService(config, rpc=rpc, state=state, clock=clock)
    return state, service, config, rpc


def _proof_headers(payment_required: dict, requirement: dict, tx_hash: str, agent: str) -> dict[str, str]:
    payload = build_payment_payload(
        resource_url=payment_required["resource"]["url"],
        description=payment_required["resource"]["description"],
        requirement=requirement,
        tx_hash=tx_hash,
        agent=agent,
    )
    return {HEADER_SIGNATURE: encode_header(payload)}


def _wal_mode(db_path: Path) -> str:
    conn = sqlite3.connect(db_path)
    try:
        return str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    finally:
        conn.close()


def test_x402_registry_uses_wal_sqlite_and_blocks_replay_after_restart(tmp_path):
    db_path = tmp_path / "sorofence.db"
    clock = Clock()

    state1, service1, config1, rpc = _service(db_path, clock)
    challenge = service1.handle("market-intel", base_url="http://127.0.0.1:8787")
    assert challenge.status == 402
    payment_required = decode_header(challenge.headers[HEADER_REQUIRED])
    requirement = payment_required["accepts"][0]
    tx_hash = tx_hash_for(SPECS_BY_ID["market-intel"])
    headers = _proof_headers(payment_required, requirement, tx_hash, AGENT_ADDR["agent-research"])

    settled = service1.handle("market-intel", headers=headers, base_url="http://127.0.0.1:8787")
    assert settled.status == 200, settled.body
    assert _wal_mode(db_path) == "wal"

    # Simulate a process restart: close the connection and rebuild every object.
    state1.close()
    del state1, service1

    state2, service2, config2, _ = _service(db_path, clock, rpc=rpc)
    assert state2.stats()["persistent"] is True
    assert state2.stats()["redeemed_count"] == 1

    # Same proof (same nonce) is still rejected after the restart.
    replay_same = service2.handle("market-intel", headers=headers, base_url="http://127.0.0.1:8787")
    assert replay_same.status == 402
    assert replay_same.body["error"] == "nonce_already_used"

    # A fresh challenge with the already-redeemed tx hash is still rejected too.
    fresh = service2.handle("market-intel", base_url="http://127.0.0.1:8787")
    assert fresh.status == 402
    fresh_pr = decode_header(fresh.headers[HEADER_REQUIRED])
    fresh_req = fresh_pr["accepts"][0]
    assert fresh_req["extra"]["nonce"] != requirement["extra"]["nonce"]
    replay_tx = service2.handle(
        "market-intel",
        headers=_proof_headers(fresh_pr, fresh_req, tx_hash, AGENT_ADDR["agent-research"]),
        base_url="http://127.0.0.1:8787",
    )
    assert replay_tx.status == 402
    assert replay_tx.body["error"] == "tx_already_redeemed"

    # And through the HTTP surface of a brand-new app instance.
    live = LiveRpcService(rpc, ttl_seconds=60, clock=lambda: 0.0)
    app2 = create_app(
        runtime=SimulationRuntime(),
        x402_service=service2,
        live_service=live,
        db_path=tmp_path / "console.db",
    )
    client2 = TestClient(app2)
    http_replay = client2.get("/x402/market-intel", headers=headers)
    assert http_replay.status_code == 402
    assert http_replay.json()["error"] == "nonce_already_used"
    state2.close()
    assert config2.contract_id == config1.contract_id


def test_escalation_queue_survives_restart_with_status_and_dedupe(tmp_path):
    db_path = tmp_path / "sorofence.db"
    clock = Clock(1_800_000_000)
    denial = {
        "source": "x402",
        "resource_id": "partner-feed",
        "agent_id": "agent-research",
        "agent_address": AGENT_ADDR["agent-research"],
        "merchant_id": "merchant-unlisted",
        "merchant_address": MERCHANT_ADDR["merchant-unlisted"],
        "merchant_label": "Partner feed",
        "amount": 1 * 10_000_000,
        "amount_xlm": "1",
        "reason": "MerchantNotAllowed",
        "tx_hash": "ab" * 32,
    }
    context = {
        "policy": {
            "active": True,
            "per_tx_limit": str(5 * 10_000_000),
            "daily_limit": str(10 * 10_000_000),
            "allowed_merchants": [MERCHANT_ADDR["merchant-data-api"], MERCHANT_ADDR["merchant-compute"]],
            "expires_at": 0,
        },
        "spent_day": 20809,
        "spent_today": 0,
        "now": 1_797_945_000,
        "vault_balance": 20 * 10_000_000,
    }

    queue1 = EscalationQueue(clock=clock, db_path=db_path)
    created = queue1.create_from_denial(denial, context)
    assert created["outcome"] == "escalated"
    item_id = created["item"]["id"]
    assert queue1.mark_prepared(
        item_id, {"owner": "OWNER", "contract_id": "C", "xdr": "AAAA"}
    )["status"] == "prepared"
    queue1.close()
    del queue1
    assert _wal_mode(db_path) == "wal"

    # A new process/queue sees the prepared item and cannot re-prepare a closed one.
    queue2 = EscalationQueue(clock=clock, db_path=db_path)
    assert queue2.persistent is True
    listed = queue2.list_items()
    assert listed["total"] == 1
    assert listed["counts"]["prepared"] == 1
    assert listed["items"][0]["id"] == item_id
    assert listed["items"][0]["prepared"]["xdr"] == "AAAA"

    deduped = queue2.create_from_denial(denial, context)
    assert deduped["outcome"] == "escalated" and deduped["deduplicated"] is True
    assert deduped["item"]["id"] == item_id

    resolved = queue2.resolve(item_id, tx_hash="ef" * 32, note="signed in Freighter")
    assert resolved["status"] == "resolved"
    with pytest.raises(EscalationError) as exc:
        queue2.mark_prepared(item_id, {"owner": "OWNER"})
    assert exc.value.code == "escalation_closed"
    queue2.close()

    # After restart the resolved status and resolution details are still there,
    # and only a distinct transaction can open a fresh item.
    queue3 = EscalationQueue(clock=clock, db_path=db_path)
    final = queue3.get(item_id)
    assert final["status"] == "resolved"
    assert final["resolution"]["tx_hash"] == "ef" * 32
    assert queue3.create_from_denial(denial, context)["outcome"] == "already_reviewed"
    reopened = queue3.create_from_denial({**denial, "tx_hash": "08" * 32}, context)
    assert reopened["outcome"] == "escalated"
    assert reopened["item"]["id"] != item_id
    assert queue3.list_items()["total"] == 2
    # Equal price and policy do not make two different receipts the same request.
    separate = queue3.create_from_denial({**denial, "tx_hash": "BC" * 32}, context)["item"]
    assert separate["id"] != reopened["item"]["id"]
    assert separate["denial_tx_hash"] == "bc" * 32
    assert queue3.create_from_denial({**denial, "tx_hash": "bc" * 32}, context)["item"]["id"] == separate["id"]
    assert queue3.create_from_denial({**denial, "tx_hash": 42}, context)["outcome"] == "not_escalatable"
    queue3.dismiss(separate["id"])
    assert queue3.get(reopened["item"]["id"])["status"] == "open"
    queue3.reset()
    assert queue3.list_items()["total"] == 0
    queue3.close()


def test_env_var_selects_sqlite_path_and_default_is_gitignored_data_dir(tmp_path, monkeypatch):
    monkeypatch.delenv(DB_PATH_ENV, raising=False)
    default = Path(default_db_path())
    assert default.is_absolute()
    assert default.parts[-2:] == (".data", "sorofence.db")
    assert is_memory_path(":memory:")
    gitignore = (Path(__file__).resolve().parents[2] / ".gitignore").read_text(encoding="utf-8")
    assert ".data/" in gitignore

    env_db = tmp_path / "custom" / "nested" / "state.db"
    monkeypatch.setenv(DB_PATH_ENV, str(env_db))
    assert default_db_path() == str(env_db)
    state = X402State(clock=Clock())
    assert state.db_path == str(env_db)
    assert env_db.exists()
    assert _wal_mode(env_db) == "wal"
    state.close()
    queue = EscalationQueue(clock=Clock())
    assert queue.db_path == str(env_db)
    assert queue.persistent is True
    queue.close()

    monkeypatch.setenv(DB_PATH_ENV, ":memory:")
    memory_state = X402State(clock=Clock())
    assert memory_state.persistent is False
    assert memory_state.stats()["backend"] == "sqlite-memory"
    memory_state.close()


def test_atomic_nonce_and_tx_consumption_across_threads_and_connections(tmp_path):
    db_path = tmp_path / "concurrency.db"
    clock = Clock()
    state_a = X402State(ttl_seconds=300, clock=clock, db_path=db_path)
    state_b = X402State(ttl_seconds=300, clock=clock, db_path=db_path)

    def requirement(nonce: str, expires_at: int) -> dict:
        return {"nonce": nonce, "expires_at": expires_at}

    # 1. Same nonce + tx raced from 8 threads over two connections: exactly one winner.
    record = state_a.issue("market-intel", requirement)
    nonce = record["nonce"]
    tx_hash = "1" * 64
    barrier = threading.Barrier(8)
    successes: list[dict] = []
    errors: list[ReplayError] = []
    guard = threading.Lock()

    def worker(index: int) -> None:
        target = state_a if index % 2 == 0 else state_b
        barrier.wait()
        try:
            redemption = target.commit(nonce, tx_hash, resource_id="market-intel", payer="G", amount="1")
            with guard:
                successes.append(redemption)
        except ReplayError as exc:
            with guard:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(successes) == 1, f"expected one winner, got {len(successes)}"
    assert len(errors) == 7
    assert {e.code for e in errors} <= {"tx_already_redeemed", "nonce_already_used"}
    assert state_b.stats()["redeemed_count"] == 1

    # 2. Two different nonces racing with the same tx hash: the UNIQUE(tx_hash)
    #    constraint allows only one redemption even across connections.
    rec_a = state_a.issue("market-intel", requirement)
    rec_b = state_a.issue("market-intel", requirement)
    shared_tx = "2" * 64
    barrier2 = threading.Barrier(2)
    outcome: list[str] = []

    def worker2(state: X402State, issue_nonce: str) -> None:
        barrier2.wait()
        try:
            state.commit(issue_nonce, shared_tx, resource_id="market-intel", payer="G", amount="1")
            outcome.append("ok")
        except ReplayError as exc:
            outcome.append(exc.code)

    threads2 = [
        threading.Thread(target=worker2, args=(state_a, rec_a["nonce"])),
        threading.Thread(target=worker2, args=(state_b, rec_b["nonce"])),
    ]
    for thread in threads2:
        thread.start()
    for thread in threads2:
        thread.join(timeout=30)
    assert sorted(outcome) == ["ok", "tx_already_redeemed"]
    assert state_a.stats()["redeemed_count"] == 2  # 1 from part 1 + 1 from part 2

    # 3. SQLite constraints exist on disk as the last line of defence.
    conn = connect(db_path)
    try:
        indexes = {
            row["name"]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'x402_redemptions'")
        }
        table_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'x402_redemptions'"
        ).fetchone()["sql"]
        assert "tx_hash TEXT NOT NULL UNIQUE" in table_sql
        assert "nonce TEXT PRIMARY KEY" in table_sql
        assert len(indexes) >= 2
    finally:
        conn.close()
    state_a.close()
    state_b.close()


def test_installed_wheel_keeps_local_state_outside_site_packages(monkeypatch, tmp_path):
    from x402_demo import storage

    monkeypatch.delenv(storage.DB_PATH_ENV, raising=False)
    monkeypatch.setattr(storage, "DATA_ROOT", tmp_path / "site" / "data")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert Path(storage.default_db_path()) == tmp_path / ".sorofence" / ".data" / "sorofence.db"


def test_registry_stats_use_one_snapshot_during_settlement(tmp_path):
    db_path = tmp_path / "payments.db"
    clock = Clock()
    with X402State(db_path=db_path, clock=clock) as reader, X402State(db_path=db_path, clock=clock) as writer:
        pending = writer.issue("market-intel", lambda nonce, expires: {"price": "15000000"})

        # Commit a normal purchase between reading open challenges and recent receipts.
        def settle(sql):
            if sql.startswith("SELECT nonce, tx_hash"):
                writer.commit(pending["nonce"], "a" * 64, resource_id="market-intel", amount="15000000")

        reader._conn.set_trace_callback(settle)
        try:
            before = reader.stats()
        finally:
            reader._conn.set_trace_callback(None)
        after = reader.stats()
        assert (before["issued_total"], before["open_challenges"], before["redeemed_count"]) == (1, 1, 0)
        assert before["recent_redemptions"] == []
        assert (after["issued_total"], after["open_challenges"], after["redeemed_count"]) == (1, 0, 1)
        assert after["recent_redemptions"][0]["amount"] == "15000000"

    with X402State(db_path=db_path, clock=clock) as restarted:
        assert restarted.stats() == after


def test_registry_stats_release_read_transaction_on_error(tmp_path):
    class UnavailableClock:
        available = False

        def __call__(self):
            if not self.available:
                raise RuntimeError("Clock unavailable")
            return NOW

    clock = UnavailableClock()
    with X402State(db_path=tmp_path / "retry.db", clock=clock) as state:
        with pytest.raises(RuntimeError, match="Clock unavailable"):
            state.stats()
        assert not state._conn.in_transaction
        clock.available = True
        state.issue("market-intel", lambda nonce, expires: {"price": "15000000"})
        assert state.stats()["open_challenges"] == 1
