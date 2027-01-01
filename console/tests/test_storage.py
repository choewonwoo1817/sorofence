"""Check path handling against actual SQLite connections, independent of RPC."""

import gc
import sqlite3
from contextlib import closing

import pytest

from console.escalation import EscalationQueue
from x402_demo.registry import X402State
from x402_demo.storage import DB_PATH_ENV, connect, default_db_path, is_memory_path


@pytest.mark.parametrize("factory", [X402State, EscalationQueue])
def test_store_closes_abandoned_connection_and_allows_repeat_close(factory):
    store = factory(db_path=":memory:")
    conn = store._conn
    del store
    gc.collect()
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
    with factory(db_path=":memory:") as managed:
        other = managed._conn
    managed.close()
    with pytest.raises(sqlite3.ProgrammingError):
        other.execute("SELECT 1")


@pytest.mark.parametrize("as_uri", [False, True])
def test_configured_path_reopens_same_database(monkeypatch, tmp_path, as_uri):
    target = tmp_path / "한 글 #1" / "100% paid.db"
    configured = target.as_uri() + "?mode=rwc" if as_uri else str(target)
    monkeypatch.setenv(DB_PATH_ENV, configured)
    assert default_db_path() == configured
    assert not is_memory_path(configured)
    with closing(connect(default_db_path())) as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert db.execute("PRAGMA synchronous").fetchone()[0] == 2
        db.execute("CREATE TABLE example (n INTEGER)")
        db.execute("INSERT INTO example VALUES (17)")
    assert target.is_file()
    with closing(connect(target)) as reopened:
        assert reopened.execute("SELECT n FROM example").fetchone()[0] == 17


@pytest.mark.parametrize("uri", ["file::memory:?cache=shared", "file:demo?cache=shared&mode=memory"])
def test_memory_uri_is_shared_only_while_open(monkeypatch, tmp_path, uri):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(DB_PATH_ENV, uri)
    assert default_db_path() == uri and is_memory_path(uri)
    with closing(X402State()) as state, EscalationQueue() as queue:
        assert not queue.persistent
        assert state.stats()["backend"] == "sqlite-memory"
        with closing(connect(uri)) as reader:
            assert reader.execute("SELECT count(*) FROM escalation_items").fetchone()[0] == 0
    with closing(connect(uri)) as fresh:
        assert not fresh.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    assert not list(tmp_path.iterdir())


def test_disk_uri_named_like_memory_is_not_temporary():
    assert not is_memory_path("file::memory:archive")
    assert not is_memory_path("file:jobs?name=mode=memory")
    assert is_memory_path(":memory:")
    assert is_memory_path("file:jobs?mode=memory&cache=private")


def test_same_delivery_order_across_seller_connections_and_restart(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from x402_demo.registry import ReplayError

    db = tmp_path / "seller.db"
    commitment = "a" * 64

    def issue(state):
        return state.issue("report", lambda nonce, expiry: {
            "extra": {"delivery_commitment": commitment, "nonce": nonce, "expires_at": expiry}
        }, delivery_commitment=commitment)

    with X402State(db_path=db) as first, X402State(db_path=db) as second:
        with ThreadPoolExecutor(max_workers=6) as workers:
            records = list(workers.map(issue, [first, second] * 5))
        assert len({r["nonce"] for r in records}) == first.stats()["issued_total"] == 1
        first.commit(records[0]["nonce"], "b" * 64, resource_id="report", delivery={"ok": True})

    # Reopen a database whose purchases predate the quote index.
    with closing(connect(db)) as conn:
        conn.execute("DROP TABLE x402_order_quotes")
        conn.execute("DELETE FROM x402_meta WHERE key='quotes_indexed'")
    with X402State(db_path=db) as reopened:
        with pytest.raises(ReplayError) as error:
            issue(reopened)
        assert error.value.code == "already_paid"
        assert reopened.stats()["issued_total"] == reopened.stats()["redeemed_count"] == 1
