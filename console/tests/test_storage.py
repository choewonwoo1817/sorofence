"""Check path handling against actual SQLite connections, independent of RPC."""

from contextlib import closing

import pytest

from console.escalation import EscalationQueue
from x402_demo.registry import X402State
from x402_demo.storage import DB_PATH_ENV, connect, default_db_path, is_memory_path


@pytest.mark.parametrize("as_uri", [False, True])
def test_configured_path_reopens_same_database(monkeypatch, tmp_path, as_uri):
    target = tmp_path / "한 글 #1" / "100% paid.db"
    configured = target.as_uri() + "?mode=rwc" if as_uri else str(target)
    monkeypatch.setenv(DB_PATH_ENV, configured)
    assert default_db_path() == configured
    assert not is_memory_path(configured)
    with closing(connect(default_db_path())) as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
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
