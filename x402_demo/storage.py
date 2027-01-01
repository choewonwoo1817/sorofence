"""Durable SQLite storage helpers shared by the x402 replay registry and the
owner approval queue.

Both stores use a single WAL-mode SQLite database. The path is taken from the
``ORBITGUARD_DB_PATH`` environment variable and defaults to
``.data/sorofence.db`` in the repository (gitignored). ``":memory:"`` is
accepted for tests and throwaway runs.

WAL lets readers continue while a writer commits and survives process restarts
without losing committed rows; every mutation uses an explicit
``BEGIN IMMEDIATE`` transaction so concurrent writers (threads or processes)
are serialised by SQLite and constraint violations (``PRIMARY KEY`` /
``UNIQUE``) remain the final authority on double-consumption.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit
from urllib.request import url2pathname

from sorofence_core.resources import DATA_ROOT
from sorofence_core.settings import setting

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_RELATIVE = Path(".data") / "sorofence.db"
DB_PATH_ENV = "ORBITGUARD_DB_PATH"


def default_db_path() -> str:
    """Resolve the SQLite database path: ``ORBITGUARD_DB_PATH`` or ``.data/sorofence.db``."""
    raw = setting("DB_PATH").strip()
    if raw:
        if raw == ":memory:" or raw.startswith("file:"):
            return raw
        return str(Path(raw).expanduser())
    # Installed site-packages can be read-only and shared across OS users.
    base = ROOT if DATA_ROOT == ROOT else Path.home() / ".sorofence"
    return str(base / DEFAULT_DB_RELATIVE)


def is_memory_path(db_path: str | os.PathLike[str]) -> bool:
    text = os.fspath(db_path)
    if not text.startswith("file:"):
        return text in ("", ":memory:")
    uri = urlsplit(text)
    options = dict(parse_qsl(uri.query, keep_blank_values=True))
    return unquote(uri.path) in ("", ":memory:") or options.get("mode") == "memory"


def connect(db_path: str | os.PathLike[str]) -> sqlite3.Connection:
    """Open a connection with WAL journaling, foreign keys and a busy timeout."""
    path = os.fspath(db_path)
    memory = is_memory_path(path)
    if not memory:
        # Only the parent directory is a filesystem path. Pass the original
        # URI to SQLite so it sees the encoded filename and query options.
        filename = path
        if path.startswith("file:"):
            uri = urlsplit(path)
            if uri.netloc not in ("", "localhost"):
                raise ValueError("Expected a local SQLite file URI")
            filename = url2pathname(uri.path)
        Path(filename).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        path,
        timeout=30.0,
        isolation_level=None,  # explicit BEGIN / COMMIT, never implicit transactions
        check_same_thread=False,
        uri=path.startswith("file:"),
    )
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA foreign_keys = ON")
        if not memory:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        return conn
    except BaseException:
        conn.close()
        raise
