"""Payment challenge store and replay registry (SQLite, WAL mode).

Every 402 response issues a single-use nonce bound to one payment requirement
(resource, merchant, amount, asset, contract). When a settlement transaction is
accepted, both the nonce and the transaction hash are consumed atomically:

  * a second attempt with the same nonce            -> nonce_already_used
  * a second attempt with the same transaction hash -> tx_already_redeemed

State lives in SQLite (``SOROFENCE_DB_PATH``, default ``.data/sorofence.db``)
with WAL journaling so it survives process restarts. ``commit`` runs inside a
``BEGIN IMMEDIATE`` transaction under a process-local ``threading.Lock``; the
``PRIMARY KEY`` on ``nonce`` and the ``UNIQUE`` constraint on ``tx_hash`` are the
final guard against two writers consuming the same proof. Pass
``db_path=":memory:"`` for an isolated throwaway store (tests, fixtures).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
import weakref
from collections.abc import Callable
from typing import Any

from .storage import connect, default_db_path, is_memory_path

logger = logging.getLogger(__name__)

DEFAULT_TTL_SECONDS = 300


class ChallengeCapacityError(RuntimeError):
    def __init__(self, retry_after: int):
        super().__init__("Payment challenge capacity is temporarily full")
        self.retry_after = retry_after

class ClientQuotaError(ChallengeCapacityError):
    """A single HTTP client reached its outstanding challenge allowance."""


_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS x402_deliveries (
        nonce TEXT PRIMARY KEY, resource_id TEXT NOT NULL, commitment TEXT NOT NULL,
        expires_at INTEGER NOT NULL, body TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS x402_delivery_expiry ON x402_deliveries(expires_at)",
    """CREATE TABLE IF NOT EXISTS x402_issuers (
        nonce TEXT PRIMARY KEY, client TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS x402_client_idx ON x402_issuers(client)",
    """
    CREATE TABLE IF NOT EXISTS x402_challenges (
        nonce TEXT PRIMARY KEY,
        resource_id TEXT NOT NULL,
        requirement TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
    )
    """,
    """CREATE TABLE IF NOT EXISTS x402_order_quotes (
        commitment TEXT PRIMARY KEY,
        nonce TEXT NOT NULL UNIQUE REFERENCES x402_challenges(nonce) ON DELETE CASCADE
    )""",
    """
    CREATE TABLE IF NOT EXISTS x402_redemptions (
        nonce TEXT PRIMARY KEY,
        tx_hash TEXT NOT NULL UNIQUE,
        resource_id TEXT NOT NULL,
        payer TEXT,
        amount TEXT,
        redeemed_at INTEGER NOT NULL,
        issued_at INTEGER,
        expires_at INTEGER
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS x402_meta (
        key TEXT PRIMARY KEY,
        value INTEGER NOT NULL
    )
    """,
)


class ReplayError(Exception):
    """Payment proof rejected by the challenge/nonce registry."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


class X402State:
    def __init__(
        self,
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
        db_path: str | os.PathLike[str] | None = None,
    ):
        self.ttl_seconds = int(ttl_seconds)
        self._clock = clock
        self.db_path = os.fspath(db_path) if db_path is not None else default_db_path()
        self._memory = is_memory_path(self.db_path)
        self._lock = threading.Lock()
        self._conn = connect(self.db_path)
        # A partially constructed or abandoned store may never reach app shutdown.
        self._cleanup = weakref.finalize(self, self._conn.close)
        self._closed = False
        with self._lock:
            for statement in _SCHEMA:
                self._conn.execute(statement)
            self._index_delivery_orders()

    def _index_delivery_orders(self):
        """Keep existing paid orders recognizable when opening a pre-index database."""
        conn = self._conn
        if conn.execute("SELECT 1 FROM x402_meta WHERE key='quotes_indexed'").fetchone():
            return
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT nonce, requirement FROM x402_challenges WHERE requirement LIKE '%delivery_commitment%' "
                "ORDER BY consumed_at IS NULL, issued_at, rowid"
            )
            for nonce, raw in rows:
                commitment = json.loads(raw).get("extra", {}).get("delivery_commitment")
                if commitment:
                    conn.execute("INSERT OR IGNORE INTO x402_order_quotes VALUES (?, ?)", (commitment, nonce))
            conn.execute("INSERT OR IGNORE INTO x402_meta VALUES ('quotes_indexed', 1)")

    # -- lifecycle --------------------------------------------------------

    @property
    def persistent(self) -> bool:
        return not self._memory

    def isolated(self) -> X402State:
        return X402State(ttl_seconds=self.ttl_seconds, clock=self._clock, db_path=":memory:")

    def close(self) -> None:
        """Close the SQLite connection (state on disk remains for the next process)."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._cleanup.detach()
                self._closed = True

    def __enter__(self) -> X402State:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _conn_for_write(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("X402State connection is closed")
        return self._conn

    # -- challenges -------------------------------------------------------

    MAX_OPEN_CHALLENGES = 1000
    MAX_CLIENT_CHALLENGES = 32
    EXPIRED_RETENTION_SECONDS = 3600

    def _purge_locked(self, now: int) -> None:
        self._conn.execute("DELETE FROM x402_deliveries WHERE expires_at <= ?", (now,))
        # Keep recently expired challenges for up to EXPIRED_RETENTION_SECONDS so
        # stale submissions report `nonce_expired` instead of `nonce_unknown`.
        cutoff = now - self.EXPIRED_RETENTION_SECONDS
        self._conn.execute(
            "DELETE FROM x402_challenges WHERE consumed_at IS NULL AND expires_at < ?",
            (cutoff,),
        )
        # Limit the number of open challenges created by GET /x402/* requests.
        row = self._conn.execute(
            "SELECT COUNT(*) AS c FROM x402_challenges WHERE consumed_at IS NULL"
        ).fetchone()
        open_count = int(row["c"]) if row is not None else 0
        if open_count >= self.MAX_OPEN_CHALLENGES:
            # Expired challenges may be reclaimed under pressure. Never evict
            # an unexpired nonce: a client may already have paid on chain.
            self._conn.execute(
                "DELETE FROM x402_challenges WHERE consumed_at IS NULL AND expires_at < ?", (now,),
            )
            row = self._conn.execute(
                "SELECT COUNT(*) AS c, MIN(expires_at) AS first_expiry FROM x402_challenges WHERE consumed_at IS NULL"
            ).fetchone()
            if row["c"] >= self.MAX_OPEN_CHALLENGES:
                raise ChallengeCapacityError(max(1, int(row["first_expiry"]) - now + 1))

    def issue(
        self,
        resource_id: str,
        make_requirement: Callable[[str, int], dict[str, Any]],
        *,
        ttl_seconds: int | None = None,
        client: str | None = None,
        delivery_commitment: str | None = None,
    ) -> dict[str, Any]:
        """Repeat an open, unchanged delivery order or create one new quote."""
        with self._lock:
            conn = self._conn_for_write()
            conn.execute("BEGIN IMMEDIATE")
            try:
                now = int(self._clock())
                if delivery_commitment is not None:
                    row = conn.execute(
                        "SELECT c.* FROM x402_order_quotes q JOIN x402_challenges c USING(nonce) "
                        "WHERE q.commitment=?", (delivery_commitment,),
                    ).fetchone()
                    if row is not None:
                        saved = self._challenge_row(row)
                        if saved["consumed_at"] is not None:
                            raise ReplayError("already_paid", "Recover the original response from /delivery")
                        if saved["expires_at"] < now:
                            raise ReplayError("quote_expired", "Reconcile the earlier payment before ordering again")
                        if (saved["resource_id"] != resource_id or
                                saved["requirement"] != make_requirement(saved["nonce"], saved["expires_at"])):
                            raise ReplayError("order_changed", "The original order has different terms")
                        conn.execute("COMMIT")
                        return saved
                if client:
                    issuer = hashlib.sha256(client.encode()).hexdigest()
                    conn.execute("DELETE FROM x402_issuers WHERE NOT EXISTS (SELECT 1 FROM x402_challenges c "
                                 "WHERE c.nonce=x402_issuers.nonce AND c.consumed_at IS NULL AND c.expires_at>=?)", (now,))
                    count, expiry = conn.execute(
                        "SELECT COUNT(*), MIN(expires_at) FROM x402_issuers JOIN x402_challenges USING(nonce) "
                        "WHERE client=?", (issuer,),
                    ).fetchone()
                    if count >= self.MAX_CLIENT_CHALLENGES:
                        raise ClientQuotaError(max(1, expiry - now + 1))
                self._purge_locked(now)
                ttl = self.ttl_seconds if ttl_seconds is None else int(ttl_seconds)
                nonce = secrets.token_hex(16)
                if client:
                    conn.execute("INSERT INTO x402_issuers VALUES (?, ?)", (nonce, issuer))
                expires_at = now + ttl
                requirement = make_requirement(nonce, expires_at)
                record = {
                    "nonce": nonce,
                    "resource_id": resource_id,
                    "requirement": requirement,
                    "issued_at": now,
                    "expires_at": expires_at,
                    "consumed_at": None,
                }
                conn.execute(
                    "INSERT INTO x402_challenges (nonce, resource_id, requirement, issued_at, expires_at, consumed_at) "
                    "VALUES (?, ?, ?, ?, ?, NULL)",
                    (nonce, resource_id, json.dumps(requirement, separators=(",", ":"), sort_keys=True), now, expires_at),
                )
                commitment = requirement.get("extra", {}).get("delivery_commitment")
                if delivery_commitment is not None and commitment != delivery_commitment:
                    raise ValueError("Missing original delivery commitment")
                if commitment:
                    conn.execute("INSERT INTO x402_order_quotes VALUES (?, ?)", (commitment, nonce))
                conn.execute(
                    "INSERT INTO x402_meta (key, value) VALUES ('issued_total', 1) "
                    "ON CONFLICT(key) DO UPDATE SET value = value + 1"
                )
                conn.execute("COMMIT")
                return record
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    @staticmethod
    def _challenge_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "nonce": row["nonce"],
            "resource_id": row["resource_id"],
            "requirement": json.loads(row["requirement"]),
            "issued_at": int(row["issued_at"]),
            "expires_at": int(row["expires_at"]),
            "consumed_at": None if row["consumed_at"] is None else int(row["consumed_at"]),
        }

    def get_challenge(self, nonce: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM x402_challenges WHERE nonce = ?", (nonce,)).fetchone()
            return self._challenge_row(row) if row is not None else None

    def _is_nonce_used_locked(self, nonce: str) -> bool:
        return self._conn.execute("SELECT 1 FROM x402_redemptions WHERE nonce = ?", (nonce,)).fetchone() is not None

    def check_challenge(self, nonce: str, resource_id: str) -> dict[str, Any]:
        """Validate that ``nonce`` is an open, unexpired challenge for ``resource_id``."""
        with self._lock:
            now = int(self._clock())
            row = self._conn.execute("SELECT * FROM x402_challenges WHERE nonce = ?", (nonce,)).fetchone()
            if row is None:
                if self._is_nonce_used_locked(nonce):
                    raise ReplayError("nonce_already_used", "this payment nonce has already been settled")
                raise ReplayError("nonce_unknown", "unknown payment nonce; request a fresh 402 challenge")
            rec = self._challenge_row(row)
            if rec["consumed_at"] is not None or self._is_nonce_used_locked(nonce):
                raise ReplayError("nonce_already_used", "this payment nonce has already been settled")
            if rec["expires_at"] < now:
                raise ReplayError("nonce_expired", "the payment challenge has expired; request a fresh 402")
            if rec["resource_id"] != resource_id:
                raise ReplayError("nonce_resource_mismatch", "the payment nonce was issued for a different resource")
            return rec

    def check_tx_unused(self, tx_hash: str) -> None:
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM x402_redemptions WHERE tx_hash = ?", (tx_hash,)).fetchone()
            if row is not None:
                raise ReplayError("tx_already_redeemed", "this settlement transaction has already been redeemed")

    def commit(
        self,
        nonce: str,
        tx_hash: str,
        *,
        resource_id: str,
        payer: str | None = None,
        amount: str | None = None,
        delivery: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Atomically consume ``nonce`` and ``tx_hash``. Raises ReplayError on conflict."""
        with self._lock:
            conn = self._conn_for_write()
            conn.execute("BEGIN IMMEDIATE")
            try:
                now = int(self._clock())
                if conn.execute("SELECT 1 FROM x402_redemptions WHERE tx_hash = ?", (tx_hash,)).fetchone():
                    raise ReplayError("tx_already_redeemed", "this settlement transaction has already been redeemed")
                if conn.execute("SELECT 1 FROM x402_redemptions WHERE nonce = ?", (nonce,)).fetchone():
                    raise ReplayError("nonce_already_used", "this payment nonce has already been settled")
                row = conn.execute("SELECT * FROM x402_challenges WHERE nonce = ?", (nonce,)).fetchone()
                if row is None:
                    raise ReplayError("nonce_unknown", "unknown payment nonce")
                if row["resource_id"] != resource_id:
                    raise ReplayError("nonce_resource_mismatch", "nonce was issued for a different resource")
                if int(row["expires_at"]) < now:
                    raise ReplayError("nonce_expired", "the payment challenge has expired")
                if row["consumed_at"] is not None:
                    raise ReplayError("nonce_already_used", "this payment nonce has already been settled")
                redemption = {
                    "nonce": nonce,
                    "tx_hash": tx_hash,
                    "resource_id": resource_id,
                    "payer": payer,
                    "amount": amount,
                    "redeemed_at": now,
                    "issued_at": int(row["issued_at"]),
                    "expires_at": int(row["expires_at"]),
                }
                try:
                    conn.execute(
                        "INSERT INTO x402_redemptions "
                        "(nonce, tx_hash, resource_id, payer, amount, redeemed_at, issued_at, expires_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            nonce,
                            tx_hash,
                            resource_id,
                            payer,
                            amount,
                            now,
                            redemption["issued_at"],
                            redemption["expires_at"],
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    message = str(exc).lower()
                    conn.execute("ROLLBACK")
                    if "tx_hash" in message:
                        raise ReplayError(
                            "tx_already_redeemed", "this settlement transaction has already been redeemed"
                        ) from exc
                    raise ReplayError("nonce_already_used", "this payment nonce has already been settled") from exc
                # The buyer committed to a private retrieval key before paying.
                # Save the exact result in the same commit as proof consumption.
                commitment = json.loads(row["requirement"]).get("extra", {}).get("delivery_commitment")
                if commitment:
                    if delivery is None:
                        raise ValueError("Missing paid response")
                    conn.execute(
                        "INSERT INTO x402_deliveries(nonce, resource_id, commitment, expires_at, body) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (nonce, resource_id, commitment, now + 3600, json.dumps(delivery, allow_nan=False)),
                    )
                conn.execute("UPDATE x402_challenges SET consumed_at = ? WHERE nonce = ?", (now, nonce))
                conn.execute("COMMIT")
                return redemption
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def recover(self, resource_id: str, nonce: str, key: str) -> dict[str, Any] | None:
        """Read a previously delivered snapshot without redeeming another payment."""
        if len(key) != 64 or len(nonce) != 32:
            return None
        commitment = hashlib.sha256(key.encode()).hexdigest()
        with self._lock:
            row = self._conn.execute(
                "SELECT body FROM x402_deliveries WHERE nonce=? AND resource_id=? AND commitment=? AND expires_at>?",
                (nonce, resource_id, commitment, int(self._clock())),
            ).fetchone()
        return json.loads(row["body"]) if row else None

    # -- inspection / reset ----------------------------------------------

    def stats(self) -> dict[str, Any]:
        """Read the counters and latest receipts from one SQLite snapshot."""
        with self._lock, self._conn:
            # The lock only covers this instance. A deferred read transaction
            # keeps the same snapshot while another WAL connection settles.
            self._conn.execute("BEGIN")
            now = int(self._clock())
            meta_row = self._conn.execute("SELECT value FROM x402_meta WHERE key = 'issued_total'").fetchone()
            issued_total = int(meta_row["value"]) if meta_row is not None else 0
            open_challenges = self._conn.execute(
                "SELECT COUNT(*) AS c FROM x402_challenges WHERE consumed_at IS NULL AND expires_at >= ?",
                (now,),
            ).fetchone()["c"]
            rows = self._conn.execute(
                "SELECT nonce, tx_hash, resource_id, payer, amount, redeemed_at, issued_at, expires_at "
                "FROM x402_redemptions ORDER BY redeemed_at DESC, rowid DESC LIMIT 20"
            ).fetchall()
            recent = [
                {
                    "nonce": row["nonce"],
                    "tx_hash": row["tx_hash"],
                    "resource_id": row["resource_id"],
                    "payer": row["payer"],
                    "amount": row["amount"],
                    "redeemed_at": int(row["redeemed_at"]),
                    "issued_at": row["issued_at"],
                    "expires_at": row["expires_at"],
                }
                for row in rows
            ]
            redeemed_count = int(self._conn.execute("SELECT COUNT(*) AS c FROM x402_redemptions").fetchone()["c"])
            return {
                "issued_total": issued_total,
                "open_challenges": int(open_challenges),
                "redeemed_count": redeemed_count,
                "used_nonces": redeemed_count,
                "recent_redemptions": recent,
                "ttl_seconds": self.ttl_seconds,
                "persistent": self.persistent,
                "backend": "sqlite-wal" if self.persistent else "sqlite-memory",
            }

    def reset(self) -> None:
        with self._lock:
            conn = self._conn_for_write()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM x402_issuers")
                conn.execute("DELETE FROM x402_challenges")
                conn.execute("DELETE FROM x402_redemptions")
                conn.execute("DELETE FROM x402_deliveries")
                conn.execute("DELETE FROM x402_meta")
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
