"""Owner approval queue (escalation) for policy-denied agent payments.

When the on-chain policy denies an x402 payment for a reason the vault owner can
lift with ``update_policy`` (an unlisted merchant, a per-transaction or daily
limit, an expired policy), the denial is not a dead end. The console records an
*escalation item*: the denial context, the current policy, and a minimal policy
patch that would make the same payment pass.

The owner decides. The console never signs: ``/api/escalations/{id}/prepare``
feeds the patch to the same owner-transaction builder the Wallet screen uses
(``console.owner_actions.prepare_owner_tx``) and returns an unsigned XDR that
the vault owner's browser wallet signs and submits.

Every proposal is verified against the off-chain mirror of the contract rules
(``evaluate_rules``) before it is queued, so an item is only created when the
patched policy actually approves the denied payment.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time
import weakref
from collections.abc import Callable
from typing import Any

from x402_demo.storage import connect, default_db_path, is_memory_path
from x402_demo.validation import ValidationError, is_valid_account_id, normalize_tx_hash

from .policy_diff import ANALYSIS_VERSION, analyze_escalation_item, format_xlm
from .preflight import DAY_SECONDS, I128_MAX, Policy, evaluate_rules

logger = logging.getLogger(__name__)

# Deny reasons the owner can lift with update_policy.
ESCALATABLE_REASONS: tuple[str, ...] = (
    "MerchantNotAllowed",
    "AmountExceedsPerTx",
    "AmountExceedsDailyLimit",
    "PolicyExpired",
)
# Deny reasons that are not solved by editing one agent's policy.
NON_ESCALATABLE_REASONS: tuple[str, ...] = (
    "VaultPaused",
    "AgentNotRegistered",
    "AgentRevoked",
    "VaultInsufficient",
    "InvalidAmount",
)
MAX_MERCHANTS = 32
POLICY_EXTENSION_SECONDS = 7 * DAY_SECONDS
MAX_ITEMS = 200
REASON_LABELS = {
    "MerchantNotAllowed": "Merchant not on the agent allowlist",
    "AmountExceedsPerTx": "Amount above the per-transaction limit",
    "AmountExceedsDailyLimit": "Amount above today's remaining budget",
    "PolicyExpired": "Agent policy has expired",
}


class EscalationError(ValueError):
    """Invalid escalation transition or unknown item."""

    def __init__(self, code: str, detail: str, status: int = 400):
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.status = status


def _as_int(value: Any, field: str) -> int:
    if type(value) is not int and not (isinstance(value, str) and value.isascii() and value.isdecimal()):
        raise EscalationError("invalid_policy", f"policy.{field} is not an integer")
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise EscalationError("invalid_policy", f"policy.{field} is not an integer") from exc
    if result < 0 or result > I128_MAX:
        raise EscalationError("invalid_policy", f"policy.{field} is out of range")
    return result


def normalize_policy(policy: Any) -> dict[str, Any]:
    """Return a validated policy dict with integer amounts and merchant addresses."""
    if not isinstance(policy, dict):
        raise EscalationError("invalid_policy", "policy must be an object")
    per_tx = _as_int(policy.get("per_tx_limit"), "per_tx_limit")
    daily = _as_int(policy.get("daily_limit"), "daily_limit")
    expires_at = _as_int(policy.get("expires_at", 0), "expires_at")
    if expires_at >= 1 << 64:
        raise EscalationError("invalid_policy", "expires_at must fit in a u64 timestamp")
    if not isinstance(policy.get("active", True), bool):
        raise EscalationError("invalid_policy", "active must be a boolean")
    merchants_raw = policy.get("allowed_merchants", [])
    if not isinstance(merchants_raw, list) or len(merchants_raw) > MAX_MERCHANTS:
        raise EscalationError("invalid_policy", f"allowed_merchants must be a list of at most {MAX_MERCHANTS} entries")
    merchants = list(merchants_raw)
    if any(not is_valid_account_id(m) for m in merchants):
        raise EscalationError("invalid_policy", "allowed_merchants must be Stellar account addresses")
    if per_tx <= 0 or daily < per_tx:
        raise EscalationError("invalid_policy", "policy limits are inconsistent")
    return {
        "active": bool(policy.get("active", True)),
        "per_tx_limit": per_tx,
        "daily_limit": daily,
        "allowed_merchants": merchants,
        "expires_at": expires_at,
    }


def propose_policy_change(
    *,
    reason: str,
    policy: dict[str, Any] | None,
    spent_day: int,
    spent_today: int,
    now: int,
    vault_balance: int,
    merchant_address: str,
    amount: int,
) -> dict[str, Any] | None:
    """Build the smallest ``update_policy`` patch that would approve the denied spend.

    Starts from the denied reason, then re-evaluates the patched policy with the
    contract rule mirror and lifts any follow-on escalatable limit until the
    same payment would be approved (for example adding a merchant is not enough
    when the daily budget is also spent). Returns ``{"policy", "changes",
    "projected_decision"}`` or ``None`` when the reason is not escalatable or no
    valid patch exists (allowlist full, i128 overflow, agent not registered,
    vault balance short, policy inactive).
    """
    if reason not in ESCALATABLE_REASONS:
        return None
    if not is_valid_account_id(merchant_address):
        return None
    if any(type(n) is not int or not 0 <= n <= I128_MAX for n in (amount, spent_today, vault_balance)):
        return None
    if any(type(n) is not int or not 0 <= n < 1 << 64 for n in (spent_day, now)):
        return None
    if amount == 0:
        return None
    try:
        base = normalize_policy(policy)
    except EscalationError:
        return None
    if not base["active"]:
        return None

    patched = {
        "active": True,
        "per_tx_limit": base["per_tx_limit"],
        "daily_limit": base["daily_limit"],
        "allowed_merchants": list(base["allowed_merchants"]),
        "expires_at": base["expires_at"],
    }
    changes: list[dict[str, Any]] = []

    def change(field: str, before: Any, after: Any, display: str) -> None:
        if before != after:
            changes.append({"field": field, "before": before, "after": after, "display": display})

    today = now // DAY_SECONDS
    spent = spent_today if spent_day == today else 0
    decision = evaluate_rules(
        paused=False,
        policy=Policy.from_dict(patched),
        spent_day=spent_day,
        spent_today=spent_today,
        vault_balance=vault_balance,
        now=now,
        merchant=merchant_address,
        amount=amount,
    )

    # Each round fixes the reason the mirror reports for the patched policy.
    # A round that changes nothing means the denial cannot be lifted with
    # update_policy (e.g. VaultInsufficient, AgentNotRegistered).
    for _round in range(4):
        if decision.approved:
            break
        current = decision.reason
        if current == "MerchantNotAllowed":
            if merchant_address in patched["allowed_merchants"] or len(patched["allowed_merchants"]) >= MAX_MERCHANTS:
                return None
            before = list(patched["allowed_merchants"])
            patched["allowed_merchants"].append(merchant_address)
            change(
                "allowed_merchants",
                before,
                list(patched["allowed_merchants"]),
                f"Add merchant {merchant_address[:6]}…{merchant_address[-4:]} to the allowlist",
            )
        elif current == "AmountExceedsPerTx":
            if amount <= patched["per_tx_limit"]:
                return None
            before = patched["per_tx_limit"]
            patched["per_tx_limit"] = amount
            change("per_tx_limit", str(before), str(amount), f"per_tx_limit {format_xlm(before)} → {format_xlm(amount)} XLM")
        elif current == "AmountExceedsDailyLimit":
            projected_spend = spent + amount
            if projected_spend > I128_MAX or projected_spend <= patched["daily_limit"]:
                return None
            before = patched["daily_limit"]
            patched["daily_limit"] = projected_spend
            change(
                "daily_limit",
                str(before),
                str(projected_spend),
                f"daily_limit {format_xlm(before)} → {format_xlm(projected_spend)} XLM",
            )
        elif current == "PolicyExpired":
            if patched["expires_at"] == 0 or now <= patched["expires_at"]:
                return None
            before = patched["expires_at"]
            patched["expires_at"] = now + POLICY_EXTENSION_SECONDS
            change(
                "expires_at",
                before,
                patched["expires_at"],
                f"expires_at {before} → {patched['expires_at']} (extended {POLICY_EXTENSION_SECONDS // DAY_SECONDS} days)",
            )
        else:
            return None
        # Let the daily check use today's spend plus the requested amount.
        # A temporary increase to per_tx_limit would show two daily changes.
        decision = evaluate_rules(
            paused=False,
            policy=Policy.from_dict(patched),
            spent_day=spent_day,
            spent_today=spent_today,
            vault_balance=vault_balance,
            now=now,
            merchant=merchant_address,
            amount=amount,
        )

    # Existing policies permit spending at expiry. update_policy requires
    # strictly future expiry, so the same timestamp cannot be submitted again.
    if patched["expires_at"] and not now < patched["expires_at"] < (1 << 64):
        return None
    if not decision.approved or not changes:
        return None

    return {
        "policy": {
            "active": patched["active"],
            "per_tx_limit": str(patched["per_tx_limit"]),
            "daily_limit": str(patched["daily_limit"]),
            "allowed_merchants": list(patched["allowed_merchants"]),
            "expires_at": patched["expires_at"],
        },
        "changes": changes,
        "projected_decision": decision.to_dict(),
    }


class EscalationQueue:
    """Thread-safe owner approval queue persisted in SQLite (WAL mode).

    Items are stored as JSON rows in the shared SoroFence SQLite database
    (``SOROFENCE_DB_PATH``, default ``.data/sorofence.db``) so a restart or a
    second console process sees the same open/prepared/resolved items. Every
    mutation uses ``BEGIN IMMEDIATE`` under a ``threading.Lock``; ``db_path=":memory:"``
    gives an isolated throwaway queue for tests.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        max_items: int = MAX_ITEMS,
        db_path: str | os.PathLike[str] | None = None,
    ):
        self._clock = clock
        self._lock = threading.Lock()
        self.max_items = int(max_items)
        if self.max_items < 1:
            raise ValueError('max_items must be positive')
        self.db_path = os.fspath(db_path) if db_path is not None else default_db_path()
        self._memory = is_memory_path(self.db_path)
        self._conn = connect(self.db_path)
        # A partially constructed or abandoned store may never reach app shutdown.
        self._cleanup = weakref.finalize(self, self._conn.close)
        self._closed = False
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS escalation_items (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    created_at INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    dedupe_key TEXT NOT NULL,
                    item_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_escalation_dedupe ON escalation_items (status, dedupe_key)"
            )

            self._conn.execute("CREATE TABLE IF NOT EXISTS escalation_closed (tx_hash TEXT PRIMARY KEY)")
            for row in self._conn.execute("SELECT item_json FROM escalation_items WHERE status IN ('resolved','dismissed')"):
                self._remember_closed(self._conn, json.loads(row["item_json"]))

    @staticmethod
    def _remember_closed(conn, item):
        digest = item.get("denial_tx_hash")
        if item["source"] == "x402" and digest:
            conn.execute("INSERT OR IGNORE INTO escalation_closed VALUES (?)", (digest.lower(),))

    # -- lifecycle --------------------------------------------------------

    @property
    def persistent(self) -> bool:
        return not self._memory

    def close(self) -> None:
        """Close the SQLite connection; committed items stay on disk."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._cleanup.detach()
                self._closed = True

    def __enter__(self) -> EscalationQueue:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _conn_for_write(self):
        if self._closed:
            raise RuntimeError("EscalationQueue connection is closed")
        return self._conn

    @staticmethod
    def _decode(row: Any) -> dict[str, Any]:
        return json.loads(row["item_json"])

    # -- creation ---------------------------------------------------------

    def create_from_denial(self, denial: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        """Record one policy denial. Returns an outcome record.

        ``denial``: agent_id, agent_address, merchant_id, merchant_address,
        amount (int base units), amount_xlm, resource_id, reason, source, tx_hash.
        ``context``: paused, policy (dict or None), spent_day, spent_today, now,
        vault_balance, policy_source.
        """
        reason = str(denial.get("reason") or "")
        outcome: dict[str, Any] = {"outcome": "not_escalatable", "item": None, "detail": ""}
        if reason in NON_ESCALATABLE_REASONS or reason not in ESCALATABLE_REASONS:
            outcome["detail"] = f"{reason or 'unknown'} is not liftable with update_policy"
            return outcome
        if context.get("paused"):
            outcome["detail"] = "vault is paused; only set_paused can resume spending"
            return outcome
        agent_address = denial.get("agent_address") or context.get("agent_address")
        merchant_address = denial.get("merchant_address")
        try:
            amount = _as_int(denial.get("amount"), "amount")
            spent_day = _as_int(context.get("spent_day", context.get("day", 0)), "spent_day")
            spent_today = _as_int(context.get("spent_today", 0), "spent_today")
            reference_time = _as_int(context.get("now", 0), "now")
            balance = _as_int(context.get("vault_balance", 0), "vault_balance")
        except EscalationError as exc:
            outcome["detail"] = exc.detail.removeprefix("policy.")
            return outcome
        if not is_valid_account_id(agent_address) or not is_valid_account_id(merchant_address):
            outcome["detail"] = "agent or merchant is not a valid Stellar account address"
            return outcome

        proposal = propose_policy_change(
            reason=reason,
            policy=context.get("policy"),
            spent_day=spent_day,
            spent_today=spent_today,
            now=reference_time,
            vault_balance=balance,
            merchant_address=merchant_address,
            amount=amount,
        )
        if proposal is None:
            outcome["detail"] = "no update_policy patch would approve this payment"
            return outcome

        policy_before = {
            "active": bool((context.get("policy") or {}).get("active", True)),
            "per_tx_limit": str((context.get("policy") or {}).get("per_tx_limit", "0")),
            "daily_limit": str((context.get("policy") or {}).get("daily_limit", "0")),
            "allowed_merchants": list((context.get("policy") or {}).get("allowed_merchants") or []),
            "expires_at": int((context.get("policy") or {}).get("expires_at", 0)),
        }
        proposed_update = {
            "action": "update_policy",
            "params": {"agent": agent_address, "policy": proposal["policy"]},
            "changes": proposal["changes"],
            "projected_decision": proposal["projected_decision"],
        }
        # Keep the existing SQLite index and match the recorded decision context
        # too. Different deployments or UTC budgets can share payment details.
        source = str(denial.get("source") or "x402")
        digest = denial.get("tx_hash")
        if digest is not None:
            try:
                digest = normalize_tx_hash(digest)
            except ValidationError:
                outcome["detail"] = "invalid denial transaction hash"
                return outcome
        dedupe_key = (agent_address, merchant_address, amount, reason)
        dedupe_json = json.dumps(list(dedupe_key), separators=(",", ":"))
        now = int(self._clock())
        with self._lock:
            conn = self._conn_for_write()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if (source == "x402" and digest and
                        conn.execute("SELECT 1 FROM escalation_closed WHERE tx_hash=?", (digest,)).fetchone()):
                    conn.execute("COMMIT")
                    outcome.update(outcome="already_reviewed", deduplicated=True, detail="Payment already reviewed")
                    return outcome
                candidates = conn.execute(
                    "SELECT item_json FROM escalation_items WHERE status IN ('open', 'prepared') AND dedupe_key = ? "
                    "ORDER BY seq DESC",
                    (dedupe_json,),
                ).fetchall()
                for row in candidates:
                    existing = self._decode(row)
                    saved = existing.get("proposal") or {}
                    if (
                        existing.get("source") != source
                        or (existing.get("denial_tx_hash") or "").lower() != (digest or "")
                        or existing.get("resource_id") != denial.get("resource_id")
                        or existing.get("contract_id") != context.get("contract_id")
                        or existing.get("policy_before") != policy_before
                        or saved.get("params") != proposed_update["params"]
                        or saved.get("projected_decision") != proposed_update["projected_decision"]
                    ):
                        continue
                    outcome.update(
                        {
                            "outcome": "escalated",
                            "item": self._public(existing),
                            "deduplicated": True,
                        }
                    )
                    outcome["detail"] = "open escalation already exists for this payment"
                    conn.execute("COMMIT")
                    return outcome
                count = int(conn.execute("SELECT COUNT(*) AS c FROM escalation_items").fetchone()["c"])
                if count >= self.max_items:
                    needed = count - self.max_items + 1
                    removed = conn.execute(
                        "DELETE FROM escalation_items WHERE seq IN ("
                        "SELECT seq FROM escalation_items WHERE status IN ('resolved', 'dismissed') "
                        "ORDER BY seq LIMIT ?)",
                        (needed,),
                    ).rowcount
                    if removed < needed:
                        conn.execute("ROLLBACK")
                        outcome.update(outcome="queue_full", detail="Resolve or dismiss a pending request before retrying.")
                        return outcome
                item_id = "esc-" + secrets.token_hex(4)
                item = {
                    "id": item_id,
                    "created_at": now,
                    "status": "open",
                    "source": source,
                    "resource_id": denial.get("resource_id"),
                    "agent_id": denial.get("agent_id"),
                    "agent_address": agent_address,
                    "merchant_id": denial.get("merchant_id"),
                    "merchant_address": merchant_address,
                    "merchant_label": denial.get("merchant_label") or denial.get("merchant_id") or merchant_address,
                    "amount": str(amount),
                    "amount_xlm": format_xlm(amount),
                    "reason": reason,
                    "reason_label": REASON_LABELS.get(reason, reason),
                    "denial_tx_hash": digest,
                    "contract_id": context.get("contract_id"),
                    "policy_source": context.get("policy_source"),
                    "policy_before": policy_before,
                    "proposal": proposed_update,
                    "prepared": None,
                    "resolution": None,
                    "dedupe_key": dedupe_key,
                }
                analysis = analyze_escalation_item(item, now=now)
                item["policy_diff"] = analysis["policy_diff"]
                item["blast_radius"] = analysis["blast_radius"]
                conn.execute(
                    "INSERT INTO escalation_items (id, created_at, status, dedupe_key, item_json) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        item_id,
                        now,
                        "open",
                        dedupe_json,
                        json.dumps(item, ensure_ascii=False, separators=(",", ":")),
                    ),
                )
                conn.execute("COMMIT")
                outcome.update({"outcome": "escalated", "item": self._public(item)})
                outcome["detail"] = "escalation item queued for owner approval"
                return outcome
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    # -- reads / transitions ---------------------------------------------

    def _public(self, item: dict[str, Any]) -> dict[str, Any]:
        data = dict(item)
        data.pop("dedupe_key", None)
        # Older rows may show a temporary daily limit followed by the final
        # value. Collapse these only in the public view, preserving the record.
        proposal = data.get("proposal") or {}
        changes = proposal.get("changes") or []
        daily = [c for c in changes if c["field"] == "daily_limit"]
        if len(daily) > 1:
            before, after = daily[0]["before"], daily[-1]["after"]
            merged = {
                "field": "daily_limit",
                "before": before,
                "after": after,
                "display": f"daily_limit {format_xlm(before)} → {format_xlm(after)} XLM",
            }
            data["proposal"] = {
                **proposal,
                "changes": [c for c in changes if c["field"] != "daily_limit"] + [merged],
            }
        # A prepared proposal has a newer reference time than the original request.
        # Recompute legacy snapshots without changing the stored approval history.
        prepared = data.get("prepared") or {}
        reference = prepared.get("prepared_at") or data.get("created_at") or self._clock()
        snapshot = prepared.get("blast_radius") or data.get("blast_radius") or {}
        if snapshot.get("analysis_version") != ANALYSIS_VERSION or snapshot.get("computed_at") != reference:
            try:
                data.update(analyze_escalation_item(data, now=int(reference)))
            except ValueError:
                # Keep historical requests visible and dismissible. Never
                # substitute an invented policy or a stale prepared comparison.
                data.pop("policy_diff", None)
                data.pop("blast_radius", None)
                if prepared:
                    data["prepared"] = {k: v for k, v in prepared.items() if k not in ("policy_diff", "blast_radius")}
                data["analysis_error"] = "Invalid policy snapshot. Check the original receipt before requesting a new review."
        elif prepared.get("policy_diff"):
            data.update(policy_diff=prepared["policy_diff"], blast_radius=snapshot)
        return data

    def list_items(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT item_json FROM escalation_items ORDER BY seq DESC").fetchall()
        items = [self._public(self._decode(row)) for row in rows]
        counts = {"open": 0, "prepared": 0, "resolved": 0, "dismissed": 0}
        for item in items:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        return {
            "items": items,
            "counts": counts,
            "total": len(items),
            "escalatable_reasons": list(ESCALATABLE_REASONS),
            "non_escalatable_reasons": list(NON_ESCALATABLE_REASONS),
        }

    def _load_for_update(self, conn: Any, item_id: str) -> Any:
        row = conn.execute("SELECT * FROM escalation_items WHERE id = ?", (item_id,)).fetchone()
        if row is None:
            raise EscalationError("escalation_not_found", f"unknown escalation item: {item_id}", status=404)
        return row

    def get(self, item_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT item_json FROM escalation_items WHERE id = ?", (item_id,)).fetchone()
        if row is None:
            raise EscalationError("escalation_not_found", f"unknown escalation item: {item_id}", status=404)
        return self._public(self._decode(row))

    def mark_prepared(self, item_id: str, prepared: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            conn = self._conn_for_write()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._load_for_update(conn, item_id)
                item = self._decode(row)
                if item["status"] not in ("open", "prepared"):
                    raise EscalationError(
                        "escalation_closed",
                        f"escalation item {item_id} is {item['status']} and cannot be prepared again",
                        status=409,
                    )
                item["status"] = "prepared"
                item["prepared"] = dict(prepared)
                self._update_item(conn, item)
                conn.execute("COMMIT")
                return self._public(item)
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def resolve(self, item_id: str, *, tx_hash: str | None = None, note: str | None = None) -> dict[str, Any]:
        with self._lock:
            conn = self._conn_for_write()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._load_for_update(conn, item_id)
                item = self._decode(row)
                if item["status"] in ("resolved", "dismissed"):
                    raise EscalationError(
                        "escalation_closed", f"escalation item {item_id} is already {item['status']}", status=409
                    )
                item["status"] = "resolved"
                item["resolution"] = {
                    "status": "resolved",
                    "tx_hash": tx_hash,
                    "note": note or "",
                    "at": int(self._clock()),
                }
                self._update_item(conn, item)
                conn.execute("COMMIT")
                return self._public(item)
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def dismiss(self, item_id: str, *, note: str | None = None) -> dict[str, Any]:
        with self._lock:
            conn = self._conn_for_write()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._load_for_update(conn, item_id)
                item = self._decode(row)
                if item["status"] in ("resolved", "dismissed"):
                    raise EscalationError(
                        "escalation_closed", f"escalation item {item_id} is already {item['status']}", status=409
                    )
                item["status"] = "dismissed"
                item["resolution"] = {
                    "status": "dismissed",
                    "tx_hash": None,
                    "note": note or "",
                    "at": int(self._clock()),
                }
                self._update_item(conn, item)
                conn.execute("COMMIT")
                return self._public(item)
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def _update_item(self, conn: Any, item: dict[str, Any]) -> None:
        if item["status"] in ("resolved", "dismissed"):
            self._remember_closed(conn, item)
        dedupe_json = json.dumps(list(item["dedupe_key"]), separators=(",", ":"))
        conn.execute(
            "UPDATE escalation_items SET status = ?, dedupe_key = ?, item_json = ? WHERE id = ?",
            (
                item["status"],
                dedupe_json,
                json.dumps(item, ensure_ascii=False, separators=(",", ":")),
                item["id"],
            ),
        )

    def reset(self) -> None:
        with self._lock:
            conn = self._conn_for_write()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM escalation_items")
                conn.execute("DELETE FROM escalation_closed")
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
