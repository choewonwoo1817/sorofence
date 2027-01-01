"""Clock helpers for recorded-session x402 replay.

A real x402 payment is settled seconds after its 402 challenge is issued, and
the verifier enforces that window (``tx.created_at`` within
``issued_at .. expires_at + MAX_CLOCK_SKEW_SECONDS``).
The console, MCP rehearsal and example app, however, *replay settlement
transactions recorded earlier* from deployment evidence. To keep that demo
working with the strict verifier, challenges are issued on the recorded
timeline: the snapshot time (minus a small offset that centres the recorded
spend transactions) or, when the evidence has no snapshot, the first recorded
proof transaction's ledger close time.

Live merchants (no recorded evidence replay) simply use ``time.time``.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

# Recorded proof transactions cluster just before the snapshot timestamp
# (x402 session: -67 s .. -2 s; rehearsal: -83 s .. -8 s). Shifting the anchor
# 90 s back puts issuance before the first recorded spend in both trials.
EVIDENCE_ANCHOR_OFFSET_SECONDS = 90.0


def evidence_replay_clock(evidence: dict[str, Any] | None, *, rpc: Any | None = None) -> Callable[[], float]:
    """Return a clock anchored at the recorded deployment snapshot (or proof tx)."""
    snapshot = (evidence or {}).get("snapshot") or {}
    now = snapshot.get("now")
    if not isinstance(now, bool) and isinstance(now, (int, float)) and now > 0:
        anchor = float(now) - EVIDENCE_ANCHOR_OFFSET_SECONDS
        return lambda: anchor
    if rpc is not None and evidence:
        for tx in evidence.get("transactions") or []:
            if tx.get("kind") == "spend" and tx.get("hash"):
                try:
                    fetched = rpc.get_transaction(tx["hash"])
                except Exception:  # noqa: BLE001 - fall back to the real clock when RPC cannot answer
                    break
                if fetched and fetched.get("created_at"):
                    anchor = float(fetched["created_at"])
                    return lambda: anchor
                break
    return time.time
