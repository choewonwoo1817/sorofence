"""Policy diff and blast-radius analysis for escalation approvals.

Before the vault owner signs an unsigned ``update_policy`` transaction from the
escalation queue they should see exactly what changes and what the worst case
is if the agent key is fully compromised. This module computes, from an
escalation item's ``policy_before`` and ``proposal.params.policy``:

* a field-by-field diff (``per_tx_limit``, ``daily_limit``, ``expires_at``,
  ``active``, added/removed ``allowed_merchants``) with absolute and percent
  changes;
* blast radius: the maximum XLM an attacker controlling the agent could move in
  a day (``worst_case_daily_exposure_xlm`` = ``daily_limit``) and over the next
  30 UTC dates including today, capped by the policy's remaining lifetime from ``expires_at``
  (``worst_case_30d_exposure_xlm``), before vs after;
* a warning list for newly added external merchant addresses.

All amounts are integer token base units (7 decimals for XLM) internally and
formatted as decimal XLM strings in the result, so the API is JSON-safe.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sorofence_core.policy import DAY_SECONDS, I128_MAX, Policy

DECIMALS = 7
MAX_HORIZON_DAYS = 30
ANALYSIS_VERSION = 3


def format_xlm(base_units: int | str, decimals: int = DECIMALS) -> str:
    """Format integer base units as a plain decimal XLM string (no exponent)."""
    value = int(base_units)
    factor = 10**decimals
    whole, frac = divmod(abs(value), factor)
    frac_text = str(frac).rjust(decimals, "0").rstrip("0")
    sign = "-" if value < 0 else ""
    return f"{sign}{whole}{'.' + frac_text if frac_text else ''}"


def _pct(before: int, after: int) -> str | None:
    if before == 0:
        return None
    # Compute hundredths of a percent with integer half-up rounding. The
    # largest valid i128 ratio exceeds the default Decimal precision.
    units, remainder = divmod(abs(after - before) * 10_000, before)
    if remainder * 2 >= before:
        units += 1
    return format_xlm(-units if after < before else units, decimals=2)


def _signed_pct(pct: str | None) -> str:
    if pct is None:
        return "new"
    if pct != "0" and not pct.startswith("-"):
        return f"+{pct}%"
    return f"{pct}%"


def _iso(ts: int) -> str | None:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, OverflowError, ValueError):
        return f"Unix {ts}"


def _remaining_days(expires_at: int, now: int) -> int | None:
    """Count UTC spending dates. The contract rejects only now > expires_at."""
    if not expires_at:
        return None
    if expires_at < now:
        return 0
    return expires_at // DAY_SECONDS - now // DAY_SECONDS + 1


def _parse_policy(policy: Any) -> dict[str, Any]:
    # A missing side represents registration or removal. A malformed policy
    # must never be shown as zero exposure or as a newly activated policy.
    if policy is None:
        parsed = Policy(False, 0, 0, ())
    else:
        if not isinstance(policy, dict) or not isinstance(policy.get("allowed_merchants", []), list):
            raise ValueError("invalid policy snapshot")
        try:
            parsed = Policy.from_dict(policy)
        except (KeyError, ValueError) as exc:
            raise ValueError("invalid policy snapshot") from exc
        if not 0 < parsed.per_tx_limit <= parsed.daily_limit <= I128_MAX:
            raise ValueError("invalid policy limits")
        if not 0 <= parsed.expires_at < 1 << 64 or len(parsed.allowed_merchants) > 32:
            raise ValueError("invalid policy expiry or merchant count")
    return {
        "active": parsed.active,
        "per_tx_limit": parsed.per_tx_limit,
        "daily_limit": parsed.daily_limit,
        "allowed_merchants": list(dict.fromkeys(parsed.allowed_merchants)),
        "expires_at": parsed.expires_at,
    }


def _amount_field(field: str, before: int, after: int) -> dict[str, Any]:
    delta = after - before
    pct = _pct(before, after)
    changed = before != after
    direction = "increase" if delta > 0 else "decrease" if delta < 0 else "unchanged"
    delta_text = f"{'+' if delta > 0 else ''}{format_xlm(delta)} XLM"
    display = (
        f"{field}: {format_xlm(before)} XLM → {format_xlm(after)} XLM"
        + (f" ({delta_text}, {_signed_pct(pct)})" if changed else " (unchanged)")
    )
    return {
        "field": field,
        "kind": "amount",
        "before": before,
        "after": after,
        "before_xlm": format_xlm(before),
        "after_xlm": format_xlm(after),
        "delta": delta,
        "delta_xlm": format_xlm(delta),
        "delta_pct": pct,
        "direction": direction,
        "changed": changed,
        "display": display,
    }


def _expiry_field(before: int, after: int) -> dict[str, Any]:
    changed = before != after
    if before == 0 and after == 0:
        display = "expires_at: no expiry (unchanged)"
        delta_days: float | None = None
    elif after == 0:
        display = f"expires_at: {_iso(before)} → no expiry"
        delta_days = None
    elif before == 0:
        display = f"expires_at: no expiry → {_iso(after)}"
        delta_days = None
    else:
        delta_days = round((after - before) / DAY_SECONDS, 2)
        change = f"{delta_days:+} days" if delta_days else f"{after - before:+} s"
        display = (
            f"expires_at: {_iso(before)} → {_iso(after)}"
            + (f" ({change})" if changed else " (unchanged)")
        )
    if before == after:
        direction = "unchanged"
    elif after == 0:
        direction = "extended"
    elif before == 0:
        direction = "shortened"
    else:
        direction = "extended" if after > before else "shortened"
    return {
        "field": "expires_at",
        "kind": "timestamp",
        "before": before,
        "after": after,
        "before_iso": _iso(before),
        "after_iso": _iso(after),
        "delta_days": delta_days,
        "delta_seconds": after - before if before and after else None,
        "direction": direction,
        "changed": changed,
        "display": display,
    }


def compute_policy_diff(
    policy_before: dict[str, Any] | None,
    policy_after: dict[str, Any] | None,
    *,
    now: int,
) -> dict[str, Any]:
    """Return ``{"policy_diff": …, "blast_radius": …}`` for one policy patch."""
    before = _parse_policy(policy_before)
    after = _parse_policy(policy_after)

    fields: list[dict[str, Any]] = [
        _amount_field("per_tx_limit", before["per_tx_limit"], after["per_tx_limit"]),
        _amount_field("daily_limit", before["daily_limit"], after["daily_limit"]),
        _expiry_field(before["expires_at"], after["expires_at"]),
    ]
    active_changed = before["active"] != after["active"]
    if active_changed:
        fields.append(
            {
                "field": "active",
                "kind": "boolean",
                "before": before["active"],
                "after": after["active"],
                "direction": "enabled" if after["active"] else "disabled",
                "changed": True,
                "display": f"active: {str(before['active']).lower()} → {str(after['active']).lower()}",
            }
        )

    before_set = set(before["allowed_merchants"])
    after_set = set(after["allowed_merchants"])
    added_merchants = [m for m in after["allowed_merchants"] if m not in before_set]
    removed_merchants = [m for m in before["allowed_merchants"] if m not in after_set]
    changed_fields = [f["field"] for f in fields if f["changed"]]
    if added_merchants:
        changed_fields.append("allowed_merchants")
    if removed_merchants:
        changed_fields.append("allowed_merchants_removed")

    # Blast radius: what a fully compromised agent could spend under each policy.
    remaining_after = _remaining_days(after["expires_at"], now) if after["active"] else 0
    remaining_before = _remaining_days(before["expires_at"], now) if before["active"] else 0
    horizon_after = (
        MAX_HORIZON_DAYS if remaining_after is None else max(0, min(MAX_HORIZON_DAYS, remaining_after))
    )
    horizon_before = (
        MAX_HORIZON_DAYS if remaining_before is None else max(0, min(MAX_HORIZON_DAYS, remaining_before))
    )
    daily_after = after["daily_limit"] if after["active"] and (remaining_after is None or remaining_after > 0) else 0
    daily_before = before["daily_limit"] if before["active"] and (remaining_before is None or remaining_before > 0) else 0

    warnings: list[dict[str, str]] = []
    for merchant in added_merchants:
        warnings.append(
            {
                "code": "new_external_merchant",
                "field": "allowed_merchants",
                "address": merchant,
                "message": (
                    f"New external merchant address {merchant} added to the allowlist: the agent may now pay "
                    f"up to {format_xlm(after['per_tx_limit'])} XLM per transaction (daily cap "
                    f"{format_xlm(after['daily_limit'])} XLM) to this counterparty."
                    if daily_after
                    else f"New external merchant address {merchant} added. The agent cannot pay under this "
                    "inactive or expired policy."
                ),
            }
        )

    policy_diff = {
        "changed": bool(changed_fields),
        "changed_fields": changed_fields,
        "fields": fields,
        "added_merchants": added_merchants,
        "removed_merchants": removed_merchants,
        "added_merchant_count": len(added_merchants),
        "removed_merchant_count": len(removed_merchants),
        "new_external_counterparty": bool(added_merchants),
        "active": {"before": before["active"], "after": after["active"], "changed": active_changed},
        "summary": [f["display"] for f in fields if f["changed"]]
        + ([f"allowed_merchants: +{len(added_merchants)} new address"] if added_merchants else [])
        + ([f"allowed_merchants: -{len(removed_merchants)} removed address"] if removed_merchants else []),
        "warnings": warnings,
    }

    exposure_30d_after = daily_after * horizon_after
    exposure_30d_before = daily_before * horizon_before
    daily_delta = daily_after - daily_before
    exposure_delta = exposure_30d_after - exposure_30d_before

    blast_radius = {
        "worst_case_daily_exposure_xlm": format_xlm(daily_after),
        "worst_case_daily_before_xlm": format_xlm(daily_before),
        "worst_case_daily_delta_xlm": format_xlm(daily_delta),
        "worst_case_daily_delta_pct": _pct(daily_before, daily_after),
        "worst_case_per_tx_xlm": format_xlm(
            after["per_tx_limit"] if after["active"] and (remaining_after is None or remaining_after > 0) else 0
        ),
        "worst_case_30d_exposure_xlm": format_xlm(exposure_30d_after),
        "worst_case_30d_before_xlm": format_xlm(exposure_30d_before),
        "worst_case_30d_delta_xlm": format_xlm(exposure_delta),
        "horizon_days": horizon_after,
        "horizon_days_before": horizon_before,
        "horizon_capped_by_expiry": after["active"] and remaining_after is not None and remaining_after < MAX_HORIZON_DAYS,
        "analysis_version": ANALYSIS_VERSION,
        "calendar_basis": "utc_dates_inclusive",
        "remaining_days": remaining_after,
        "remaining_days_before": remaining_before,
        "expires_at": after["expires_at"],
        "expires_at_before": before["expires_at"],
        "expires_at_iso": _iso(after["expires_at"]),
        "new_merchant_daily_exposure_xlm": format_xlm(daily_after if added_merchants and after["active"] else 0),
        "added_merchants": added_merchants,
        "note": (
            "Policy upper bound for today and the next 29 UTC dates, including the expiry second. "
            "Assumes the full daily limit is unused each day and sufficient funds are available."
        ),
        "computed_at": int(now),
    }
    return {"policy_diff": policy_diff, "blast_radius": blast_radius}


def analyze_escalation_item(item: dict[str, Any], *, now: int | None = None) -> dict[str, Any]:
    """Compute policy diff + blast radius for an escalation queue item."""
    proposal = item.get("proposal") or {}
    params = proposal.get("params") or {}
    policy_after = params.get("policy")
    policy_before = item.get("policy_before")
    if policy_before is None or policy_after is None:
        raise ValueError("policy update requires both snapshots")
    reference_now = int(now if now is not None else item.get("created_at") or 0)
    return compute_policy_diff(policy_before, policy_after, now=reference_now)
