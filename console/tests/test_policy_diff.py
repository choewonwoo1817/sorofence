"""Policy diff and blast-radius analyzer tests (unit + escalation API)."""

from __future__ import annotations

import pytest

from console.policy_diff import analyze_escalation_item, compute_policy_diff
from console.tests.test_escalation import (
    BASE_CONTEXT,
    CONTRACT,
    MERCHANT_ADDR,
    OWNER,
    _denial,
    _env,
    _evidence_with_snapshot,
)
from x402_demo.agent import DirectTransport, run_scenario

XLM = 10_000_000
NOW = 1_797_945_000
DAY = 86_400
MERCHANT_A = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"  # placeholder, not validated here
MERCHANT_B = "GBVQNAAJ6D4R3PKGZSVTAEANCFHQUTKK3FIYQA23WDNITINK5DEED3NR"


def _policy(*, per_tx: int, daily: int, merchants: list[str], expires_at: int = 0, active: bool = True) -> dict:
    return {
        "active": active,
        "per_tx_limit": str(per_tx),
        "daily_limit": str(daily),
        "allowed_merchants": merchants,
        "expires_at": expires_at,
    }


def test_policy_diff_reports_limits_percentages_and_new_merchant_warning():
    before = _policy(per_tx=5 * XLM, daily=10 * XLM, merchants=[MERCHANT_A])
    after = _policy(per_tx=6 * XLM, daily=12 * XLM, merchants=[MERCHANT_A, MERCHANT_B])
    result = compute_policy_diff(before, after, now=NOW)
    diff = result["policy_diff"]
    blast = result["blast_radius"]

    assert diff["changed"] is True
    assert set(diff["changed_fields"]) == {"per_tx_limit", "daily_limit", "allowed_merchants"}
    fields = {f["field"]: f for f in diff["fields"]}
    assert fields["per_tx_limit"]["display"] == "per_tx_limit: 5 XLM → 6 XLM (+1 XLM, +20%)"
    assert fields["per_tx_limit"]["before_xlm"] == "5"
    assert fields["per_tx_limit"]["after_xlm"] == "6"
    assert fields["per_tx_limit"]["delta_pct"] == "20"
    assert fields["per_tx_limit"]["direction"] == "increase"
    assert fields["daily_limit"]["display"] == "daily_limit: 10 XLM → 12 XLM (+2 XLM, +20%)"
    assert fields["expires_at"]["changed"] is False

    assert diff["added_merchants"] == [MERCHANT_B]
    assert diff["added_merchant_count"] == 1
    assert diff["new_external_counterparty"] is True
    assert diff["warnings"][0]["code"] == "new_external_merchant"
    assert diff["warnings"][0]["address"] == MERCHANT_B
    assert "New external merchant address" in diff["warnings"][0]["message"]
    assert any(line.startswith("per_tx_limit: 5 XLM → 6 XLM") for line in diff["summary"])

    assert blast["worst_case_daily_before_xlm"] == "10"
    assert blast["worst_case_daily_exposure_xlm"] == "12"
    assert blast["worst_case_daily_delta_xlm"] == "2"
    assert blast["worst_case_daily_delta_pct"] == "20"
    assert blast["worst_case_per_tx_xlm"] == "6"
    assert blast["horizon_days"] == 30
    assert blast["horizon_capped_by_expiry"] is False
    assert blast["worst_case_30d_before_xlm"] == "300"
    assert blast["worst_case_30d_exposure_xlm"] == "360"
    assert blast["worst_case_30d_delta_xlm"] == "60"
    assert blast["new_merchant_daily_exposure_xlm"] == "12"
    assert blast["added_merchants"] == [MERCHANT_B]


def test_policy_diff_30d_exposure_is_capped_by_expires_at_remaining_days():
    before = _policy(per_tx=5 * XLM, daily=10 * XLM, merchants=[MERCHANT_A], expires_at=NOW + 5 * DAY)
    after = _policy(per_tx=5 * XLM, daily=15 * XLM, merchants=[MERCHANT_A], expires_at=NOW + 10 * DAY)
    result = compute_policy_diff(before, after, now=NOW)
    blast = result["blast_radius"]

    assert blast["remaining_days_before"] == 6
    assert blast["remaining_days"] == 11
    assert blast["horizon_days_before"] == 6
    assert blast["horizon_days"] == 11
    assert blast["horizon_capped_by_expiry"] is True
    assert blast["worst_case_30d_before_xlm"] == "60"  # 10 XLM × 6 UTC dates
    assert blast["worst_case_30d_exposure_xlm"] == "165"  # 15 XLM × 11 UTC dates
    assert blast["worst_case_30d_delta_xlm"] == "105"

    expiry = {f["field"]: f for f in result["policy_diff"]["fields"]}["expires_at"]
    assert expiry["changed"] is True
    assert expiry["delta_days"] == 5.0
    assert expiry["direction"] == "extended"
    assert "+5.0 days" in expiry["display"]


def test_policy_diff_expired_before_has_zero_prior_exposure_and_extension_starts_a_new_window():
    before = _policy(per_tx=5 * XLM, daily=10 * XLM, merchants=[MERCHANT_A], expires_at=NOW - 3600)
    after = _policy(per_tx=5 * XLM, daily=10 * XLM, merchants=[MERCHANT_A], expires_at=NOW + 7 * DAY)
    blast = compute_policy_diff(before, after, now=NOW)["blast_radius"]

    assert blast["remaining_days_before"] == 0
    assert blast["worst_case_daily_before_xlm"] == "0"
    assert blast["worst_case_30d_before_xlm"] == "0"
    assert blast["remaining_days"] == 8
    assert blast["worst_case_daily_exposure_xlm"] == "10"
    assert blast["worst_case_30d_exposure_xlm"] == "80"


def test_policy_diff_inactive_policy_is_zero_exposure_and_noop_patch_is_unchanged():
    inactive = _policy(per_tx=5 * XLM, daily=10 * XLM, merchants=[MERCHANT_A], active=False)
    active = _policy(per_tx=5 * XLM, daily=10 * XLM, merchants=[MERCHANT_A], active=True)
    result = compute_policy_diff(inactive, active, now=NOW)
    assert result["blast_radius"]["worst_case_daily_before_xlm"] == "0"
    assert result["blast_radius"]["worst_case_daily_exposure_xlm"] == "10"
    assert {f["field"]: f for f in result["policy_diff"]["fields"]}["active"]["changed"] is True

    same = compute_policy_diff(active, active, now=NOW)
    assert same["policy_diff"]["changed"] is False
    assert same["policy_diff"]["summary"] == []
    assert same["policy_diff"]["warnings"] == []
    assert same["blast_radius"]["worst_case_daily_delta_xlm"] == "0"
    assert same["blast_radius"]["worst_case_30d_delta_xlm"] == "0"


def test_analyze_escalation_item_uses_created_at_as_reference_clock():
    item = {
        "created_at": NOW,
        "policy_before": _policy(per_tx=5 * XLM, daily=10 * XLM, merchants=[MERCHANT_A]),
        "proposal": {
            "params": {
                "policy": _policy(
                    per_tx=5 * XLM, daily=10 * XLM, merchants=[MERCHANT_A], expires_at=NOW + 30 * DAY
                )
            }
        },
    }
    result = analyze_escalation_item(item)
    # Expiry at now + 30 days gives a full 30-day horizon and no cap.
    assert result["blast_radius"]["horizon_days"] == 30
    assert result["blast_radius"]["worst_case_30d_exposure_xlm"] == "300"
    assert result["blast_radius"]["computed_at"] == NOW
    assert {f["field"]: f for f in result["policy_diff"]["fields"]}["expires_at"]["changed"] is True


def _run_denial(env):
    result = run_scenario(
        DirectTransport(env["service"]),
        env["config"],
        "rogue-unlisted",
        rpc=env["rpc"],
        merchant_service=env["service"],
    )
    assert result.http_status == 403
    return result


def test_escalation_items_include_policy_diff_and_blast_radius_and_prepare_returns_them(monkeypatch):
    env = _env(evidence=_with_later_snapshot())
    _run_denial(env)
    listed = env["client"].get("/api/escalations").json()
    assert listed["total"] == 1
    item = listed["items"][0]
    assert item["policy_diff"]["changed"] is True
    assert item["policy_diff"]["added_merchants"] == [MERCHANT_ADDR["merchant-unlisted"]]
    assert item["policy_diff"]["added_merchant_count"] == 1
    assert item["policy_diff"]["warnings"][0]["code"] == "new_external_merchant"
    assert item["blast_radius"]["worst_case_daily_exposure_xlm"] == "10"
    assert item["blast_radius"]["worst_case_30d_exposure_xlm"] == "300"
    assert item["blast_radius"]["new_merchant_daily_exposure_xlm"] == "10"

    def fake_prepare(*, contract_id, owner, action, params, rpc=None, rpc_url=None):
        return {
            "ok": True,
            "contract_id": contract_id,
            "owner": owner,
            "action": action,
            "method": "update_policy",
            "summary": {"agent": params["agent"], "policy": params["policy"]},
            "network": "stellar:testnet",
            "network_passphrase": "Test SDF Network ; September 2015",
            "xdr": "AAAAunsigned",
        }

    monkeypatch.setattr("console.app.prepare_owner_tx", fake_prepare)
    res = env["client"].post(
        f"/api/escalations/{item['id']}/prepare",
        json={"owner": OWNER, "contract_id": CONTRACT},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["policy_diff"]["changed"] is True
    assert body["policy_diff"]["added_merchants"] == [MERCHANT_ADDR["merchant-unlisted"]]
    assert body["blast_radius"]["worst_case_daily_exposure_xlm"] == "10"
    assert body["blast_radius"]["worst_case_30d_exposure_xlm"] == "300"
    # The analysis is also persisted on the prepared item.
    assert body["item"]["prepared"]["policy_diff"]["changed"] is True
    assert body["item"]["prepared"]["blast_radius"]["worst_case_30d_exposure_xlm"] == "300"
    assert body["item"]["policy_diff"]["changed"] is True


def _with_later_snapshot(expires_at: int = 0) -> dict:
    return _evidence_with_snapshot(expires_at=expires_at)


def test_escalation_with_approaching_expiry_reports_capped_30d_exposure(monkeypatch):
    expires_at = NOW + 10 * DAY
    env = _env(evidence=_evidence_with_snapshot(expires_at=expires_at))
    queue = env["console"].escalations
    monkeypatch.setattr(queue, "_clock", lambda: NOW)
    _run_denial(env)
    item = env["client"].get("/api/escalations").json()["items"][0]
    blast = item["blast_radius"]
    assert blast["computed_at"] == item["created_at"] == NOW
    assert blast["horizon_capped_by_expiry"] is True
    assert blast["remaining_days"] == blast["horizon_days"] == 11
    assert blast["worst_case_daily_exposure_xlm"] == "10"
    assert blast["worst_case_30d_before_xlm"] == blast["worst_case_30d_exposure_xlm"] == "110"


@pytest.mark.parametrize(("offset", "days"), [(-2, 0), (-1, 1), (0, 2), (1, 2), (29 * DAY, 30)])
def test_utc_budget_dates_at_midnight(offset, days):
    midnight = 20000 * DAY
    policy = _policy(per_tx=XLM, daily=3 * XLM, merchants=[MERCHANT_A], expires_at=midnight + offset)
    blast = compute_policy_diff(policy, policy, now=midnight - 1)["blast_radius"]
    assert blast["horizon_days"] == days
    assert blast["worst_case_30d_exposure_xlm"] == str(days * 3)


def test_preparation_recalculates_legacy_snapshot_on_new_utc_day(monkeypatch):
    env = _env()
    queue = env["console"].escalations
    midnight = (NOW // DAY + 1) * DAY
    monkeypatch.setattr(queue, "_clock", lambda: midnight - 1)
    context = {**BASE_CONTEXT, "policy": {**BASE_CONTEXT["policy"], "expires_at": midnight + 60}}
    item = queue.create_from_denial(_denial(), context)["item"]
    assert item["blast_radius"]["horizon_days"] == 2
    queue.mark_prepared(item["id"], {"prepared_at": midnight, "blast_radius": {"horizon_days": 2}})
    updated = env["client"].get("/api/escalations").json()["items"][0]
    assert updated["blast_radius"]["computed_at"] == midnight
    assert updated["blast_radius"]["horizon_days"] == 1
    assert updated["blast_radius"]["worst_case_30d_exposure_xlm"] == "10"


def test_subminute_extension_and_inactive_policy_are_not_rounded_into_expiry():
    before = _policy(per_tx=XLM, daily=XLM, merchants=[MERCHANT_A], expires_at=NOW + 1)
    after = {**before, "expires_at": NOW + 2, "active": False}
    result = compute_policy_diff(before, after, now=NOW)
    expiry = next(f for f in result["policy_diff"]["fields"] if f["field"] == "expires_at")
    assert expiry["delta_seconds"] == 1
    assert "+1 s" in expiry["display"]
    assert expiry["before_iso"] != expiry["after_iso"]
    assert result["blast_radius"]["horizon_capped_by_expiry"] is False
    assert result["blast_radius"]["worst_case_30d_exposure_xlm"] == "0"


def test_policy_diff_counts_distinct_merchants_and_preserves_large_percentages():
    before = _policy(per_tx=1, daily=1, merchants=[MERCHANT_A, MERCHANT_A])
    maximum = (1 << 127) - 1
    after = _policy(per_tx=1, daily=maximum, merchants=[MERCHANT_B, MERCHANT_B])
    result = compute_policy_diff(before, after, now=NOW)
    assert result["blast_radius"]["worst_case_daily_delta_pct"] == str((maximum - 1) * 100)
    diff = result["policy_diff"]
    assert diff["added_merchants"] == [MERCHANT_B]
    assert diff["removed_merchants"] == [MERCHANT_A]
    assert len(diff["warnings"]) == 1


def test_policy_diff_inactive_merchant_warning_matches_effective_amount():
    before = _policy(per_tx=XLM, daily=2 * XLM, merchants=[MERCHANT_A])
    after = {**before, "allowed_merchants": [MERCHANT_B], "active": False}
    result = compute_policy_diff(before, after, now=NOW)
    assert result["blast_radius"]["worst_case_per_tx_xlm"] == "0"
    assert "cannot pay" in result["policy_diff"]["warnings"][0]["message"]


@pytest.mark.parametrize(("day_offset", "expected"), [(0, 15), (-1, 12)])
def test_combined_request_shows_only_final_daily_limit(day_offset, expected):
    env = _env()
    queue = env["console"].escalations
    context = {**BASE_CONTEXT, "spent_day": NOW // DAY + day_offset, "spent_today": 3 * XLM}
    item = queue.create_from_denial(_denial(amount=12 * XLM), context)["item"]
    daily = [c for c in item["proposal"]["changes"] if c["field"] == "daily_limit"]
    assert len(daily) == 1
    assert daily[0]["display"] == f"daily_limit 10 → {expected} XLM"
    assert item["proposal"]["projected_decision"]["spent_today"] == str(expected * XLM)
    assert item["blast_radius"]["worst_case_daily_exposure_xlm"] == str(expected)

    # Earlier releases persisted two intermediate changes. Read without rewriting.
    if not day_offset:
        changes = item["proposal"]["changes"]
        changes[-1:] = [dict(daily[0], after=str(12 * XLM)), dict(daily[0], before=str(12 * XLM))]
        assert queue._public(item)["proposal"]["changes"][-1] == daily[0]
        assert len(changes) == 4


@pytest.mark.parametrize("field,value", [
    ("spent_today", 1.5), ("now", True), ("spent_day", -1), ("vault_balance", "1_000_000_000"),
])
def test_invalid_context_does_not_create_an_approval(field, value):
    queue = _env()["console"].escalations
    result = queue.create_from_denial(_denial(), {**BASE_CONTEXT, field: value})
    assert result["outcome"] == "not_escalatable"
    assert queue.list_items()["total"] == 0


@pytest.mark.parametrize("patch", [
    {"active": "false"}, {"allowed_merchants": [42]}, {"daily_limit": 1 << 127},
    {"expires_at": 1 << 64}, {"per_tx_limit": "1_000"}, {"daily_limit": 0},
])
def test_invalid_snapshot_cannot_appear_as_a_policy_change(patch):
    policy = BASE_CONTEXT["policy"]
    with pytest.raises(ValueError):
        compute_policy_diff(policy, {**policy, **patch}, now=NOW)


def test_unreadable_legacy_policy_can_be_dismissed_but_not_prepared():
    import json

    env = _env()
    queue = env["console"].escalations
    item = queue.create_from_denial(_denial(), BASE_CONTEXT)["item"]
    row = queue._conn.execute("SELECT item_json FROM escalation_items").fetchone()
    stored = json.loads(row["item_json"])
    stored["policy_before"]["active"] = "false"
    stored["blast_radius"]["analysis_version"] = 2
    queue._conn.execute("UPDATE escalation_items SET item_json = ?", (json.dumps(stored),))
    visible = queue.list_items()["items"][0]
    assert visible["analysis_error"] and "blast_radius" not in visible
    response = env["client"].post(
        f"/api/escalations/{item['id']}/prepare", json={"owner": OWNER, "contract_id": CONTRACT},
    )
    assert response.status_code == 409
    assert queue.dismiss(item["id"])["status"] == "dismissed"
