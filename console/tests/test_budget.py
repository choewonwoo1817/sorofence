"""Offline spend comparisons against recorded and operator-supplied purchases."""

import csv
import io
import json
import subprocess
import sys
from itertools import product
from pathlib import Path

import pytest

from console.audit import list_audit_receipts, receipts_to_csv
from console.budget import compare, pilot_summary, validate_caps

ROOT = Path(__file__).resolve().parents[2]


def row(time, amount):
    return {"created_at": time, "agent_id": "team", "amount_xlm": amount}


def test_pilot_summary_accepts_direct_comparison_api():
    report = compare([dict(row(0, "1"), manual_review=True, essential=True)], "team", "5", ["8"])
    summary = pilot_summary(report)
    assert summary["purchases"] == 1
    assert summary["assumptions"] == report["assumptions"]
    assert summary["essential"] == {"total": 1, "held": 0}


def test_installed_data_and_csv_agree_on_settled_research_payments():
    rows = list_audit_receipts(limit=None)["receipts"]
    report = compare(csv.DictReader(io.StringIO(receipts_to_csv(rows))), "agent-research", "5", ["8", "10"])
    assert report == compare(rows, "agent-research", "5", ["10", "8", "8.0"])
    assert report["input_rows"] == 11
    assert report["excluded"] == {"other_agent": 3, "not_settled": 4}
    assert report["purchases"] == 4
    assert report["total_xlm"] == report["peak_day_xlm"] == "10"
    assert report["daily_coverage_floor_xlm"] == "10"
    assert report["comparisons"] == [
        {"daily_xlm": "8", "approved": 3, "approved_xlm": "5", "held": 1, "held_xlm": "5", "reasons": {"AmountExceedsDailyLimit": 1}},
        {"daily_xlm": "10", "approved": 4, "approved_xlm": "10", "held": 0, "held_xlm": "0", "reasons": {},
         "change": {"from_daily_xlm": "8", "newly_approved": 1, "newly_held": 0}},
    ]


def test_comparison_orders_days_and_preserves_capacity_after_a_hold():
    rows = [row(86400, "5"), row(86399, "4"), row(86399, "2"), row(86399, "1"), row(86401, "6")]
    report = compare(rows, "team", "5", ["5", "7"], details=True)
    assert report["utc_days"] == 2
    assert report["peak_day_xlm"] == "11"
    assert report["daily_coverage_floor_xlm"] == "7"
    first, second = report["comparisons"]
    assert [h["record"] for h in first["holds"]] == [3, 5]
    assert first["holds"][0]["remaining_xlm"] == "1"
    assert second["holds"][0]["remaining_xlm"] == "2"
    assert first["approved"] == 3 and first["held_xlm"] == "8"
    assert first["reasons"] == {"AmountExceedsDailyLimit": 1, "AmountExceedsPerTx": 1}
    assert second["approved"] == 4 and second["reasons"] == {"AmountExceedsPerTx": 1}


def test_csv_command_runs_without_site_packages(tmp_path):
    path = tmp_path / "orders.csv"
    path.write_text("agent_id,created_at,amount_xlm\nteam,1,5\nteam,2,0.0000001\n", encoding="utf-8-sig")
    raw = subprocess.check_output(
        [sys.executable, "-S", "-m", "console.budget", "--csv", str(path), "--agent", "team",
         "--daily", "5", "5.0000001", "--json"], text=True, cwd=ROOT,
    )
    a, b = json.loads(raw)["comparisons"]
    assert a["held_xlm"] == "0.0000001"
    assert b["held"] == 0


@pytest.mark.parametrize("rows", [
    [], [row(0, "0")], [row(0, "1.00000001")], [row(1797949802000, "1")],
    [dict(row(1, "1"), verified="False")], [dict(row(1, "1"), outcome="denied")],
    [dict(row(1, "1"), contract_id="A"), dict(row(2, "1"), contract_id="B")],
    [dict(row(1, "1"), tx_hash="same")] * 2, [dict(row(1, "1"), amount_stroops="2")],
])
def test_incomplete_or_inconsistent_histories(rows):
    with pytest.raises(ValueError):
        compare(rows, "team", "5", ["10"])


def test_higher_cap_can_displace_smaller_purchases_and_hide_turnover(tmp_path):
    path = tmp_path / "orders.csv"
    path.write_text(
        "agent_id,created_at,amount_xlm\nteam,1,4\nteam,2,3\nteam,3,1\nteam,4,1\n", encoding="utf-8"
    )
    with path.open(encoding="utf-8") as stream:
        report = compare(csv.DictReader(stream), "team", "4", ["8", "6", "7", "7.0", "9"], details=True)
    a, b, c, d = report["comparisons"]
    assert [(case["approved"], case["approved_xlm"]) for case in (a, b, c, d)] == [
        (3, "6"), (2, "7"), (3, "8"), (4, "9")
    ]
    assert b["change"] == {
        "from_daily_xlm": "6", "newly_approved": 1, "newly_held": 2,
        "newly_approved_records": [2], "newly_held_records": [3, 4],
    }
    assert c["change"]["newly_approved_records"] == [3]
    assert d["change"]["newly_approved_records"] == [4]
    assert report["daily_coverage_floor_xlm"] == "9"
    raw = subprocess.check_output(
        [sys.executable, "-S", "-m", "console.budget", "--csv", str(path), "--agent", "team",
         "--per-tx", "4", "--daily", "6", "7", "--details"], text=True, cwd=ROOT,
    )
    assert "Newly approved records [2] | newly held records [3, 4]" in raw
    assert "1970-01-01T00:00:03+00:00 (Unix 3)" in raw


def test_same_approved_count_can_hide_a_different_purchase():
    rows = [row(3, "1"), row(1, "4"), row(2, "3")]
    a, b = compare(rows, "team", "4", ["6", "7"], details=True)["comparisons"]
    assert a["approved"] == b["approved"] == 2
    assert b["change"]["newly_approved_records"] == [3]
    assert b["change"]["newly_held_records"] == [1]


@pytest.mark.parametrize("amount", ["1", "8"])
def test_daily_coverage_floor_respects_policy_minimum(amount):
    report = compare([row(0, amount)], "team", "5", ["5"])
    assert report["daily_coverage_floor_xlm"] == "5"


def test_repeated_transaction_hash_is_case_and_prefix_independent():
    rows = [dict(row(1, "2"), tx_hash="a1" * 32), dict(row(2, "2"), tx_hash=" 0X" + "A1" * 32)]
    with pytest.raises(ValueError, match="Repeated transaction in record 2"):
        compare(rows, "team", "5", ["8"])


@pytest.mark.parametrize("bad", ["team,2,2", "other,2,2,true,extra"])
def test_csv_command_reports_incomplete_or_extra_columns_before_filtering(tmp_path, bad):
    path = tmp_path / "orders.csv"
    path.write_text("agent_id,created_at,amount_xlm,verified\nteam,1,1,true\n" + bad + "\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-S", "-m", "console.budget", "--csv", str(path), "--agent", "team"],
        text=True, capture_output=True, cwd=ROOT, timeout=15,
    )
    assert result.returncode == 2
    assert "Column count does not match header in record 2" in result.stderr
    assert not result.stdout


def test_small_stroop_histories_match_a_direct_whole_order_calculation():
    def xlm(stroops):
        return f"0.{stroops:07d}".rstrip("0").rstrip(".")

    caps = range(4, 17)
    for amounts in product(range(1, 6), repeat=4):
        for midnight in range(1, 5):
            rows = [row(86400 + i - midnight, xlm(amount)) for i, amount in enumerate(amounts)]
            report = compare(rows, "team", xlm(4), [xlm(cap) for cap in caps], details=True)
            first_covering_cap = None
            previous = set()
            for cap, case in zip(caps, report["comparisons"], strict=True):
                denied = set()
                for start, end in ((0, midnight), (midnight, 4)):
                    left = cap
                    for i in range(start, end):
                        if amounts[i] <= min(left, 4):
                            left -= amounts[i]
                        else:
                            denied.add(i + 1)
                if first_covering_cap is None and all(amounts[i - 1] > 4 for i in denied):
                    first_covering_cap = cap
                assert denied == {h["record"] for h in case["holds"]}
                held = sum(amounts[i - 1] for i in denied)
                assert case["approved_xlm"] == xlm(sum(amounts) - held)
                assert case["held_xlm"] == xlm(held)
                if cap > 4:
                    assert case["change"]["newly_approved_records"] == sorted(previous - denied)
                    assert case["change"]["newly_held_records"] == sorted(denied - previous)
                previous = denied
            assert report["daily_coverage_floor_xlm"] == xlm(first_covering_cap)


def test_documented_operator_pilot(tmp_path):
    doc = (ROOT / "docs/BUDGET_TRIAL.md").read_text(encoding="utf-8")
    pilot = doc.split("## Compare operator workload")[1].split("```csv\n")[1].split("```")[0]
    path = tmp_path / "pilot.csv"
    path.write_text(pilot, encoding="utf-8")
    command = [sys.executable, "-S", "-m", "console.budget", "--csv", str(path),
               "--agent", "team", "--per-tx", "4", "--daily", "6", "7", "9", "--details"]
    output = subprocess.check_output(command, text=True, cwd=ROOT)
    assert "Essential purchases held 2/2 | records [3, 4]" in output
    assert "Reviews per 100 purchases | observed 50.00 | modeled 25.00" in output
    assert "Essential hold rate 100.00%" in output
    assert "Essential reviews | observed 0 | added 2 | removed 0" in output
    assert "Essential review records | added [3, 4] | removed []" in output
    report = json.loads(subprocess.check_output(command + ["--json"], cwd=ROOT))
    cases = report["comparisons"]
    assert [c["review"]["modeled"] for c in cases] == [1, 2, 0]
    assert [c["essential"]["held"] for c in cases] == [0, 2, 0]
    assert [c["rates"]["essential_held_pct"] for c in cases] == [0, 100, 0]
    assert [c["rates"]["modeled_reviews_per_100"] for c in cases] == [25, 50, 0]
    assert cases[1]["review"] == {
        "observed": 2, "modeled": 2, "no_longer_reviewed": 2, "new_reviews": 2, "net_fewer": 0,
    }


def test_essential_review_changes_are_relative_to_input_at_every_cap():
    rows = [
        dict(row(3, "1"), manual_review=False, essential=True),
        dict(row(0, "4"), manual_review=True, essential=True),
        dict(row(1, "2"), manual_review=False, essential=False),
        dict(row(2, "1"), manual_review=True, essential=True),
        dict(row(86400, "1"), manual_review=True, essential=True),
    ]
    first, second = compare(rows, "team", "4", ["6", "7"], details=True,
                            before_date="1970-01-02")["comparisons"]
    assert first["essential_review"] == {
        "observed": 2, "new_reviews": 1, "no_longer_reviewed": 1,
        "added_records": [1], "removed_records": [2],
    }
    assert second["essential_review"] == {
        "observed": 2, "new_reviews": 1, "no_longer_reviewed": 2,
        "added_records": [1], "removed_records": [2, 4],
    }
    case = compare(rows, "team", "4", ["6"])["comparisons"][0]
    assert case["essential_review"] == {"observed": 3, "new_reviews": 1, "no_longer_reviewed": 2}


def test_rates_use_selected_purchases_and_only_available_labels(tmp_path):
    rows = [dict(row(i, "1"), manual_review=i == 0) for i in range(3)]
    case = compare(rows, "team", "1", ["1"])["comparisons"][0]
    assert "essential_review" not in case
    assert case["rates"] == {"observed_reviews_per_100": 33.33, "modeled_reviews_per_100": 66.67}
    path = tmp_path / "orders.csv"
    path.write_text("agent_id,created_at,amount_xlm,essential\nteam,0,1,true\nteam,86400,1,false\n",
                    encoding="utf-8")
    command = [sys.executable, "-S", "-m", "console.budget", "--csv", str(path),
               "--agent", "team", "--daily", "5", "--from-date", "1970-01-02"]
    text = subprocess.check_output(command, text=True, cwd=ROOT)
    assert "Essential hold rate unavailable" in text
    assert "Essential reviews |" not in text
    assert "Reviews per 100" not in text
    report = json.loads(subprocess.check_output(command + ["--json"], cwd=ROOT))
    assert report["comparisons"][0]["rates"] == {"essential_held_pct": None}


def test_trial_labels_preserve_source_rows_and_exclude_unsettled():
    rows = [
        dict(row(2, "1"), manual_review=False, essential=True),
        dict(row(0, "3"), outcome="pending", essential="", manual_review=""),
        dict(row(1, "4"), manual_review=False, essential=False),
    ]
    case = compare(rows, "team", "4", ["4"], details=True)["comparisons"][0]
    assert case["essential"] == {"total": 1, "held": 1, "held_records": [1]}
    assert case["review"]["net_fewer"] == -1
    case = compare([row(0, "4")], "team", "4", ["4"])["comparisons"][0]
    assert "review" not in case and "essential" not in case and "rates" not in case


@pytest.mark.parametrize("first,second", [
    ({"manual_review": ""}, {}), ({"essential": 1}, {}),
    ({"essential": False}, {}), ({}, {"manual_review": True}),
])
def test_unknown_labels_cannot_be_counted_as_false(first, second):
    with pytest.raises(ValueError, match="record"):
        compare([dict(row(1, "1"), **first), dict(row(2, "1"), **second)], "team", "4", ["4"])


def test_period_filters_labels_and_preserves_original_numbers():
    rows = [
        dict(row(86401, "2"), manual_review=False, essential=True),
        dict(row(86399, "4"), manual_review=True, essential=True),
        dict(row(86400, "4"), manual_review=True, essential=False),
        dict(row(172800, "4"), manual_review=True, essential=True),
        dict(row(172800, "4"), outcome="denied"),
    ]
    report = compare(rows, "team", "4", ["4"], details=True,
                     from_date="1970-01-02", before_date="1970-01-03")
    assert report["excluded"] == {"outside_period": 2, "not_settled": 1}
    assert report["input_rows"] == 5
    assert report["purchases"] == 2
    assert report["total_xlm"] == "6"
    assert report["utc_days"] == 1
    case = report["comparisons"][0]
    assert case["essential"] == {"total": 1, "held": 1, "held_records": [1]}
    assert case["review"]["observed"] == case["review"]["modeled"] == 1
    assert case["rates"] == {
        "observed_reviews_per_100": 50, "modeled_reviews_per_100": 50, "essential_held_pct": 100,
    }
    assert case["holds"][0]["record"] == 1


@pytest.mark.parametrize("start,end", [
    ("1970-01-01", "1970-01-01"), ("1970-01-02", "1970-01-01"),
    ("1970-01-02", None), (None, "1970-01-01"), ("19700101", None), (None, "1970-02-29"),
])
def test_reject_invalid_or_empty_periods(start, end):
    with pytest.raises(ValueError):
        compare([row(0, "1")], "team", "1", ["1"], from_date=start, before_date=end)


def test_period_keeps_export_validation_and_supports_last_possible_day():
    latest = dict(row(253402300799, "1"), tx_hash="aa" * 32)
    with pytest.raises(ValueError, match="Repeated transaction"):
        compare([dict(latest, created_at=0), latest], "team", "1", ["1"], from_date="9999-12-31")
    report = compare([latest], "team", "1", ["1"], from_date="9999-12-31")
    assert report["period"]["last_purchase_utc"] == "9999-12-31"


def test_documented_date_split(tmp_path):
    doc = (ROOT / "docs/BUDGET_TRIAL.md").read_text(encoding="utf-8")
    orders = doc.split("```csv\n")[1].split("```")[0]
    path = tmp_path / "orders.csv"
    path.write_text(orders, encoding="utf-8")
    cmd = [sys.executable, "-S", "-m", "console.budget", "--csv", str(path), "--agent", "research",
           "--per-tx", "5", "--daily"]
    first = json.loads(subprocess.check_output(cmd + ["5", "6", "--before-date", "2026-12-23", "--json"], cwd=ROOT))
    second = cmd + ["6", "--from-date", "2026-12-23", "--before-date", "2026-12-24"]
    later = json.loads(subprocess.check_output(second + ["--json"], cwd=ROOT))
    assert first["period"]["last_purchase_utc"] == "2026-12-22"
    assert first["purchases"] == 2
    assert [c["held"] for c in first["comparisons"]] == [1, 0]
    assert later["purchases"] == 1
    assert later["comparisons"][0]["approved_xlm"] == "5"
    assert later["period"] == {
        "from_inclusive": "2026-12-23", "before_exclusive": "2026-12-24",
        "first_purchase_utc": "2026-12-23", "last_purchase_utc": "2026-12-23",
    }
    assert "UTC window [2026-12-23, 2026-12-24)" in subprocess.check_output(second, text=True, cwd=ROOT)


def test_pilot_summary_only_exports_selected_aggregates(tmp_path):
    path = tmp_path / "private.csv"
    path.write_text(
        "agent_id,created_at,amount_xlm,manual_review,essential,contract_id\n"
        "private-team,1797983999,1,true,true,vault-name\n"
        "private-team,1797984000,3.1234567,true,false,vault-name\n"
        "private-team,1797984001,3,false,true,vault-name\n"
        "other,1797984001,1,false,false,other-vault\n", encoding="utf-8",
    )
    cmd = [sys.executable, "-S", "-m", "console.budget", "--csv", str(path), "--agent", "private-team",
           "--per-tx", "4", "--daily", "6", "--from-date", "2026-12-23", "--pilot-summary"]
    raw = subprocess.check_output(cmd, cwd=ROOT, text=True)
    data = json.loads(raw)
    assert set(data) == {"mode", "assumptions", "purchases", "active_utc_days", "excluded_rows",
                         "review", "essential", "rates"}
    assert data["mode"] == "offline simulation"
    assert (data["purchases"], data["active_utc_days"], data["excluded_rows"]) == (2, 1, 2)
    assert data["review"] == {"observed": 1, "modeled": 1, "no_longer_reviewed": 1,
                              "new_reviews": 1, "net_fewer": 0}
    assert data["essential"] == {"total": 1, "held": 1}
    assert data["rates"] == {"observed_reviews_per_100": 50, "modeled_reviews_per_100": 50,
                             "essential_held_pct": 100}
    for value in ("private", "vault-name", "1797984", "3.1234567", "2026-12", "_xlm"):
        assert value not in raw
    path.write_text(path.read_text(encoding="utf-8").replace("false,true", "false,false"), encoding="utf-8")
    assert json.loads(subprocess.check_output(cmd + ["--json"], cwd=ROOT))["rates"]["essential_held_pct"] is None


@pytest.mark.parametrize("extra", [[], ["--daily", "6", "7"], ["--daily", "6", "--details"], ["--daily", "6"]])
def test_pilot_summary_rejects_incomplete_or_ambiguous_inputs(tmp_path, extra):
    path = tmp_path / "orders.csv"
    path.write_text("agent_id,created_at,amount_xlm\nagent-research,100,1\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, "-S", "-m", "console.budget", "--csv", str(path),
                           "--pilot-summary", *extra], cwd=ROOT, capture_output=True, text=True)
    assert proc.returncode == 2 and "--pilot-summary" in proc.stderr
    assert not proc.stdout


def test_documented_frozen_cap_trial(tmp_path):
    doc = (ROOT / "docs/BUDGET_TRIAL.md").read_text(encoding="utf-8").split("## Freeze a cap")[1]
    example = doc.split("```csv\n")[1].split("```")[0]
    path = tmp_path / "trial.csv"
    path.write_text(example, encoding="utf-8")
    args = doc.split("```bash\n")[1].split("```")[0].split()[1:]
    args[args.index("trial.csv")] = str(path)
    command = [sys.executable, "-S", *args]
    text = subprocess.check_output(command, cwd=ROOT, text=True)
    assert "Fixed daily cap 6 XLM" in text
    assert "essential held 1/1 | essential purchases held" in text
    result = json.loads(subprocess.check_output([*command, "--json"], cwd=ROOT))
    assert result["selected_daily_xlm"] == "6"
    earlier = result["earlier"]
    assert [c["review"]["modeled"] for c in earlier["comparisons"]] == [1, 2, 0]
    assert [c["essential"]["held"] for c in earlier["comparisons"]] == [0, 2, 0]
    assert earlier["purchases"] == result["later"]["purchases"] == 4
    later, = result["later"]["comparisons"]
    assert later["daily_xlm"] == "6"
    assert later["review"]["net_fewer"] == 1
    assert later["essential"] == {"held": 1, "total": 1}
    assert later["result"] == "essential purchases held"


def test_frozen_cap_uses_only_earlier_purchases():
    rows = [dict(row(t, "1"), essential=True, manual_review=True) for t in [0, 86400, 172800, 259200]]

    def run():
        return validate_caps(iter(rows), "team", "1", ["2", "1", "1.0"], split="1970-01-03",
                             from_date="1970-01-02", before_date="1970-01-04")

    result = run()
    assert result["selected_daily_xlm"] == "1"
    assert result["earlier"]["purchases"] == result["later"]["purchases"] == 1
    assert result["later"]["comparisons"][0]["result"] == "criteria met"
    rows[2]["essential"] = False
    changed = run()
    assert changed["earlier"] == result["earlier"]
    assert changed["later"]["comparisons"][0]["result"] == "no essential sample"
    rows[1]["manual_review"] = False
    skipped = run()
    assert skipped["selected_daily_xlm"] is None and skipped["later"] is None
    assert skipped["earlier"]["comparisons"][0]["result"] == "no review reduction"
    rows[1].update(manual_review=True, essential=False)
    assert run()["selected_daily_xlm"] is None


def test_frozen_cap_requires_valid_periods_and_labels():
    rows = [dict(row(0, "1"), essential=True, manual_review=True)]
    with pytest.raises(ValueError, match="No eligible"):
        validate_caps(rows, "team", "1", ["1"], split="1970-01-02")
    with pytest.raises(ValueError, match="precede"):
        validate_caps(rows, "team", "1", ["1"], split="1970-01-02", before_date="1970-01-02")
    with pytest.raises(ValueError, match="manual_review"):
        validate_caps([row(0, "1")], "team", "1", ["1"], split="1970-01-02")
