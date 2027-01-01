"""Matched checkout reports never credit a missing order as an improvement."""
import csv
import io
import json
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import order_audit as audit

LEFT = "one,B,B,settled,first,received,usd_cents,100,0,2,5,20,90"
RIGHT = "one,B,B,settled,second,received,usd_cents,100,0,4,1,3,120"
WRONG = "one,B,A,settled,extra,received,usd_cents,100,25,2,5,20,90"


def export(*lines):
    out = io.StringIO()
    csv.writer(out).writerow(audit.COST_HEADER)
    out.write("\n".join(lines))
    out.seek(0)
    return out


def test_net_counts_partial_refund_and_review_cost_once_per_order():
    left = export(WRONG, LEFT, LEFT.replace("received", "unconfirmed"))
    r = audit.compare(left, export(RIGHT))
    assert r["baseline"]["gross"] == 200
    assert r["baseline"]["recovered"] == 25
    assert r["baseline"]["total_cost"] == 182
    assert r["baseline"]["orders_paid_outside_approval"] == 1
    assert r["candidate"]["total_cost"] == 105
    assert r["baseline_minus_candidate"] == 77
    assert r["candidate"]["wait_ms"] == 120
    assert r["baseline"]["review_seconds"] == 20
    assert "first" not in json.dumps(r)
    refunded = RIGHT.replace("100,0", "100,50")
    assert audit.compare(export(refunded), export(LEFT))["baseline_minus_candidate"] == -52


@pytest.mark.parametrize("right", [
    RIGHT.replace("received", "unconfirmed"),
    RIGHT.replace("B,B", "B,A"),
    RIGHT.replace(",0,4", ",,4"),
    RIGHT.replace(",4,1", ",,1"),
    "one,B,B,declined,,,usd_cents,,,4,1,3,120",
    "one,B,B,unknown,,,usd_cents,,,4,1,3,120",
])
def test_incomplete_or_unfulfilled_records_cannot_claim_a_gain(right):
    assert audit.compare(export(LEFT), export(right))["baseline_minus_candidate"] is None


@pytest.mark.parametrize("rows", [
    [LEFT], [RIGHT.replace("one", "two")], [RIGHT.replace("B,B", "C,C")],
    [RIGHT.replace("usd_cents", "eur_cents")], [RIGHT.replace("100,0", "100,101")],
    [RIGHT.replace("100,0", "100,-1")], [RIGHT.replace("100,0", "1.0,0")],
    [RIGHT, RIGHT.replace("100,0", "99,0")], [RIGHT, RIGHT.replace(",4,1", ",9,1")],
    [RIGHT, RIGHT.replace("one", "two").replace("second", "other").replace("usd", "eur")],
])
def test_malformed_or_unmatched_trials_are_rejected(rows):
    with pytest.raises(ValueError):
        audit.compare(export(LEFT), export(*rows))


def test_example_as_isolated_cli(tmp_path):
    root = Path(audit.__file__).resolve().parents[1]
    args = [sys.executable, "-I", "-S", audit.__file__, "--compare",
            root / "docs/baseline.csv", root / "docs/candidate.csv"]
    result = subprocess.run(args, cwd=tmp_path, text=True, capture_output=True, timeout=10)
    assert result.returncode == 0
    assert json.loads(result.stdout)["baseline_minus_candidate"] == 77
    bad = tmp_path / "input.csv"
    bad.write_text(export(RIGHT.replace("one", "private-order")).getvalue())
    result = subprocess.run([*args[:-1], bad], cwd=tmp_path, text=True, capture_output=True, timeout=10)
    assert result.returncode == 2 and not result.stdout and "private-order" not in result.stderr


def test_external_trial_keeps_unknown_refunds_and_delivery_out_of_net_comparison():
    from scripts import paired_retries

    path = Path(audit.__file__).with_name("retry-evidence.py")
    report, refused = runpy.run_path(str(path))["paired_comparison"](paired_retries.verify())
    assert report["baseline"]["settled_transfers"] == 20
    assert report["baseline"]["gross"] == 36_000
    assert report["candidate"]["settled_transfers"] == 10
    assert report["candidate"]["gross"] == refused == 18_000
    assert report["baseline_minus_candidate"] is None
    assert report["candidate"]["confirmed_orders"] == 0
