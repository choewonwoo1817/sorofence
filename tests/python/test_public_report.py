import io
import json
from pathlib import Path

import pytest
from stellar_sdk import Keypair, TransactionEnvelope
from stellar_sdk.exceptions import BadSignatureError

from scripts import order_audit
from scripts.receipts import delivery_history as history
from scripts.receipts import public_result as public
from scripts.receipts import report_proof, shop

ROOT = Path(__file__).resolve().parents[2]


def test_recovery_and_fees():
    record = report_proof.load()
    out = report_proof.verify(record)
    assert out["fees_stroops"] == {"refund": 100, "prepaid": 100, "delivered": 100}
    assert out["prepaid_roundtrip_stroops"] == 200 and not out["silent_order_settled"]
    assert out["report"] == "2026-11|40|30|823350"
    assert out["setup_stroops"] == 300
    assert json.loads((ROOT / "docs/public-order.json").read_bytes()) == record["delivered-order"]["quote"]


def test_signed_order_needs_no_hash_or_cached_answer(monkeypatch):
    quote = json.loads((ROOT / "docs/public-order.json").read_bytes())
    assert set(quote) == {"signature", "data"} and "hash" not in quote["data"]
    row = report_proof.load()["delivered"]

    def lookup(path):
        assert path == "/transactions/" + row["hash"]
        return dict(row, successful=True)

    monkeypatch.setattr(report_proof.recovery, "read_horizon", lookup)
    monkeypatch.setattr(report_proof, "load", lambda: pytest.fail("Read from archive"))
    assert report_proof.from_order(quote, quote["data"]["terms"]["buyer"])["body"] == "2026-11|40|30|823350"


@pytest.mark.parametrize("change", ["refund", "report", "seller", "missing", "expiry", "worker", "fee"])
def test_receipt_consistency(change):
    rec = report_proof.load()
    if change == "refund":
        rec["refund"] = rec["prepaid"]
    elif change == "report":
        rec["delivered"] = rec["prepaid"]
    elif change == "seller":
        rec["delivered-order"]["quote"]["data"]["terms"]["seller"] = Keypair.random().public_key
    elif change == "expiry":
        rec["expired"]["closed"] = 1
    elif change == "fee":
        rec["delivered"]["fee_charged"] = "1"
    else:
        tx = TransactionEnvelope.from_xdr(rec["delivered"]["envelope_xdr"], shop.NETWORK)
        tx.signatures.pop(-1 if change == "missing" else 1)
        rec["delivered"]["envelope_xdr"] = tx.to_xdr()
    with pytest.raises((ValueError, BadSignatureError)):
        report_proof.verify(rec)


def test_unopened_and_changed_content():
    record = report_proof.load()
    quote = record["silent-order"]["quote"]
    terms = quote["data"]["terms"]
    with pytest.raises(ValueError):
        public.complete(record["expired"]["partial"], quote, terms, b"wrong")
    for raw in (b"", b"z" * 33):
        with pytest.raises(ValueError):
            public.offer(Keypair.random(), raw, terms)


def test_replay_is_chronological():
    d = history.review(history.load()["rows"])
    t = d["total"]
    assert (t["orders"], t["unconfirmed"], t["reviews"], t["flagged"], t["good_reviewed"]) == (7205, 291, 53, 41, 12)
    assert (t["flagged_amount"], t["good_amount"]) == (906350, 218126)
    sample = history.review([["a", 1, 8, False], ["b", 2, 8, False], ["b", 1, 8, True], ["b", 1, 8, False]])
    assert sample["total"]["reviews"] == 1 and sample["total"]["flagged"] == 0


def costs(extra):
    with (ROOT / "docs/baseline.csv").open() as a, (ROOT / "docs/candidate.csv").open() as b:
        return order_audit.compare(
            a, b, io.StringIO("route,unit,infrastructure,integration,support\nbaseline,usd_cents,1,0,2\n" + extra)
        )


def test_real_overhead_can_reverse_order_costs():
    result = costs("candidate,usd_cents,1,80,2")
    assert result["baseline_minus_candidate"] == 77 and result["net_difference"] == -3


@pytest.mark.parametrize("row", ["", "candidate,USD,1,2,3", "candidate,usd_cents,1,,0", "baseline,usd_cents,0,0,0"])
def test_missing_or_mismatched_cost_is_not_free(row):
    with pytest.raises(ValueError):
        costs(row)
