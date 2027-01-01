"""Order accounting, including an external incident and signed Testnet controls."""
import csv
import io
import json
import runpy
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from stellar_sdk import TransactionEnvelope

from scripts import order_audit
from scripts.receipts import checkout, payment

ROOT = Path(__file__).resolve().parents[2]


def audit(rows):
    stream = io.StringIO()
    csv.writer(stream).writerows([order_audit.HEADER, *rows])
    stream.seek(0)
    return order_audit.reconcile(stream)


def test_reconcile_three_recorded_seller_orders():
    rows = []
    for name, (doc, records) in checkout.seller_trials().items():
        approved = doc["intent"]
        for row in records[4:]:
            decision = payment.receipt(row)
            envelope = TransactionEnvelope.from_xdr(row["envelopeXdr"], payment.NETWORK)
            request = envelope.transaction.operations[0].host_function.invoke_contract
            actual = payment.decode(request.args[4])
            outcome = ("settled", doc["shop"]["transaction"], "received") if decision["approved"] else (
                "declined", "", "")
            rows.append([name, approved, actual, *outcome])
    result = audit(rows)
    assert (result["orders"], result["observations"], result["settled_transfers"]) == (3, 9, 3)
    assert result["orders_to_review"] == 0


def test_reported_retry_distinguishes_two_payments_from_two_observations():
    # One logical order and missing delivery come from the publisher, not from transfer fields.
    case = json.loads((ROOT / "docs/retry-receipts.json").read_bytes())
    runpy.run_path(str(ROOT / "scripts/retry-evidence.py"))["verify"](case)
    rows = [["reported", "report", "report", "settled", r["transactionHash"], "unconfirmed"]
            for r in case["receipts"]]
    result = audit(rows)
    assert result["orders_with_multiple_transfers"] == result["orders_with_unconfirmed_delivery"] == 1
    assert result["orders_to_review"] == 1
    assert audit([rows[0], rows[0]])["orders_with_multiple_transfers"] == 0


def test_distinct_orders_at_same_price_are_independent():
    rows = [[name, "a", "a", "settled", name, "received"] for name in ("one", "two")]
    assert audit(rows)["orders_to_review"] == 0


@pytest.mark.parametrize("row", [
    ["one", "b", "a", "settled", "tx2", "received"],
    ["two", "a", "a", "settled", "tx", "received"],
    ["one", "a", "b", "settled", "tx", "received"],
    ["one", "a", "a", "settled", "", "received"],
    ["one", "a", "a", "unknown", "tx", ""],
    ["one", "a", "a", "declined", "", "received"],
    ["one", "a", "a", "timeout", "", ""],
])
def test_conflicting_or_incomplete_observations_stop(row):
    with pytest.raises(ValueError):
        audit([["one", "a", "a", "settled", "tx", "received"], row])


def test_cli_works_without_site_packages_and_never_prints_rows(tmp_path):
    def run(path):
        return subprocess.run([sys.executable, "-I", "-S", order_audit.__file__, path],
                              text=True, capture_output=True, cwd=tmp_path, timeout=15)

    example = run("--example")
    assert example.returncode == 0 and json.loads(example.stdout)["source"] == "synthetic"
    sample = run(ROOT / "docs/order-observations.csv")
    assert sample.returncode == 1 and "desk" not in sample.stdout
    result = json.loads(sample.stdout)
    assert result["orders_to_review"] == 3 and result["orders_with_unconfirmed_delivery"] == 1
    assert result["orders_paid_outside_approval"] == result["orders_with_unknown_settlement"] == 1
    log = tmp_path / "local.csv"
    log.write_text(",".join(order_audit.HEADER) + "\n", encoding="utf-8")
    assert run(log).returncode == 2
    with log.open("a", encoding="utf-8") as stream:
        stream.write("private-id,a,a,settled,x,received\n")
    good = run(log)
    assert good.returncode == 0 and "private-id" not in good.stdout
    with log.open("a", encoding="utf-8") as stream:
        stream.write("private-id,b,b,unknown,,\n")
    bad = run(log)
    assert bad.returncode == 2 and not bad.stdout and "private-id" not in bad.stderr


def test_mainnet_window_excludes_other_assets_self_transfers_and_boundary():
    trial = runpy.run_path(str(ROOT / "scripts/verify-buyer.py"))
    move = {"type": "transfer", "to": "payee", "from": "buyer", "amount": "0.0100000",
            "asset_issuer": trial["ISSUER"], "asset_code": "USDC"}
    op = {"created_at": "2026-10-01T00:00:00Z", "transaction_successful": True, "transaction_hash": "a",
          "id": "1", "asset_balance_changes": [move, dict(move, asset_issuer="other"), dict(move, amount="0"),
                                              dict(move, **{"from": "payee"})]}
    records = [dict(op, id="4", created_at="2026-12-31T00:00:00Z"), dict(op, id="3", transaction_successful=False),
               dict(op, id="2", created_at="2026-10-01T00:05:00Z", transaction_hash="b"), op]
    response = {"_embedded": {"records": records}}
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=response))) as client:
        rows = trial["public_transfers"](client, "payee")
    result = trial["summarize"]("payee", rows)
    assert result["transfers"] == result["at_most_one_cent"] == 2
    assert result["total_usdc"] == "0.0200000" and result["same_sender_amount_300s"] == 1
    assert trial["summarize"]("payee", [rows[0], rows[0]])["same_sender_amount_300s"] == 0


def test_mainnet_retries_same_page_and_never_accepts_partial_history(monkeypatch):
    import time
    trial = runpy.run_path(str(ROOT / "scripts/verify-buyer.py"))
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    requests = []
    page = [{"created_at": "2026-12-31T00:00:00Z", "transaction_successful": True,
             "paging_token": str(200 - n)} for n in range(200)]

    def handler(request):
        requests.append(request.url)
        if len(requests) == 1:
            return httpx.Response(200, json={"_embedded": {"records": page}})
        if len(requests) == 2:
            return httpx.Response(503)
        return httpx.Response(200, json={"_embedded": {"records": []}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert trial["public_transfers"](client, "payee") == []
    assert requests[1] == requests[2] and requests[2].params["cursor"] == "1"
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(503))) as client:
        with pytest.raises(httpx.HTTPStatusError):
            trial["public_transfers"](client, "payee")


def test_session_model_separates_senders_expiry_and_utc_days():
    pairs = runpy.run_path(str(ROOT / "scripts/verify-buyer.py"))["session_pairs"]

    def row(i, stamp, sender="a", amount="0.01"):
        return str(i), "2026-12-" + stamp + "Z", str(i), sender, amount

    rows = [row(1, "01T00:00:00"), row(2, "01T00:01:00", "b"), row(3, "01T00:14:59"),
            row(4, "01T00:15:00"), row(5, "01T00:16:00", "b"), row(6, "01T00:29:59", amount="0.011"),
            row(7, "01T00:30:00"), row(8, "01T23:59:59"), row(9, "02T00:00:00")]
    assert pairs(rows) == (1, 1, 1)
    assert pairs(rows[:3], 5) == (0, 0, 0)
    assert pairs(rows, 5) == (1, 1, 1)  # 00:14:59 and 00:15:00
    assert pairs(rows, 60) == (3, 2, 2)
    with pytest.raises(ValueError, match="multi-transfer"):
        pairs([rows[0], rows[0]])


def test_live_quote_failure_does_not_hide_independent_results(monkeypatch):
    import time
    trial = runpy.run_path(str(ROOT / "scripts/verify-buyer.py"))
    snapshot, orders = trial["buyer_snapshot"]()
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    urls, recipients = [], []

    def get(client, url):
        urls.append(url)
        return httpx.Response(503 if url == orders[0].url else 400)

    monkeypatch.setattr(httpx.Client, "get", get)
    monkeypatch.setitem(trial["live"].__globals__, "check_recipient",
                        lambda client, name, saved: recipients.append(name))
    with pytest.raises(ValueError, match="stellar-demo .*503.*mooring .*400"):
        trial["live"](snapshot, orders)
    assert urls == [orders[0].url] * 3 + [o.url for o in orders[1:]]
    assert set(recipients) == {"Agent402", "Scopuly"}
