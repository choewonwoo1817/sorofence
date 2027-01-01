"""Check the published buyer figures and the boundary between payment and delivery."""
import pytest

from scripts.receipts import delivery, payment


def test_scout_amounts_and_review_workload():
    doc = payment.load_archive(delivery.FILE, delivery.DIGEST)
    rows = doc["purchases"]
    assert delivery.summarize(rows, doc["debits"]) == {
        "http": 206, "http_micros": 8703368, "same_payee": 268, "retry_micros": 11456812,
        "oversize": 21, "oversize_micros": 1806126, "other": 61, "other_micros": 947318,
    }
    assert delivery.review(rows, 0) == (7134, 288, 11456812)
    assert delivery.review(rows, 10000) == (1689, 104, 10358294)
    assert delivery.review(rows, 50000) == (332, 37, 8402126)
    for month, total, selected in [("2026-10", 6868850, 5135000), ("2026-11", 4587962, 3267126)]:
        subset = [r for r in rows if r[0] == month]
        assert delivery.review(subset, 0)[2] == total
        assert delivery.review(subset, 50000)[2] == selected


def test_incomplete_or_inconsistent_debit():
    case = [["2026-10", 250000, "http", "tx", "quoted"]]
    with pytest.raises(ValueError, match="Missing"):
        delivery.summarize(case, {})
    with pytest.raises(ValueError, match="price"):
        delivery.summarize(case, {"tx": ["block", 0, "actual", 100]})
    result = delivery.summarize(case, {"tx": ["block", 0, "actual", 250000]})
    assert result["same_payee"] == 0 and result["retry_micros"] == 250000


def test_reduce_public_csv_filters_month_and_rejects_duplicates():
    header = "# Settled scout purchases\nchecked_at,network,paid_usd,tx,delivered,note,verdict,pay_to\n"
    tx, payee = "0x" + "1" * 64, "0x" + "2" * 40
    row = f'2026-11-30T00:00:00Z,eip155:8453,0.050000,{tx},false,"HTTP 503, unavailable",,{payee}\n'
    data = header + row + row.replace("2026-11", "2026-12") + row.replace("8453", "1")
    reduced = delivery.reduce_csv(data.encode())
    assert reduced == [["2026-11", 50000, "http", tx, payee]]
    assert delivery.review(reduced, 50000) == (0, 0, 0)
    with pytest.raises(ValueError, match="duplicate"):
        delivery.reduce_csv((data + row).encode())
    with pytest.raises(ValueError, match="micro-USDC"):
        delivery.reduce_csv((header + row.replace("0.050000", "0.0000001")).encode())


def test_live_receipt_must_bind_successful_scout_transfer():
    topics = [delivery.TRANSFER, "0x" + delivery.SCOUT[2:].zfill(64), "0x" + "0" * 24 + "a" * 40]
    shared = dict(transactionHash="tx", blockHash="hash", blockNumber="0x1")
    log = dict(shared, address=delivery.USDC, topics=topics, logIndex="0x1", data=f"0x{123:064x}", removed=False)
    receipt = dict(shared, status="0x1", logs=[log])
    assert delivery.outgoing("tx", receipt) == ["hash", 1, "0x" + "a" * 40, 123]
    for change in ({"status": "0x0"}, {"logs": [log, log]}, {"blockHash": "other"},
                   {"logs": [dict(log, removed=True)]}, {"logs": [dict(log, address="other")]}):
        with pytest.raises(ValueError):
            delivery.outgoing("tx", receipt | change)
