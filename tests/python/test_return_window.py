"""Only an explicit empty reverse search may match the published Base window."""
import json

import httpx
import pytest

from scripts.receipts import return_window as window


def test_offline_pins_both_queries_and_payments(monkeypatch, tmp_path):
    monkeypatch.setattr(httpx, "get", lambda *a, **kw: pytest.fail("offline request"))
    assert window.verify() == [
        "0x370c722ecb7d9937f87589ef3c46c6a166cd496bd1fcf095d6416c00c8025001",
        "0x842e5dbca0bec39a0d1a8d0da99901b9c805e18c7a56a8ae4b8b24e687f11604",
    ]
    altered = tmp_path / "changed.json"
    altered.write_bytes(window.FILE.read_bytes().replace(b"77290811", b"49722540"))
    monkeypatch.setattr(window, "FILE", altered)
    with pytest.raises(ValueError, match="snapshot"):
        window.verify(live=True)


@pytest.fixture
def replies(monkeypatch):
    doc = json.loads(window.FILE.read_bytes())
    topics = [window.TRANSFER, *("0x" + doc[k][2:].zfill(64) for k in ("payer", "payee")), None]
    logs = [{"topics": topics, "address": doc["token"], "transactionHash": row["tx"],
             "blockNumber": hex(row["block"]), "logIndex": hex(row["log_index"]),
             "data": f"0x{row['micros']:064x}"} for row in doc["payments"]]
    responses = {doc["forward_url"]: {"status": "1", "message": "OK", "result": logs},
                 doc["reverse_url"]: doc["reverse"]}

    def get(url, timeout):
        return httpx.Response(200, json=responses.pop(url), request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", get)
    return responses


def test_live_checks_both_directions(replies):
    assert window.verify_exports(*replies.values()) == window.verify()
    assert window.verify(live=True) == window.verify()
    assert not replies


def test_denied_live_query_cannot_fall_back_to_snapshot(monkeypatch):
    def reject(url, timeout):
        return httpx.Response(403, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", reject)
    with pytest.raises(httpx.HTTPStatusError):
        window.verify(live=True)


def test_two_empty_responses_do_not_establish_a_return_window(replies):
    reverse = replies[next(reversed(replies))]
    with pytest.raises(ValueError, match="payments"):
        window.verify_exports(reverse, reverse)


@pytest.mark.parametrize("change", [
    {"message": "Rate limit exceeded"}, {"status": "1"}, {"result": None},
    {"result": [{"data": "0x1"}]}, {"error": "unavailable"},
])
def test_unconfirmed_or_nonempty_reverse_is_rejected(replies, change):
    reverse = replies[next(reversed(replies))]
    reverse.update(change)
    with pytest.raises(ValueError, match="reverse"):
        window.verify(live=True)


@pytest.mark.parametrize("change", [
    {"logIndex": "0x0"}, {"removed": True}, {"data": "0x0"}, {"topics": []},
])
def test_mismatched_payment_is_rejected(replies, change):
    forward = replies[next(iter(replies))]
    forward["result"][0].update(change)
    with pytest.raises(ValueError, match="payment"):
        window.verify(live=True)
