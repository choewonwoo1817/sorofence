import json

import httpx
import pytest

from scripts import buyer_retry, paired_retries


def test_reported_retry_and_distinct_orders():
    result = buyer_retry.verify()
    assert result["gross"] - result["stable"] == 1656
    assert result["stable"] - result["window"] == result["valid_held"] == 15000


@pytest.mark.parametrize("seconds,missed,held", [
    (0, 1656, 0), (17, 1656, 0), (18, 0, 0), (23, 0, 0), (24, 0, 15000), (30, 0, 15000)
])
def test_time_window_has_both_error_modes(seconds, missed, held):
    rows = json.loads(buyer_retry.FILE.read_bytes())["receipts"]
    result = buyer_retry.compare(rows, seconds)
    assert result["missed_retry"] == missed
    assert result["valid_held"] == held
    assert result["stable"] == 71656


def test_new_approval_removes_protection():
    rows = json.loads(buyer_retry.FILE.read_bytes())["receipts"]
    rows[1]["order"] = "second-grant"
    result = buyer_retry.compare(rows)
    assert result["stable"] == result["gross"]


def test_mutated_label_fails_before_network(tmp_path, monkeypatch):
    path = tmp_path / "retry.json"
    path.write_bytes(buyer_retry.FILE.read_bytes().replace(b"crypto-markets", b"another-order", 1))
    monkeypatch.setattr(buyer_retry, "FILE", path)
    with pytest.raises(ValueError, match="snapshot"):
        buyer_retry.verify(live=True)


def test_unordered_responses_and_incomplete_batches():
    replies = [{"id": 1, "result": "second"}, {"id": 0, "result": "first"}]
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=replies))
    with httpx.Client(base_url="https://example.org", transport=transport) as client:
        assert paired_retries.batch_read(client, "eth_getBlockByNumber", [[], []]) == ["first", "second"]
        for row in [{"id": 1, "result": "second"}, {"id": 0, "error": {}}, {"id": False, "result": "first"}]:
            replies[1] = row
            with pytest.raises(ValueError, match="Incomplete"):
                paired_retries.batch_read(client, "eth_getBlockByNumber", [[], []])


def test_receipt_attached_to_wrong_block_time_fails(monkeypatch):
    row = json.loads(buyer_retry.FILE.read_bytes())["receipts"][0]
    def respond(request):
        data = json.loads(request.content)
        if isinstance(data, dict):
            return httpx.Response(200, json={"result": "0x2105"})
        result = {"blockNumber": hex(row["block"])}
        if data[0]["method"] == "eth_getBlockByNumber":
            result = {"hash": row["block_hash"], "number": hex(row["block"]),
                      "timestamp": hex(row["timestamp"] + 1), "transactions": [row["tx"]]}
        return httpx.Response(200, json=[{"id": 0, "result": result}])

    client = httpx.Client(base_url="https://example.org", transport=httpx.MockTransport(respond))
    monkeypatch.setattr(paired_retries.httpx, "Client", lambda **kwargs: client)
    monkeypatch.setattr(paired_retries, "debit", lambda *args, **kwargs: {"tx": row["tx"]})
    with pytest.raises(ValueError, match="timing"):
        paired_retries.check_live([row], timestamps=True)
