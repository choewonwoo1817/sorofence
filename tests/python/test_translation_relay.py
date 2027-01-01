import base64
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

from scripts.receipts import merchant, relay, relay_proof, shop


@pytest.fixture
def claim(tmp_path):
    payer, a, b = (Keypair.random() for _ in range(3))
    workers = [a.public_key, b.public_key]
    order, body = relay.translation("fr", "cd" * 12)
    offer = merchant.load()["cases"]["translation"]["offer"]
    approval = relay.sign(payer, relay.terms(payer.public_key, workers, order, body, 135))
    choices = [relay.consent(key, approval) for key in [a, b]]

    def run(index, send, raw=body, ledger=100):
        return relay.dispatch(tmp_path, payer, workers, order, raw, offer, approval, choices[index], ledger, send)

    return run


def test_one_dispatch_across_workers(claim):
    calls = []

    def send(token):
        calls.append(True)
        return {"status": 200}

    def attempt(i):
        try:
            return claim(i % 2, send)
        except FileExistsError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        slots = list(filter(None, pool.map(attempt, range(16))))
    assert len(slots) == len(calls) == 1
    assert json.loads((slots[0] / "response.json").read_bytes()) == {"status": 200}


def test_unknown_result_never_issues_another_payment(claim):
    def timeout(_):
        raise TimeoutError("Lost connection")

    with pytest.raises(TimeoutError):
        claim(0, timeout)
    with pytest.raises(FileExistsError):
        claim(1, lambda _: pytest.fail("Dispatched twice"))


def test_wrong_terms_do_not_consume_approval(claim):
    with pytest.raises(ValueError):
        claim(0, None, b'{"text":"New","to":"fr"}')
    with pytest.raises(ValueError):
        claim(0, None, ledger=135)
    assert claim(1, lambda _: {"status": 200}).is_dir()


def test_reopen_without_network(tmp_path, monkeypatch):
    monkeypatch.setattr(shop, "request_payment", lambda *a: pytest.fail("Payment on read"))
    records = relay_proof.load()
    report = relay_proof.verify(records)
    assert report["sponsor_delta"] == [0, 0] and report["classic_fees"] == [100, 100, 100]
    assert not report["original"]["delivery_confirmed"]
    assert report["original"]["result"] == {"text": "Merhaba", "to": "tr"}
    path = tmp_path / "out"
    relay_proof.export(records, report, path)
    for lang in relay.LANGUAGES:
        assert (path / (lang + ".json")).read_bytes() == base64.b64decode(records[lang]["response"]["body"])
    assert not (path / "tr.json").exists()
    with pytest.raises(FileExistsError):
        relay_proof.export(records, report, path)


def test_no_example_for_other_inputs():
    d = merchant.load()
    d["cases"]["translation"]["offer"]["extensions"]["bazaar"]["info"]["input"]["body"]["text"] = "New"
    with pytest.raises(ValueError):
        relay.example(d)


def test_partial_trial(tmp_path):
    data = relay_proof.load()
    for name in ("account", "fr"):
        (tmp_path / (name + ".json")).write_text(json.dumps(data[name]), encoding="utf-8")
    dest = tmp_path / "out"
    report = relay_proof.reopen(tmp_path, "fr", dest)
    assert report["echoes_input"] and report["fee"] == 11730
    assert (dest / "fr.json").read_bytes() == base64.b64decode(data["fr"]["response"]["body"])
    with pytest.raises(FileNotFoundError):
        relay_proof.reopen(tmp_path, "de", tmp_path / "missing")
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize(
    "fault", ["wrong_key", "wrong_payment", "wrong_receipt", "body", "direct", "fee", "retry", "approval"]
)
def test_unmatched_record(fault):
    data = relay_proof.load()
    if fault == "wrong_key":
        data["account"]["workers"].reverse()
    if fault == "wrong_payment":
        data["fr"]["payment"] = data["es"]["payment"]
    if fault == "wrong_receipt":
        data["de"]["receipt"] = data["fr"]["receipt"]
    if fault == "body":
        data["fr"]["response"]["body"] = base64.b64encode(b'{"text":"Other","to":"fr"}').decode()
    if fault == "direct":
        data["classic-workers"].reverse()
    if fault == "fee":
        data["classic-1"]["fee_charged"] = "0"
    if fault == "retry":
        data["retry"]["checked"]["tx"] = "1" * 64
    if fault == "approval":
        data["fr"]["claim"]["choice"] = data["de"]["claim"]["choice"]
    with pytest.raises((ValueError, BadSignatureError)):
        relay_proof.verify(data)
