import base64
import copy
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from stellar_sdk import Account, Keypair, TransactionBuilder, TransactionEnvelope
from stellar_sdk.exceptions import BadSignatureError

from scripts.receipts import fulfillment, merchant, shop, threshold


@pytest.fixture
def purchase(tmp_path, monkeypatch):
    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path))
    owner, a, b = (Keypair.random() for _ in range(3))
    workers = [a.public_key, b.public_key]
    order = merchant.terms("seoul", "a" * 24)
    offer = merchant.load()["cases"]["seoul"]["offer"]
    return owner, a, b, workers, order, offer


def test_parallel_order(purchase, tmp_path, monkeypatch):
    signatures = []
    real = shop.request_payment

    def counted(*args):
        signatures.append(1)
        return real(*args)

    monkeypatch.setattr(shop, "request_payment", counted)
    owner, a, b, workers, order, offer = purchase
    builder = TransactionBuilder(Account(owner.public_key, 0), shop.NETWORK, base_fee=100)
    tx = threshold.configure(builder, workers).set_timeout(30).build()
    assert [op.signer.weight for op in tx.transaction.operations] == [1, 1]
    assert tx.transaction.operations[-1].med_threshold == 3
    with ThreadPoolExecutor(max_workers=8) as pool:
        packets = list(pool.map(lambda _: threshold.issue(owner, workers, order, offer, 100, 136), range(16)))
    assert len({merchant.digest(fulfillment.canonical(p)) for p in packets}) == 1
    assert len(list(tmp_path.iterdir())) == 1
    assert len(signatures) == 1
    choices = []
    for worker in (a, b):
        challenge = threshold.sign(packets[0], order, owner.public_key, workers, worker, 110)
        env = TransactionEnvelope.from_xdr(challenge["payload"]["transaction"], shop.NETWORK)
        choices.append(merchant.check_choice(env, order, owner.public_key, worker.public_key, 110))
    assert choices[0][0] == choices[1][0] and choices[0][1] != choices[1][1]
    with pytest.raises(ValueError, match="Expired"):
        threshold.issue(owner, workers, order, offer, 137, 165)
    other = replace(order, url=order.url + "-unapproved")
    changed = copy.deepcopy(offer)
    changed["resource"]["url"] = other.url
    with pytest.raises(ValueError, match="Different order"):
        threshold.issue(owner, workers, other, changed, 108, 135)
    with pytest.raises(ValueError):
        threshold.sign(packets[0], order, owner.public_key, workers, Keypair.random(), 108)
    with pytest.raises(ValueError):
        threshold.sign(packets[0], order, owner.public_key, workers, a, 137)


def test_receipts():
    archive = merchant.load()
    result = merchant.verify(archive)
    files = merchant.products(archive, result)
    assert result["transactions"] == 8 and result["received"] == 2 and result["review"] == 1
    assert [x["sponsor_delta"] for x in result["orders"][:2]] == [615, 615]
    assert "translation.json" not in files
    assert json.loads(files["translation-request.json"])["transaction"] == result["orders"][-1]["transaction"]


@pytest.mark.parametrize(
    "case",
    [
        "wrong_body",
        "wrong_worker",
        "duplicate",
        "changed_fee",
        "bad_control",
        "paid_not_delivered",
        "wrong_retry",
        "wrong_call",
    ],
)
def test_different_evidence(case):
    data = merchant.load()
    a, b, t = (data["cases"][k] for k in ("seoul", "busan", "translation"))
    if case == "wrong_body":
        a["response"] = b["response"]
    if case == "wrong_worker":
        data["weather"]["account"]["workers"].reverse()
    if case == "duplicate":
        a["payment"] = b["payment"]
    if case == "changed_fee":
        b["payment"]["fee_charged"] = "0"
    if case == "bad_control":
        data["controls"]["seoul"]["packet"]["data"]["sha256"] = "0" * 64
    if case == "paid_not_delivered":
        t["response"] = a["response"]
    if case == "wrong_retry":
        t["recover-request"]["header"] = "0" * 64
    if case == "wrong_call":
        a["after"] = b["after"]
    with pytest.raises((ValueError, BadSignatureError)):
        merchant.verify(data)


def test_seller_fulfillment(tmp_path, monkeypatch):
    archive = merchant.load()
    report = merchant.verify(archive)
    merchant_key = Keypair.random()
    original = merchant.terms
    monkeypatch.setattr(
        merchant, "terms", lambda name, batch: replace(original(name, batch), merchant=merchant_key.public_key)
    )
    files = merchant.products(archive, report)
    ref = json.loads(files["translation-request.json"])
    path = tmp_path / "signed.json"

    def write(body, request):
        meta = dict(request=request, bytes=len(body), sha256=merchant.digest(body))
        path.write_bytes(
            fulfillment.canonical(
                dict(
                    manifest=meta,
                    body=base64.b64encode(body).decode(),
                    signature=merchant_key.sign(fulfillment.canonical(meta)).hex(),
                )
            )
        )

    good = b'{"to":"tr","text":"Merhaba"}'
    write(good, dict(ref, transaction="a" * 64))
    with pytest.raises(ValueError):
        merchant.products(archive, report, path)
    write(b'{"to":"es","text":"Hola"}', ref)
    with pytest.raises(ValueError):
        merchant.products(archive, report, path)
    assert report["review"] == 1
    write(good, ref)
    final = merchant.products(archive, report, path)
    assert final["translation.json"] == good and report["review"] == 0
