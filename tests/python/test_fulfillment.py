"""Exercise private seller responses locally. No external seller keys or new payments."""
import base64
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import httpx
import pytest
from stellar_sdk import Keypair

from scripts.receipts import approval, checkout, direct, fulfillment, payment, recovery, runner, session, shop


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path))
    monkeypatch.setattr(httpx, "get", lambda *a, **kw: pytest.fail("unexpected request"))
    monkeypatch.setattr(httpx, "post", lambda *a, **kw: pytest.fail("unexpected RPC"))


def test_private_response_recovers_from_interrupted_extraction(monkeypatch):
    state = recovery.Journal(shop.STELLAR)
    assert state.claim()
    save = recovery.write_once

    def crash(path, raw):
        if path.name == "response":
            raise InterruptedError()
        save(path, raw)

    monkeypatch.setattr(recovery, "write_once", crash)
    with pytest.raises(InterruptedError):
        state.save_reply(b"delivered")
    monkeypatch.setattr(recovery, "write_once", save)
    assert recovery.Journal(shop.STELLAR).response() == b"delivered"


def test_claim_precedes_any_funding_even_for_direct_function_calls(monkeypatch):
    order = shop.STELLAR
    state = recovery.Journal(order)
    assert state.claim()

    def start(n):
        try:
            recovery.Journal(order).start_issuance(str(n))
            return True
        except FileExistsError:
            return False

    with ThreadPoolExecutor(max_workers=8) as workers:
        assert sum(workers.map(start, range(20))) == 1
    monkeypatch.setattr(runner, "_fund_with_friendbot", lambda *_: pytest.fail("extra funding"))
    with pytest.raises(FileExistsError):
        runner.purchase(state, dict(x402Version=2, resource={"url": order.url}, accepts=[order.quote]))


def test_lost_session_header_recovers_actual_signed_transfer_without_http_delivery(tmp_path, monkeypatch):
    order = session.session_order()
    rows = payment.load_archive(direct.ROOT / "docs/session-xdr.json.gz", direct.DIGEST)
    wallet = direct.verify(rows, order)
    state = recovery.Journal(order)
    assert state.claim()
    state.save("records", rows[:-1])
    state.save("wallet", wallet)
    state.save("dispatched", True)
    txid = rows[-1]["txHash"]
    move = dict(type="transfer", to=order.merchant, asset_code="USDC", asset_issuer=shop.USDC.issuer,
                amount="0.0010000", **{"from": wallet})
    op = dict(transaction_hash=txid, transaction_successful=True, asset_balance_changes=[move])

    def read(path):
        assert path.startswith(f"/accounts/{order.merchant}/operations?")
        return {"_embedded": {"records": [op]}}

    monkeypatch.setattr(recovery, "read_horizon", read)
    monkeypatch.setattr(runner, "read_record", lambda tx: rows[-1] if tx == txid else pytest.fail(tx))
    assert runner.run(order, tmp_path / "out") is None
    assert state.read("redelivery-request")["transaction"] == txid
    assert state.read("seller_record") == rows[-1]
    monkeypatch.setattr(recovery, "read_horizon", lambda path: pytest.fail("queried cached payment"))
    assert runner.run(order, tmp_path / "out") is None
    assert not state.has_reply() and not (tmp_path / "out").exists()


def test_relay_request_has_no_payment_authority(tmp_path):
    doc, rows = checkout.seller_trials()["mooring"]
    order = shop.approved_orders()["mooring"]
    state = recovery.Journal(order)
    assert state.claim()
    state.save("manifest", doc)
    state.save("bridge", {"payer": doc["payer"]})
    state.save("paid", doc["shop"])
    for index, row in enumerate(rows):
        state.save(f"xdr-{index}", row)
    assert runner.run(order, tmp_path / "out") is None
    ref = state.read("redelivery-request")
    assert set(ref) == {"domain", "order", "intent", "transaction", "payer", "merchant"}
    assert ref["transaction"] == doc["shop"]["transaction"] and ref["intent"] == order.commitment()
    bad = tmp_path / "invalid"
    bad.write_bytes(b"{}")
    with pytest.raises(ValueError, match="Unexpected delivery"):
        runner.run(order, tmp_path / "out", accept_delivery=bad)
    assert not state.has("signed-delivery")
    with pytest.raises(ValueError, match="read-only"):
        runner.run(order, tmp_path / "out", buy=True, accept_delivery=bad)


def test_seller_signature_bound_to_one_verified_request(tmp_path, monkeypatch):
    # Isolate only the seller protocol from the two real payment records exercised above.
    seller = Keypair.random()
    order = replace(shop.STELLAR, merchant=seller.public_key)
    paid = dict(transaction="01" * 32, payer=Keypair.random().public_key)
    monkeypatch.setattr(fulfillment.orders, "verify_transfer", lambda *args: None)
    state = recovery.Journal(order)
    assert state.claim()
    body = b"private response"
    packet = fulfillment.sign_delivery(seller, order, paid, body)
    file = tmp_path / "private.json"
    for bad in ({**packet, "body": base64.b64encode(b"different").decode()},
                {**packet, "signature": Keypair.random().sign(b"other").hex()},
                fulfillment.sign_delivery(seller, order, {**paid, "transaction": "ab" * 32}, body),
                fulfillment.sign_delivery(seller, replace(order, order_id="other"), paid, body)):
        file.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            fulfillment.recover(state, paid, file)
        assert not state.has("signed-delivery")
    file.write_text(json.dumps(packet))
    assert fulfillment.recover(state, paid, file) == packet["manifest"]
    assert fulfillment.recover(state, paid, file) == packet["manifest"]
    assert fulfillment.recover(recovery.Journal(order), paid) == packet["manifest"]
    assert (state.path / "seller-response").read_bytes() == body
    assert not state.has_reply() and not state.has("reported")
    file.write_text(json.dumps(fulfillment.sign_delivery(seller, order, paid, b"replacement")))
    with pytest.raises(ValueError, match="Conflicting"):
        fulfillment.recover(state, paid, file)


def test_wrong_city_is_not_fulfillment():
    with pytest.raises(ValueError, match="city"):
        fulfillment.validate_body(approval.weather("Seoul"), b'{"city":"Istanbul"}')


@pytest.mark.parametrize("body", [b'{"error":"unavailable"}', b'{"success":false}', b'{}', b'<html>down</html>'])
def test_http_success_alone_is_not_a_delivery(body, monkeypatch):
    journal = recovery.Journal(shop.STELLAR)
    assert journal.claim()
    monkeypatch.setattr(httpx, "get", lambda *a, **kw: httpx.Response(200, content=body))
    recovery.dispatch(journal, "local")
    assert not journal.has("reported")
    assert fulfillment.needs_recovery(journal, None)
    assert journal.response() == body


def test_original_authorization_is_checked_independently_of_price():
    from stellar_sdk import TransactionBuilder

    doc, _ = checkout.load()
    journal = recovery.Journal(shop.STELLAR)
    assert journal.claim()
    journal.start_issuance(shop.STELLAR.commitment())
    paid = doc["shop"]
    with pytest.raises(ValueError, match="dispatched authorization"):
        journal.verify_payment(paid)
    # Use only the inner transaction bytes from an existing public receipt.
    inner = TransactionBuilder.from_xdr(paid["envelope_xdr"], shop.NETWORK).transaction.inner_transaction_envelope
    packet = {"payload": {"transaction": inner.to_xdr()}}
    signed = base64.b64encode(json.dumps(packet).encode())
    journal.bind_authorization(signed)
    journal.check_dispatch(signed)
    journal.verify_payment(paid)
    (journal.path / "authorization").write_bytes(json.dumps("ff" * 32).encode())
    with pytest.raises(ValueError, match="before dispatch"):
        recovery.dispatch(journal, signed)
    assert not journal.has("dispatched")
    with pytest.raises(ValueError, match="dispatched authorization"):
        journal.verify_payment(paid)
