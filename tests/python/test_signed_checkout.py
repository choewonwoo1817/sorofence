"""Reconcile a real Testnet purchase using a signed desk export and distinct same-price requests."""
import json
import runpy
from dataclasses import replace

import pytest
from stellar_sdk import Keypair

from scripts.receipts import approval, checkout, payment, recovery, runner, shop


def test_one_external_sale_bound_to_an_existing_approval():
    order = approval.weather("Seoul")
    doc, records = checkout.verify_weather()
    assert doc["offers"][0]["accepts"] == doc["offers"][1]["accepts"] == [order.quote]
    assert [payment.receipt(row)["reason"] for row in records[4:]] == [13, 0, 12]
    assert doc["shop"]["transaction"] not in {v[0]["shop"]["transaction"] for v in checkout.seller_trials().values()}
    assert checkout.WEATHER in (checkout.ROOT / "docs/desk.mjs").read_text("utf8")
    doc["offers"].reverse()
    with pytest.raises(ValueError, match="Unexpected URL"):
        checkout.verify(doc, records, order=order)


def test_approval_only_covers_the_signed_terms_and_grant_window():
    order = approval.weather("Seoul")
    signed = json.loads(approval.DOCUMENT.read_bytes())
    issued = signed["payload"]["issued"]
    expires = signed["payload"]["expires"]
    cap = approval.grant_id(order, issued)
    assert approval.grant_id(order, expires - 1) == cap
    for at in (issued - 1, expires):
        with pytest.raises(ValueError, match="validity"):
            approval.grant_id(order, at)
    for other in (approval.weather("Istanbul"), replace(order, order_id="another"),
                  replace(order, amount=order.amount + 1), replace(order, merchant=shop.STELLAR.merchant)):
        with pytest.raises(ValueError, match="terms"):
            approval.verify(signed, other, approval.APPROVER, issued)
    with pytest.raises(ValueError, match="signature"):
        approval.verify(signed, order, Keypair.random().public_key, issued)
    signed["payload"]["issued"] -= 1
    signed["payload"]["expires"] -= 1
    with pytest.raises(ValueError, match="signature"):
        approval.verify(signed, order, approval.APPROVER, issued)


def test_recorded_approval_cannot_launch_a_second_purchase(monkeypatch, tmp_path):
    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path))
    monkeypatch.setattr(runner, "quote", lambda *_: pytest.fail("must not request a replacement quote"))
    order = approval.weather("Seoul")
    with pytest.raises(ValueError, match="already used"):
        runner.run(order, tmp_path / "export", buy=True)
    assert not recovery.Journal(order).has("approval")


def test_unknown_delivery_reuses_the_shared_claim(monkeypatch, tmp_path):
    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path))
    order = approval.weather("Seoul")
    first = recovery.Journal(order)
    assert first.claim()
    assert not recovery.Journal(order).claim()
    with pytest.raises(ValueError, match="Approval changed"):
        recovery.Journal(approval.weather("Istanbul")).claim()
    monkeypatch.setattr(runner, "purchase", lambda *_: pytest.fail("duplicate purchase"))
    assert runner.run(order, tmp_path / "export", buy=True) is None


def test_stellar_reconciliation_uses_both_network_records():
    trial = runpy.run_path(str(checkout.ROOT / "scripts/retry-evidence.py"))
    seller = trial["verify_stellar"]()
    doc = json.loads((checkout.ROOT / "docs/stellar-retry.json").read_bytes())
    first, other = doc["operations"]
    assert first["asset_balance_changes"][0]["to"] == seller
    tx = trial["STELLAR_TX"][0]
    for records in ([other], [first, first], [dict(first, transaction_successful=False)]):
        with pytest.raises(ValueError):
            trial["stellar_debit"](records, tx)
    first["asset_balance_changes"][0]["amount"] = "0.0400000"
    with pytest.raises(ValueError):
        trial["stellar_debit"]([first], tx)
