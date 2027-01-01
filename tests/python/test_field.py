"""Recompute the published seller, approval and loss figures from the included records."""
import hashlib
import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from scripts.receipts import checkout, desk, field, payment, shop

ROOT = Path(__file__).resolve().parents[2]


def test_preapproved_external_orders_match_public_links():
    trials = checkout.seller_trials()
    page = (ROOT / "docs/index.html").read_text("utf8")
    article = (ROOT / "docs/FIELD_TRIAL.md").read_text("utf8")
    orders = shop.approved_orders()
    assert set(trials) == {"mooring", "rail402", "nirium"}
    assert sum(o.amount for o in orders.values()) == 520000
    for name, (doc, records) in trials.items():
        assert field.grant_metrics(records) == (111692, 5)
        sale = doc["shop"]
        assert sale["intent"] == orders[name].commitment()
        assert len(bytes.fromhex(sale["body_sha256"])) == hashlib.sha256().digest_size
        for tx in [*doc["transactions"][3:], {"hash": sale["transaction"]}]:
            assert tx["hash"] in article
        for digest in (sale["transaction"], records[5]["txHash"]):
            assert f"/transactions/{digest}/operations" in page
    with pytest.raises(ValueError):
        checkout.verify(*trials["rail402"], order=orders["mooring"])


def test_approval_is_bound_to_the_exported_row():
    order = shop.approved_orders()["nirium"]
    quote = {"x402Version": 2, "resource": {"url": order.url}, "accepts": [order.quote]}
    assert shop.approve(quote, order) == order.commitment()
    for other in (replace(order, amount=1), replace(order, url=shop.STELLAR.url),
                  replace(order, merchant=shop.STELLAR.merchant)):
        with pytest.raises(ValueError, match="Unexpected URL or payment terms"):
            shop.approve(quote, other)


def test_local_seller_matches_three_signed_vault_decisions():
    assert field.compare_seller() == [0, 15_000_000, 0]


def test_accounting_distinguishes_outstanding_cents_from_written_off_pounds():
    assert field.losses() == (14158811, 2500)


def test_market_snapshots_are_checked_without_network(tmp_path, monkeypatch):
    import runpy

    buyer = runpy.run_path(str(ROOT / "scripts/verify-buyer.py"))["buyer_snapshot"]
    snapshot, quotes = buyer()
    assert len(quotes) == 4 and sum(row["transfers"] for row in snapshot["mainnet"].values()) == 545
    docs = tmp_path / "docs"
    docs.mkdir()
    monkeypatch.setitem(buyer.__globals__, "ROOT", tmp_path)
    monkeypatch.setattr(field, "ROOT", tmp_path)
    for name, check in [("buyer-trial", buyer), ("payment-loss", field.losses)]:
        (docs / (name + ".json")).write_bytes((ROOT / "docs" / (name + ".json")).read_bytes() + b" ")
        with pytest.raises(ValueError, match="snapshot differs"):
            check()


def test_session_archive_and_interrupted_export(tmp_path, monkeypatch):
    from scripts.receipts import direct, payment, recovery, runner, session

    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path))
    order = session.session_order()
    records = payment.load_archive(ROOT / "docs/session-xdr.json.gz", direct.DIGEST)
    account = direct.verify(records, order)
    assert account == payment.receipt(records[2])
    with pytest.raises(ValueError, match="funding intent"):
        direct.verify(records, replace(order, order_id="another"))
    journal = recovery.Journal(order)
    assert journal.claim()
    monkeypatch.setattr(session, "buy", lambda *_: pytest.fail("no second purchase"))
    out = tmp_path / "export"
    assert runner.run(order, out, buy=True) is None
    assert not out.exists()
    journal.save("records", records[:-1])
    journal.save("reported", records[-1]["txHash"])
    journal.save("wallet", account)
    journal.save_reply(b"local response")
    monkeypatch.setattr(runner, "read_record", lambda digest: records[-1])
    assert runner.run(order, out)["txHash"] == journal.read("reported")
    monkeypatch.setattr(runner, "read_record", lambda *_: pytest.fail("saved receipt exists"))
    assert runner.run(order, out, buy=True)["txHash"] == journal.read("reported")
    with pytest.raises(ValueError, match="no relay"):
        runner.run(order, out, return_unspent=True)


def test_smart_payment_binds_wallet_seller_amount_and_signer():
    import base64
    import json

    from stellar_sdk import Keypair, TransactionBuilder, scval

    from scripts.receipts import direct, payment, session, trial

    order = session.session_order()
    signer = Keypair.random()
    rows = payment.load_archive(ROOT / "docs/session-xdr.json.gz", direct.DIGEST)
    wallet = payment.receipt(rows[2])
    offer = dict(x402Version=2, resource=dict(url=order.url), accepts=[order.quote])
    header = shop.request_payment(signer, offer, order, 100, smart_account=wallet)
    payload = json.loads(base64.b64decode(header))
    encoded = payload["payload"]["transaction"]
    tx = TransactionBuilder.from_xdr(encoded, shop.NETWORK)
    op, = tx.transaction.operations
    assert op.host_function.invoke_contract.args == [scval.to_address(wallet), scval.to_address(order.merchant),
                                                      scval.to_int128(order.amount)]
    direct.check_signer(dict(envelopeXdr=encoded, ledger=90), wallet, signer.raw_public_key().hex())
    with pytest.raises(ValueError, match="account signer"):
        direct.check_signer(dict(envelopeXdr=encoded, ledger=90), wallet, bytes(32).hex())
    with pytest.raises(ValueError, match="scope"):
        trial.authorization(dict(envelopeXdr=encoded, ledger=101), wallet)
    with pytest.raises(ValueError, match="smart account"):
        shop.request_payment(signer, offer, order, 100, smart_account=signer.public_key)


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required for WebAuthn verification")
def test_one_buyer_connects_four_contracts_and_two_passkey_approvals():
    rows = payment.load_archive(ROOT / "docs/desk.json.gz", desk.ARCHIVE)
    desk.verify(rows)
    assert int(rows[-1]["createdAt"]) - int(rows[0]["createdAt"]) == 140
    assert int(rows[-1]["createdAt"]) - int(rows[16]["createdAt"]) == 60
    assert rows[-1]["ledger"] == rows[-2]["ledger"] + 1
    assert [payment.xdr.TransactionResult.from_xdr(rows[i]["resultXdr"]).fee_charged.int64
            for i in (16, 18, 19)] == [351373, 1670446, 827831]
    manifest = json.loads((ROOT / "deploy/release.json").read_bytes())
    assert manifest["immune_registry"]["wasm_sha256"] == json.loads(
        (ROOT / "deploy/current-onchain-proof.json").read_bytes())["contracts"]["immune_registry"]["wasm_sha256"]
    assert desk.ARCHIVE in (ROOT / "docs/desk.mjs").read_text("utf8")
    # The retry and registry refusal both pay zero, but they must have distinct causes.
    registry = payment.receipt(rows[3])
    agent, voter, seller = desk.check_setup(rows[0], desk.trial.source(rows[0]))
    voters = (desk.trial.source(rows[0]), voter)
    with pytest.raises(ValueError, match="wrong transaction source"):
        desk.check_cutoff(rows[24:], registry, voters[::-1], payment.receipt(rows[4]), agent, seller)
    with pytest.raises(ValueError):
        desk.check_cutoff([*rows[24:26], rows[23]], registry, voters, payment.receipt(rows[4]), agent, seller)
