"""Failure tests use temporary state, archived Testnet responses and no network."""
import base64
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import httpx
import pytest
from stellar_sdk import Account, Address, Keypair, TransactionEnvelope, scval, xdr

from scripts.receipts import checkout, recovery, runner, shop


@pytest.fixture()
def order():
    return shop.approved_orders()["mooring"]


@pytest.fixture()
def journal(tmp_path, monkeypatch, order):
    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path))
    return recovery.Journal(order)


def test_two_workers_and_different_folders_have_one_winner(journal, order, monkeypatch, tmp_path):
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: recovery.Journal(order).claim(), range(16)))
    assert results.count(True) == 1
    monkeypatch.chdir(tmp_path.parent)
    assert not recovery.Journal(order).claim()
    with pytest.raises(ValueError, match="changed"):
        recovery.Journal(replace(order, amount=1)).claim()


def test_private_copy_survives_process_exit_and_detects_damage(journal, order):
    assert journal.claim()
    journal.save_reply(b"purchased data")
    reopened = recovery.Journal(order)
    assert reopened.response() == b"purchased data"
    with pytest.raises(FileExistsError):
        reopened.save_reply(b"other")
    reopened.path.joinpath("response").write_bytes(b"truncated")
    with pytest.raises(ValueError, match="digest"):
        reopened.response()


def test_refund_is_locked_until_after_authorization(order):
    relay, owner = Keypair.random(), Keypair.random()
    tx = recovery.return_funds(Account(relay.public_key, 34), relay, owner.public_key, order, 500)
    env = TransactionEnvelope.from_xdr(tx, shop.NETWORK)
    assert env.transaction.preconditions.ledger_bounds.min_ledger == 501
    assert env.transaction.source.account_id == relay.public_key
    op, = env.transaction.operations
    assert op.destination.account_id == owner.public_key
    assert op.asset == shop.USDC and str(op.amount) == "0.001"
    relay.verify(env.hash(), env.signatures[0].signature)


@pytest.fixture()
def archived(journal):
    doc, records = checkout.seller_trials()["mooring"]
    assert journal.claim()
    journal.save("bridge", {"payer": doc["payer"], "owner": doc["owner"]})
    journal.save("manifest", doc)
    for i, row in enumerate(records):
        journal.save(f"xdr-{i}", row)
    return doc["shop"]


def test_missing_shared_root_has_no_local_fallback(tmp_path, monkeypatch, order):
    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="unavailable"):
        recovery.Journal(order)


def test_lost_http_response_recovers_payment_without_fabricating_delivery(
        archived, journal, order, monkeypatch, tmp_path):
    calls = []
    txid = archived["transaction"]

    def timeout(*args, **kwargs):
        calls.append("merchant")
        raise httpx.ReadTimeout("lost reply")

    def horizon(path):
        if path.startswith("/accounts/"):
            change = dict(type="transfer", asset_code="USDC", asset_issuer=shop.USDC.issuer,
                          amount="0.0010000", to=order.merchant, **{"from": archived["payer"]})
            op = dict(transaction_successful=True, transaction_hash=txid, asset_balance_changes=[change])
            return {"_embedded": {"records": [op]}}
        assert path == "/transactions/" + txid
        return dict(archived, successful=True, hash=txid)

    monkeypatch.setattr(httpx, "get", timeout)
    with pytest.raises(httpx.ReadTimeout):
        recovery.dispatch(journal, "example")
    with pytest.raises(FileExistsError):
        recovery.dispatch(journal, "example")
    monkeypatch.setattr(recovery, "read_horizon", horizon)
    assert runner.run(order, tmp_path / "other", buy=True) is None
    assert journal.read("paid")["transaction"] == txid
    assert not journal.has("response") and not (tmp_path / "other").exists()
    assert calls == ["merchant"]


def test_interrupt_after_reply_before_horizon_reopens_without_authorization(
        archived, journal, order, monkeypatch, tmp_path):
    body = b"simulated local delivery for an archived transfer"
    txid = archived["transaction"]
    header = base64.b64encode(json.dumps(dict(success=True, network="stellar:testnet", transaction=txid)).encode())
    monkeypatch.setattr(httpx, "get", lambda *a, **kw: httpx.Response(
        200, content=body, headers={"payment-response": header}))
    recovery.dispatch(journal, "example")
    monkeypatch.setattr(httpx, "get", lambda *a, **kw: pytest.fail("merchant retry"))
    monkeypatch.setattr(recovery, "read_horizon", lambda path: (_ for _ in ()).throw(httpx.ConnectError("offline")))
    with pytest.raises(httpx.ConnectError):
        runner.run(order, tmp_path / "export")
    assert journal.response() == body

    def horizon(path):
        if path.startswith("/accounts/"):
            return {"_embedded": {"records": []}}
        return dict(archived, successful=True, hash=txid)

    monkeypatch.setattr(recovery, "read_horizon", horizon)
    result = runner.run(order, tmp_path / "export", buy=True)
    assert result["body_sha256"] == hashlib.sha256(body).hexdigest()
    monkeypatch.setattr(recovery, "read_horizon", lambda path: pytest.fail("paid order needs no network"))
    assert runner.run(order, tmp_path / "export") == result
    assert runner.run(order, tmp_path / "copy") == result
    assert not (tmp_path / "copy/response").exists()


def test_invalid_receipt_cannot_overwrite_or_attribute_payment(archived, journal, order, monkeypatch):
    journal.save("reported", archived["transaction"])
    journal.save_reply(b"delivered")
    monkeypatch.setattr(recovery, "read_horizon", lambda path: (
        {"_embedded": {"records": []}} if path.startswith("/accounts/") else
        dict(archived, successful=True, hash="a" * 64)))
    with pytest.raises(ValueError, match="Horizon mismatch"):
        recovery.reconcile(journal)
    assert journal.response() == b"delivered" and not journal.has("paid")


def test_return_only_after_expiry_and_exact_unspent_balance(journal, order, monkeypatch):
    relay, owner = Keypair.random(), Keypair.random()
    xdr = recovery.return_funds(Account(relay.public_key, 34), relay, owner.public_key, order, 500)
    assert journal.claim()
    bridge = {"owner": owner.public_key, "payer": relay.public_key, "expiry": 500, "return_xdr": xdr}
    journal.save("bridge", bridge)
    journal.save("tx-5", "release")
    submitted = []
    ledger = 500
    balance = "0"

    def horizon(path):
        if "/operations" in path:
            return {"_embedded": {"records": [{"transaction_hash": "release", "transaction_successful": True,
                                               "asset_balance_changes": None}]}}
        if path == "/":
            return {"network_passphrase": shop.NETWORK, "history_latest_ledger": ledger}
        return {"balances": [dict(asset_code="USDC", asset_issuer=shop.USDC.issuer, balance=balance)]}

    def submit(self, envelope):
        submitted.append(envelope.hash_hex())
        return {"successful": True, "hash": envelope.hash_hex()}

    monkeypatch.setattr(recovery, "read_horizon", horizon)
    monkeypatch.setattr(recovery.Server, "submit_transaction", submit)
    assert recovery.reconcile(journal).startswith("UNRESOLVED")
    with pytest.raises(ValueError, match="still be valid"):
        recovery.reconcile(journal, return_unspent=True)
    ledger = 501
    with pytest.raises(ValueError, match="unspent balance"):
        recovery.reconcile(journal, return_unspent=True)
    assert not submitted
    balance = "0.001"
    assert recovery.reconcile(journal, return_unspent=True) == "RETURNED " + submitted[0]
    with pytest.raises(ValueError, match="return terms"):
        recovery.checked_return(dict(bridge, owner=Keypair.random().public_key), order)


def test_read_retries_are_bounded(monkeypatch):
    calls = []

    def unavailable(url, **kwargs):
        calls.append(url)
        return httpx.Response(503, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", unavailable)
    monkeypatch.setattr(recovery.time, "sleep", lambda _: None)
    with pytest.raises(httpx.HTTPStatusError):
        recovery.read_horizon("/")
    assert calls == [shop.HORIZON + "/"] * 4

def test_stopped_before_grant_never_creates_a_second_vault(journal, order, tmp_path, monkeypatch):
    assert journal.claim()
    journal.save("tx-1", "deposit")
    monkeypatch.setattr(runner, "purchase", lambda *a: pytest.fail("must not restart"))
    assert "deposit" in recovery.reconcile(journal)
    assert runner.run(order, tmp_path / "elsewhere", buy=True) is None


def test_cannot_start_when_journal_write_fails(journal, monkeypatch):
    def full_disk(*args):
        raise OSError("disk full")
    monkeypatch.setattr(recovery.os, "link", full_disk)
    monkeypatch.setattr(httpx, "get", lambda *a, **kw: pytest.fail("network after write error"))
    with pytest.raises(OSError, match="disk full"):
        journal.claim()
    assert not journal.has("approval")


def test_interrupted_file_write_is_not_delivery(journal, monkeypatch):
    assert journal.claim()
    real = recovery.write_once

    def interrupted(path, data):
        if path.name == "response":
            raise InterruptedError()
        real(path, data)

    monkeypatch.setattr(recovery, "write_once", interrupted)
    with pytest.raises(InterruptedError):
        journal.save_reply(b"partial")
    assert not journal.has("response")


def test_lost_dispatch_marker_cannot_send_on_disk_failure(journal, monkeypatch):
    assert journal.claim()

    def fail_write(*args):
        raise OSError("storage unavailable")

    monkeypatch.setattr(journal, "save", fail_write)
    monkeypatch.setattr(httpx, "get", lambda *a, **kw: pytest.fail("sent before durable marker"))
    with pytest.raises(OSError):
        recovery.dispatch(journal, "example")


def test_resume_rejects_unrelated_payer(journal, archived, monkeypatch):
    journal.save("setup", {"payer": "other", "owner": "other"})
    monkeypatch.setattr(httpx, "get", lambda *a, **kw: pytest.fail("unexpected query"))
    with pytest.raises(ValueError, match="setup identities"):
        recovery.reconcile(journal)


def test_crash_at_dispatch_boundary_never_reauthorizes(archived, journal, monkeypatch):
    def crash(*args, **kwargs):
        raise SystemExit(33)

    monkeypatch.setattr(httpx, "get", crash)
    with pytest.raises(SystemExit):
        recovery.dispatch(journal, "example")
    assert journal.has("dispatched") and not journal.has("response")
    with pytest.raises(FileExistsError):
        recovery.dispatch(journal, "example")


def test_real_testnet_interruptions_are_separate_from_four_seller_totals():
    from scripts.receipts import field
    sale, returned = field.verify_interruptions()
    assert sale != returned
    assert sale not in {doc["shop"]["transaction"] for doc, _ in checkout.seller_trials().values()}


def test_vault_return_is_limited_to_original_deposit(order):
    owner = Keypair.random()
    contract = Address.from_raw_contract(bytes(32)).address
    approval = recovery.vault_return(owner, contract, order.amount, 12345)
    recovery.checked_vault_return(approval, contract, owner.public_key, order.amount)
    for wrong_owner, amount in [(Keypair.random().public_key, order.amount), (owner.public_key, 1)]:
        with pytest.raises(ValueError, match="return"):
            recovery.checked_vault_return(approval, contract, wrong_owner, amount)


def test_cancel_and_release_cannot_both_reserve(journal):
    assert journal.claim()
    with ThreadPoolExecutor(max_workers=2) as pool:
        routes = list(pool.map(journal.route, ("withdraw", "release")))
    assert routes[0] == routes[1] == journal.read("route")


@pytest.fixture()
def stopped_deposit(journal, order, monkeypatch):
    assert journal.claim()
    owner = Keypair.random()
    vault = Address.from_raw_contract(bytes(32)).address
    journal.save("setup", {"owner": owner.public_key})
    journal.save("vault", {"vault": vault, "owner": owner.public_key, "intent": order.commitment()})
    journal.save("withdrawal", recovery.vault_return(owner, vault, order.amount, 200))
    journal.save("tx-1", "a" * 64)
    move = {"type": "transfer", "from": owner.public_key, "to": vault, "asset_code": "USDC",
            "asset_issuer": shop.USDC.issuer, "amount": "0.0010000"}
    op = {"transaction_hash": "a" * 64, "transaction_successful": True, "asset_balance_changes": [move]}
    monkeypatch.setattr(recovery, "read_horizon", lambda path: {"_embedded": {"records": [op]}})
    return op


def test_resume_before_release_is_read_only(journal, stopped_deposit, monkeypatch):
    monkeypatch.setattr(recovery, "_Chain", lambda: pytest.fail("must not sign or send"))
    assert recovery.reconcile(journal).startswith("DEPOSITED ")
    assert not journal.has("route")
    journal.route("withdraw")
    journal.save("withdraw-tx", "b" * 64)
    stopped_deposit["transaction_hash"] = "b" * 64
    with pytest.raises(ValueError, match="Unconfirmed"):
        recovery.reconcile(journal)
    move, = stopped_deposit["asset_balance_changes"]
    move["to"], move["from"] = move["from"], move["to"]
    for explicit in (True, False):
        assert recovery.reconcile(journal, return_unspent=explicit) == "VAULT RETURNED " + "b" * 64


@pytest.mark.parametrize("field,value", [("amount", "0.002"), ("asset_issuer", "different"), ("to", "different")])
def test_reject_other_successful_transfers(journal, stopped_deposit, field, value):
    stopped_deposit["asset_balance_changes"][0][field] = value
    with pytest.raises(ValueError, match="Unconfirmed"):
        recovery.reconcile(journal, return_unspent=True)
    assert not journal.has("route")


def test_expired_vault_return_does_not_fund_or_lock(journal, stopped_deposit, monkeypatch):
    from types import SimpleNamespace
    rpc = SimpleNamespace(latest_ledger=lambda: {"sequence": 201})
    monkeypatch.setattr(recovery, "_Chain", lambda: SimpleNamespace(rpc=rpc))
    monkeypatch.setattr(recovery, "_fund_with_friendbot", lambda key: pytest.fail("unexpected sponsor"))
    with pytest.raises(ValueError, match="expired"):
        recovery.reconcile(journal, return_unspent=True)
    assert not journal.has("route")


def test_five_workers_then_restart_during_quote_outage(order, journal, tmp_path, monkeypatch):
    """The next worker must see the original claim before fetching another quote."""
    from threading import Barrier

    barrier = Barrier(5, timeout=15)
    attempts = []

    def reserve(_):
        local = recovery.Journal(order)
        barrier.wait()
        return local.claim()

    def dropped(*args, **kwargs):
        attempts.append("dispatch")
        raise httpx.ReadTimeout("response lost")

    monkeypatch.setattr(httpx, "get", dropped)
    with ThreadPoolExecutor(max_workers=5) as pool:
        assert sum(pool.map(reserve, range(5))) == 1
    doc, _ = checkout.seller_trials()["mooring"]
    saved = doc["shop"]
    journal.save("bridge", {"owner": doc["owner"], "payer": doc["payer"]})
    with pytest.raises(httpx.ReadTimeout):
        recovery.dispatch(journal, "simulated")
    monkeypatch.setattr(runner, "quote", lambda *_: pytest.fail("fetched another quote"))
    monkeypatch.setattr(recovery, "read_horizon", lambda _: (_ for _ in ()).throw(httpx.ConnectError("offline")))
    with pytest.raises(httpx.ConnectError):
        runner.run(order, tmp_path / "export", buy=True)
    assert not journal.has("paid") and not journal.has("response")
    change = dict(type="transfer", asset_code="USDC", asset_issuer=shop.USDC.issuer,
                  amount="0.0010000", to=order.merchant, **{"from": doc["payer"]})
    op = dict(transaction_successful=True, transaction_hash=saved["transaction"], asset_balance_changes=[change])
    monkeypatch.setattr(recovery, "read_horizon", lambda path: (
        {"_embedded": {"records": [op]}} if path.startswith("/accounts/") else
        dict(saved, successful=True, hash=saved["transaction"])))
    assert runner.run(order, tmp_path / "export", buy=True) is None
    assert journal.read("paid")["transaction"] == saved["transaction"]
    assert attempts == ["dispatch"] and not (tmp_path / "export").exists()


@pytest.mark.parametrize("change", ["missing", "signature", "expiry", "nonce"])
def test_invalid_owner_approval_never_reserves_withdrawal(change, journal, stopped_deposit, monkeypatch):
    entry = xdr.SorobanAuthorizationEntry.from_xdr(journal.read("withdrawal"))
    creds = entry.credentials.address_v2
    if change == "missing":
        creds.signature = scval.to_void()
    elif change == "signature":
        signer, = scval.from_vec(creds.signature)
        values = scval.from_map(signer)
        field = scval.to_symbol("signature")
        raw = scval.from_bytes(values[field])
        values[field] = scval.to_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        creds.signature = scval.to_vec([scval.to_map(values)])
    elif change == "expiry":
        creds.signature_expiration_ledger.uint32 += 1
    else:
        creds.nonce.int64 ^= 1
    (journal.path / "withdrawal").write_text(json.dumps(entry.to_xdr()))
    monkeypatch.setattr(recovery, "_Chain", lambda: pytest.fail("unexpected network access"))
    with pytest.raises(ValueError, match="signature"):
        recovery.reconcile(journal, return_unspent=True)
    assert not journal.has("route")


def test_native_change_not_a_usdc_payment(stopped_deposit, journal):
    change, = stopped_deposit["asset_balance_changes"]
    del change["asset_code"], change["asset_issuer"]
    change["asset_type"] = "native"
    with pytest.raises(ValueError, match="Unconfirmed"):
        recovery.reconcile(journal)


def test_validate_payer_checksum_before_horizon(journal, monkeypatch):
    assert journal.claim()
    journal.save("bridge", {"payer": "G" + "A" * 55})
    monkeypatch.setattr(recovery, "read_horizon", lambda _: pytest.fail("unexpected history request"))
    with pytest.raises(ValueError, match="Invalid payer"):
        recovery.reconcile(journal)


def test_return_must_have_ledger_bounds(order):
    relay, owner = Keypair.random(), Keypair.random().public_key
    encoded = recovery.return_funds(Account(relay.public_key, 34), relay, owner, order, 500)
    tx = TransactionEnvelope.from_xdr(encoded, shop.NETWORK)
    tx.transaction.preconditions.ledger_bounds = None
    with pytest.raises(ValueError, match="return terms"):
        recovery.checked_return(dict(payer=relay.public_key, owner=owner, expiry=500, return_xdr=tx.to_xdr()), order)
