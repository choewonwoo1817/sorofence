"""The handoff keeps only the buyer's signed packet and public settlement data."""
import json
import runpy
import sys
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path

import pytest
from stellar_sdk import Keypair

from x402_demo import dispatch
from x402_demo.handoff import Ticket

ROOT = Path(__file__).resolve().parents[2]
VERIFY = runpy.run_path(str(ROOT / "scripts/verify-handoff.py"))
MEASURE = runpy.run_path(str(ROOT / "scripts/measure-handoff.py"))


@pytest.fixture(autouse=True)
def issuer_home(tmp_path, monkeypatch):
    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path))


@pytest.fixture(scope="module")
def example():
    doc, records = VERIFY["load"]()
    return doc, records, VERIFY["verify"](doc, records)


def test_fresh_worker_reopens_report_from_one_immutable_packet(example, monkeypatch):
    doc, _, packages = example
    for arm, package in packages.items():
        def confirmed(ticket, *, read_only):
            assert read_only
            return {"hash": ticket.txid, "seller_stroops": dispatch.PRICE}

        monkeypatch.setattr(Ticket, "settle", confirmed)
        copy = json.loads(json.dumps(package))
        response = dispatch.recover_report(copy, issuer=doc["owner"], order=doc["orders"][arm]["nonce"])
        assert response["sha256"] == doc["attempts"][arm]["report_sha256"]
        assert response["report"]["resource"] == "market-intel"
        assert response["receipt"]["hash"] == next(
            t["hash"] for t in doc["transactions"] if t["arm"] == arm and t["kind"].startswith("spend"))


def test_trust_anchor_and_terms_checked_before_any_rpc(example, monkeypatch):
    doc, _, packages = example
    buyer = Keypair.random()
    order = doc["orders"]["sealed"]["nonce"]
    original = Ticket(**packages["sealed"]["ticket"])
    bundle = dispatch.issue(buyer, original, order)
    assert dispatch.open_order(bundle, issuer=buyer.public_key, order=order) == original
    monkeypatch.setattr(Ticket, "settle", lambda *a, **kw: pytest.fail("Unexpected network call"))
    with pytest.raises(ValueError):
        dispatch.recover_report(bundle, issuer=doc["owner"], order=order)
    with pytest.raises(ValueError):
        dispatch.recover_report(bundle, issuer=buyer.public_key, order="00" * 16)
    with pytest.raises(ValueError):
        dispatch.recover_report({**bundle, "ticket": packages["sqlite"]["ticket"]},
                                issuer=buyer.public_key, order=order)
    monkeypatch.setattr(dispatch, "resource_payload", lambda _: {"version": "changed"})
    with pytest.raises(ValueError):
        dispatch.recover_report(bundle, issuer=buyer.public_key, order=order)


def test_grant_not_portable_to_a_different_order(example):
    doc, _, packages = example
    new = doc["orders"]["sqlite"]["nonce"]
    with pytest.raises(ValueError, match="Grant"):
        dispatch.issue(Keypair.random(), Ticket(**packages["grant"]["ticket"]), new)


def test_only_canonical_purchase_packets_are_accepted(example):
    doc, _, packages = example
    bundle = packages["sealed"]
    signature = bundle["signature"]
    for bad in (None, [], "bad", list(bundle), {**bundle, "ticket": []}, {**bundle, "ticket": {}},
                {**bundle, "signature": None}, {**bundle, "signature": signature.upper()},
                {**bundle, "signature": signature + " "}, {**bundle, "signature": signature[:-2]}):
        with pytest.raises(ValueError):
            dispatch.open_order(bad, issuer=doc["owner"], order=bundle["order"])


def test_truncated_xdr_produces_clean_cli_errors(example, monkeypatch, tmp_path, capsys):
    doc, records, packages = example
    packet = deepcopy(packages["sealed"])
    packet["ticket"]["envelope"] = "AAAAAg=="
    path = tmp_path / "truncated.json"
    path.write_text(json.dumps(packet), encoding="utf8")
    monkeypatch.setattr(sys, "argv", ["agent-order.py", str(path), "--issuer", doc["owner"], "--order", packet["order"]])
    with pytest.raises(SystemExit) as stop:
        runpy.run_path(str(ROOT / "scripts/agent-order.py"), run_name="__main__")
    assert stop.value.code == 2
    assert capsys.readouterr().err.startswith("Order not confirmed")

    broken = deepcopy(records)
    broken[0]["resultXdr"] = "AAAAAg=="
    monkeypatch.setattr(sys, "argv", ["verify-handoff.py"])
    monkeypatch.setitem(VERIFY["main"].__globals__, "load", lambda: (doc, broken))
    with pytest.raises(SystemExit) as stop:
        VERIFY["main"]()
    assert stop.value.code == 2
    assert capsys.readouterr().err.startswith("Handoff verification incomplete")


def test_no_delivery_on_unknown_outcome(example, monkeypatch):
    doc, _, packages = example
    def unknown(*args, **kwargs):
        raise TimeoutError("offline")

    monkeypatch.setattr(Ticket, "settle", unknown)
    with pytest.raises(TimeoutError):
        dispatch.recover_report(packages["grant"], issuer=doc["owner"], order=doc["orders"]["grant"]["nonce"])


def test_shared_control_requires_exact_order_and_envelope(tmp_path):
    import sqlite3
    from contextlib import closing

    database = tmp_path / "control.db"
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE orders(id TEXT PRIMARY KEY, txid TEXT, claimed INTEGER)")
        db.execute("INSERT INTO orders VALUES ('approved', 'signed', 0)")
    claim = MEASURE["claim"]
    assert not claim(database, "approved", "other")
    assert not claim(database, "another", "signed")
    assert claim(database, "approved", "signed")
    assert not claim(database, "approved", "signed")


@pytest.mark.parametrize("field", ["report_sha256", "recovery_sends", "exit_codes", "dispatches"])
def test_local_measurements_are_checked_separately(example, field):
    doc, records, _ = example
    doc = deepcopy(doc)
    doc["attempts"]["sealed"][field] = [] if field == "exit_codes" else 1
    with pytest.raises(ValueError, match="observation"):
        VERIFY["verify"](doc, records)


def test_live_check_includes_failed_transactions_in_interval(example, monkeypatch):
    doc, _, _ = example

    def unexpected(_, path):
        assert "include_failed=true" in path
        return {"_embedded": {"records": [*doc["transactions"], doc["transactions"][-1]]}}

    monkeypatch.setitem(VERIFY["check_histories"].__globals__, "fetch", unexpected)
    with pytest.raises(ValueError, match="history"):
        VERIFY["check_histories"](doc)


@pytest.mark.parametrize("arm", ["sqlite", "sealed", "grant"])
def test_recover_from_disk_after_claim_before_send(example, tmp_path, arm, monkeypatch):
    import sqlite3
    from contextlib import closing

    from x402_demo import handoff

    doc, _, packages = example
    order = doc["orders"][arm]["nonce"]
    issuer = doc["owner"]
    packet = tmp_path / "approved.json"
    packet.write_bytes(json.dumps(packages[arm]).encode())
    original = dispatch.open_order(packages[arm], issuer=issuer, order=order)
    if arm == "sqlite":
        database = tmp_path / "claims.db"
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE orders(id TEXT PRIMARY KEY, txid TEXT, claimed INTEGER)")
            db.execute("INSERT INTO orders VALUES (?,?,0)", (order, original.txid))
        assert MEASURE["claim"](database, order, original.txid)
        database.unlink()  # The claimant never submitted. The replacement cannot read its store.

    sends = []
    receipt = {"hash": original.txid, "seller_stroops": dispatch.PRICE}
    monkeypatch.setattr(handoff.time, "sleep", lambda _: None)
    monkeypatch.setattr(Ticket, "lookup", lambda self, **kw: receipt if sends else None)
    monkeypatch.setattr(Ticket, "send", lambda self, **kw: sends.append(self.envelope))
    first = dispatch.recover_report(json.loads(packet.read_bytes()), issuer=issuer, order=order, read_only=False)
    second = MEASURE["reopen"](packet, issuer, order)
    assert first == second and second["receipt"] == receipt
    assert sends == [original.envelope]


def test_issue_once_even_when_two_payment_packets_race(example, monkeypatch):
    _, _, packets = example
    issuer = Keypair.random()
    order = packets["sealed"]["order"]
    tickets = [Ticket(**packets[k]["ticket"]) for k in ("sealed", "sqlite")]
    signs = []
    sign = issuer.sign
    monkeypatch.setattr(issuer, "sign", lambda msg: signs.append(msg) or sign(msg))

    def try_issue(index):
        try:
            return dispatch.issue(issuer, tickets[index % 2], order)
        except ValueError as exc:
            assert "already approved" in str(exc)
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        attempts = list(pool.map(try_issue, range(16)))
    assert len(signs) == 1
    winner = dispatch.recall(issuer=issuer.public_key, order=order)
    assert attempts.count(None) == attempts.count(winner) == 8
    original = dispatch.open_order(winner, issuer=issuer.public_key, order=order)
    assert dispatch.issue(issuer, original, order) == winner
    with pytest.raises(ValueError, match="another order"):
        dispatch.issue(issuer, original, "ac" * 16)
    assert len(signs) == 1


def test_unavailable_issuer_store_never_signs(example, tmp_path, monkeypatch):
    _, _, packets = example
    issuer = Keypair.random()
    monkeypatch.setattr(issuer, "sign", lambda msg: pytest.fail("unexpected signature"))
    monkeypatch.setenv("SOROFENCE_CHECKOUT_HOME", str(tmp_path / "absent"))
    with pytest.raises(ValueError, match="unavailable"):
        dispatch.issue(issuer, Ticket(**packets["sealed"]["ticket"]), packets["sealed"]["order"])
