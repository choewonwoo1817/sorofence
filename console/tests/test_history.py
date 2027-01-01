import gzip
import json
from pathlib import Path

import pytest

from console import history, verification

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "docs/testnet-history.json.gz"


def test_archive_roundtrip_and_corruption(tmp_path, monkeypatch):
    records = verification._live_records(ROOT)
    monkeypatch.setattr(history, "fetch", lambda *_: pytest.fail("unexpected live request"))
    summary = history.verify_history(records, ARCHIVE)
    assert "137 saved" in summary and "37/37" in summary
    broken = tmp_path / "broken.gz"
    broken.write_bytes(ARCHIVE.read_bytes()[:-1])
    with pytest.raises(ValueError, match="checksum"):
        history.verify_history(records, broken)


@pytest.mark.parametrize("field", ["hash", "ledger", "successful", "envelope_xdr", "result_xdr"])
def test_history_checks_outcomes_and_xdr(field):
    rows = json.loads(gzip.decompress(ARCHIVE.read_bytes()))["transactions"]
    failed = next(row for row in rows if not row["successful"])
    success = next(row for row in rows if row["successful"] and row["ledger"] != failed["ledger"])
    expected = {"status": "FAILED", "ledger": failed["ledger"], "hash": failed["hash"]}
    with pytest.raises(ValueError):
        history.check_transaction({**failed, field: success[field]}, expected)


def test_wrong_horizon_network_fails_without_falling_back_to_archive(monkeypatch):
    monkeypatch.setattr(history, "fetch", lambda *_: {"network_passphrase": "not Testnet"})
    result = verification.verify(ROOT, horizon=True)
    assert not result["ok"]
    assert result["checks"][-1]["id"] == "live_horizon"
    assert "Testnet" in result["checks"][-1]["detail"]


@pytest.mark.parametrize("seq,field,value", [
    (6, "spent_today", "15000001"),
    (6, "amount", "14000000"),
    (8, "reason", "VaultPaused"),
    (8, "day", 20810),
])
def test_result_commitment_binds_spend_details(seq, field, value):
    doc = json.loads((ROOT / "deploy/rehearsal-evidence.json").read_bytes())
    tx = doc["transactions"][seq - 1]
    rows = json.loads(gzip.decompress(ARCHIVE.read_bytes()))["transactions"]
    row = next(r for r in rows if r["hash"] == tx["hash"])
    assert history.verify_spend(row, doc, tx)["data"]["amount"] == int(tx["amount"])
    with pytest.raises(ValueError, match="Stellar result|invocation"):
        history.verify_spend(row, doc, {**tx, field: value})


def test_owner_audit_event_must_belong_to_this_transaction():
    doc = json.loads((ROOT / "deploy/testnet-evidence.json").read_bytes())
    audit = json.loads((ROOT / "deploy/owner-audit-events.json").read_bytes())
    first, second, *_ = [t for t in doc["transactions"] if t["kind"] == "spend"]
    audit[first["hash"]] = audit[second["hash"]]
    rows = json.loads(gzip.decompress(ARCHIVE.read_bytes()))["transactions"]
    row = next(r for r in rows if r["hash"] == first["hash"])
    with pytest.raises(ValueError, match="Stellar result"):
        history.verify_spend(row, doc, first, audit)


def test_capability_spend_uses_confirmed_horizon_result_after_expiry(monkeypatch):
    saved = json.loads(gzip.decompress((ROOT / "docs/x402-capability-xdr.json.gz").read_bytes()))[-1]
    row = {"hash": saved["txHash"], "ledger": saved["ledger"], "successful": True,
           "envelope_xdr": saved["envelopeXdr"], "result_xdr": saved["resultXdr"]}
    monkeypatch.setattr(history, "fetch", lambda _, path: (
        {"network_passphrase": history.Network.TESTNET_NETWORK_PASSPHRASE} if path == "/" else row
    ))
    proof = history.horizon_receipt(row["hash"], row["ledger"])
    assert [e["data"]["amount"] for e in proof["events"] if e["name"] == "SpendApproved"] == [15_000_000]


def test_sponsored_spend_binds_inner_result_to_the_original_call():
    from stellar_sdk import Keypair, Network, TransactionBuilder, xdr

    doc = json.loads((ROOT / "deploy/rehearsal-evidence.json").read_bytes())
    tx = next(t for t in doc["transactions"] if t["kind"] == "spend")
    row = next(r for r in json.loads(gzip.decompress(ARCHIVE.read_bytes()))["transactions"] if r["hash"] == tx["hash"])
    network = Network.TESTNET_NETWORK_PASSPHRASE
    inner = TransactionBuilder.from_xdr(row["envelope_xdr"], network)
    sponsor = Keypair.random()
    outer = TransactionBuilder.build_fee_bump_transaction(sponsor.public_key, 10000000, inner, network)
    outer.sign(sponsor)
    regular = row.copy()
    row.update(envelope_xdr=outer.to_xdr(), hash=outer.hash_hex())
    tx["hash"] = row["hash"]
    with pytest.raises(ValueError, match="Expected fee bump"):
        history.check_transaction(row, tx)
    result = xdr.TransactionResult.from_xdr(row["result_xdr"])
    pair = xdr.InnerTransactionResultPair(xdr.Hash(inner.hash()), xdr.InnerTransactionResult(
        result.fee_charged, xdr.InnerTransactionResultResult(result.result.code, result.result.results),
        xdr.InnerTransactionResultExt(0)))
    result.result = xdr.TransactionResultResult(xdr.TransactionResultCode.txFEE_BUMP_INNER_SUCCESS, pair)
    row["result_xdr"] = result.to_xdr()
    assert history.verify_spend(row, doc, tx)["data"]["amount"] == int(tx["amount"])
    history.check_transaction(row, tx)
    with pytest.raises(ValueError, match="inner transaction"):
        history.check_transaction(dict(regular, result_xdr=row["result_xdr"]), dict(tx, hash=regular["hash"]))
    pair.transaction_hash = xdr.Hash(bytes(32))
    with pytest.raises(ValueError, match="inner transaction"):
        history.check_transaction(dict(row, result_xdr=result.to_xdr()), tx)
    with pytest.raises(ValueError, match="inner transaction"):
        history.verify_spend(dict(row, result_xdr=result.to_xdr()), doc, tx)
