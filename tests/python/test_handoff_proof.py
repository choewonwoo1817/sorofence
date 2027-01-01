"""Offline checks for the signed handoff trial, independent of its runner."""
import json
from pathlib import Path

import pytest
from stellar_sdk import scval, xdr

from scripts.receipts.handoff_proof import verify
from scripts.receipts.payment import load_archive

DOCS = Path(__file__).resolve().parents[2] / "docs"


@pytest.fixture
def trial():
    doc = json.loads((DOCS / "handoff.json").read_bytes())
    records = load_archive(DOCS / "handoff-xdr.json.gz", doc["archive_sha256"])
    return doc, records


def test_each_fee_is_counted_once_and_separate_from_seller_payment(trial):
    doc, records = trial
    fees = [xdr.TransactionResult.from_xdr(r["resultXdr"]).fee_charged.int64 for r in records]
    costs = verify(doc, records)
    assert costs == doc["costs"]
    assert set(costs) == {"sqlite", "sealed", "grant"}
    for arm, start, sale in (("sqlite", 0, 3), ("sealed", 4, 7), ("grant", 8, 12)):
        assert costs[arm] == {
            "setup_stroops": sum(fees[start:start + 3]),
            "payment_stroops": fees[sale],
            "grant_stroops": fees[11] if arm == "grant" else 0,
            "seller_stroops": 15_000_000,
        }


def test_incomplete_or_mislabeled_trial(trial):
    doc, records = trial
    with pytest.raises(ValueError, match="inventory"):
        verify(doc, records[:-1])
    doc["transactions"][3]["arm"] = "sealed"
    with pytest.raises(ValueError, match="schedule"):
        verify(doc, records)


def test_reused_vault(trial):
    doc, records = trial
    doc["vaults"]["sqlite"] = doc["vaults"]["sealed"]
    with pytest.raises(ValueError, match="fresh vault"):
        verify(doc, records)


def test_alternate_build(trial):
    doc, records = trial
    doc["wasm"] = "0" * 64
    with pytest.raises(ValueError, match="WASM"):
        verify(doc, records)


def test_different_agent(trial):
    doc, records = trial
    doc["agent"], doc["merchant"] = doc["merchant"], doc["agent"]
    with pytest.raises(ValueError, match="register_agent"):
        verify(doc, records)


@pytest.mark.parametrize("field", ["nonce", "expiry"])
def test_grant_must_bind_order(trial, field):
    doc, records = trial
    order = doc["orders"]["grant"]
    if field == "nonce":
        order[field] = f'{int(order[field], 16) ^ 1:032x}'
    else:
        order[field] += 1
    with pytest.raises(ValueError, match="register_capability invocation"):
        verify(doc, records)


def test_another_signed_payment_cannot_replace_this_one(trial):
    doc, records = trial
    records[3]["envelopeXdr"] = records[7]["envelopeXdr"]
    with pytest.raises(ValueError, match="envelope hash"):
        verify(doc, records)


def test_ledger_must_match_vault_audit_event_even_if_both_copies_change(trial):
    doc, records = trial
    doc["transactions"][-1]["ledger"] += 1
    records[-1]["ledger"] += 1
    with pytest.raises(ValueError, match="spend_with_capability events"):
        verify(doc, records)


def test_altered_native_transfer_breaks_result_commitment(trial):
    doc, records = trial
    sale = records[-1]
    meta = xdr.TransactionMeta.from_xdr(sale["resultMetaXdr"])
    meta.v4.operations[0].events[0].body.v0.data = scval.to_int128(15_000_001)
    sale["resultMetaXdr"] = meta.to_xdr()
    with pytest.raises(ValueError, match="Contract events"):
        verify(doc, records)


def test_charged_fee_must_match_net_debit(trial):
    doc, records = trial
    sale = records[3]
    result = xdr.TransactionResult.from_xdr(sale["resultXdr"])
    result.fee_charged.int64 += 1
    sale["resultXdr"] = result.to_xdr()
    with pytest.raises(ValueError, match="charged fee"):
        verify(doc, records)
