"""The separately deployed x402 capability proof must be verifiable without RPC."""

import json

import pytest
from stellar_sdk import xdr

from scripts.receipts import payment


@pytest.fixture
def proof():
    return json.loads(payment.PROOF.read_bytes()), payment.load_archive()


def test_payment_and_replay_record(proof):
    payment.verify(*proof)


@pytest.mark.parametrize("section,key,value", [
    ("requirement", "amount", "1"),
    ("receipt", "cap_id", "ff" * 32),
    ("receipt", "intent_hash", "00" * 32),
    ("receipt", "consumed_ledger", 1),
    ("resource", "id", "unrelated"),
])
def test_payment_must_match_grant_and_quote(proof, section, key, value):
    doc, records = proof
    doc[section][key] = value
    with pytest.raises(ValueError):
        payment.verify(doc, records)


def test_missing_transfer_is_not_a_payment(proof):
    doc, records = proof
    meta = xdr.TransactionMeta.from_xdr(records[-1]["resultMetaXdr"])
    meta.v4.operations[0].events.pop(0)
    records[-1]["resultMetaXdr"] = meta.to_xdr()
    with pytest.raises(ValueError, match="native XLM"):
        payment.verify(doc, records)


def test_replay_claim_requires_both_recorded_responses(proof):
    doc, records = proof
    doc["http"][-1]["code"] = "settled"
    with pytest.raises(ValueError, match="HTTP"):
        payment.verify(doc, records)


def test_rpc_ignores_diagnostics_and_order_but_checks_all_changes(proof):
    _, records = proof
    saved = records[-1]
    meta = xdr.TransactionMeta.from_xdr(saved["resultMetaXdr"])
    meta.v4.diagnostic_events.clear()
    changes = meta.v4.operations[0].changes.ledger_entry_changes
    changes.reverse()
    payment.compare_rpc(saved, {**saved, "resultMetaXdr": meta.to_xdr()})
    changes.pop()
    with pytest.raises(ValueError, match="changes"):
        payment.compare_rpc(saved, {**saved, "resultMetaXdr": meta.to_xdr()})


def test_rpc_must_return_transaction(proof):
    _, records = proof
    with pytest.raises(ValueError, match="unavailable"):
        payment.compare_rpc(records[-1], {"status": "NOT_FOUND"})
