"""Payment, replacement worker, delivery and external-data invariants."""

import base64

import httpx
import pytest
from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

from scripts.receipts import merchant, parcel, parcel_market, public_result, relay, shop
from scripts.receipts import parcel_proof as proof


def test_parcel_roundtrip():
    raw, report = proof.verify(proof.load())
    assert report["direct_stroops"] == report["file_stroops"] == 100
    assert report["setup_stroops"] == 300 and report["backup"] == "tx_bad_seq"
    assert len(raw) == 38661
    assert report["file_hash"] == "b1d76af1b1ced1875859b840166614508ff4b5ed41e228f9f33701597ce953a5"
    counts = parcel_market.verify_report(raw)
    assert counts["debits"] == 291 and counts["recipients"] == 180
    assert counts["micro_usdc"] == 11506812 and counts["same_payee"] == 271
    assert counts["previous_unconfirmed"] == 41
    assert counts["sizes"] == dict(synthetic_roundtrips=6914, bytes=243466429, fits_32=112, largest=25433797)
    with pytest.raises(ValueError, match="Missing payment"):
        parcel_market.verify_report(raw[: raw.rfind(b"\n", 0, -1) + 1])


@pytest.mark.parametrize("change", ["content", "worker", "expiry", "receipt", "rejection", "control", "backup"])
def test_wrong_order_is_not_a_receipt(change):
    rec = proof.load()
    p = rec["packet"]
    if change == "content":
        p["blob"] = "AAAA" + p["blob"][4:]
    elif change == "worker":
        p["quotes"][1] = p["quotes"][0]
    elif change == "expiry":
        p["quotes"][0]["data"]["terms"]["expiry"] += 1
    elif change == "receipt":
        rec["delivery"] = rec["control"]
    elif change == "rejection":
        rec["backup"]["result"] = rec["delivery"]["result_xdr"]
    elif change == "control":
        rec["control"]["fee_charged"] = "999"
    else:
        rec["backup"]["envelope"] = rec["delivery"]["envelope_xdr"]
    with pytest.raises((ValueError, BadSignatureError)):
        proof.verify(rec)


def test_approved_packet_recovers_only_from_network(monkeypatch):
    rec = proof.load()
    monkeypatch.setattr(proof, "load", lambda: pytest.fail("Used the saved receipt"))

    def lookup(path):
        assert path == "/transactions/" + rec["delivery"]["hash"]
        return dict(rec["delivery"], successful=True)

    monkeypatch.setattr(proof.recovery, "read_horizon", lookup)
    assert len(proof.from_packet(rec["packet"])) == 38661


def test_absent_receipts_stop_after_two_reads(monkeypatch):
    packet = proof.load()["packet"]
    calls = []

    def missing(path):
        calls.append(path)
        raise httpx.HTTPStatusError(
            "absent", request=httpx.Request("GET", shop.HORIZON + path), response=httpx.Response(404)
        )

    monkeypatch.setattr(proof.recovery, "read_horizon", missing)
    with pytest.raises(ValueError, match="Reconcile"):
        proof.from_packet(packet)
    assert len(calls) == len(set(calls)) == 2


def test_buyer_rejects_conflicting_signed_sequences():
    seller = Keypair.random()
    terms = dict(parcel.order_terms(proof.load()["packet"]), seller=seller.public_key, topic=merchant.digest(b"test"))
    packet, opening = parcel.offer(seller, b"test", terms)
    parcel.inspect(packet, terms)
    q = packet["quotes"][1]["data"]
    q["terms"]["sequence"] += 1
    packet["quotes"][1] = relay.sign(seller, q)
    with pytest.raises(ValueError, match="Offer mismatch"):
        parcel.inspect(packet, terms)
    blob = base64.b64decode(packet["blob"])
    with pytest.raises(ValueError, match="authenticate"):
        parcel.cipher("decrypt", opening[32:], blob[:12], blob[12:-1] + bytes([blob[-1] ^ 1]))


def test_two_worker_alternatives_have_different_hashes_and_one_sequence():
    packet = proof.load()["packet"]
    a, b = [public_result.build(q, q["data"]["terms"]) for q in packet["quotes"]]
    assert a.transaction.sequence == b.transaction.sequence
    assert a.hash_hex() != b.hash_hex()
    assert a.transaction.source == b.transaction.source
