"""Keep the public replay, on-chain decisions and pricing model tied to the recordings."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def module(name):
    spec = importlib.util.spec_from_file_location(f"pair_{name}", HERE / f"{name}.py")
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


trial = module("verify")
market = module("market")


@pytest.fixture()
def packet():
    return trial.p.load_archive(HERE / "proof.json.gz", trial.ARCHIVE)


def test_signed_trial_and_public_numbers(packet):
    assert trial.verify(packet) == {
        "worker_ledgers": [6554093, 6554093], "worker_keys": 2, "decision_codes": [13, 12, 0],
        "paid_by": "backup", "seller_stroops": 15000000, "grant_and_race_fees": 248059,
        "other_item_fee": 10129, "setup_excluding_funding": 9681940,
    }
    assert module("run").PAIR_HASH == trial.PAIR
    public = HERE.parents[1] / "docs"
    browser = (public / "pair.js").read_text(encoding="utf8")
    html = (public / "pair.html").read_text(encoding="utf8")
    for key in packet["run"]["workers"]:
        assert key in html
    assert f'{packet["run"]["expiry"]:,}' in html
    for (name, digest), rec in zip(packet["run"]["transactions"], packet["records"], strict=True):
        raw = base64.b64decode(rec["envelopeXdr"]) + base64.b64decode(rec["resultXdr"])
        pin = [name, rec["ledger"], digest, hashlib.sha256(raw).hexdigest()]
        assert json.dumps(pin, separators=(",", ":")) in browser


def test_one_worker_is_not_two(packet):
    packet["run"]["workers"][0] = packet["run"]["workers"][1]
    with pytest.raises(ValueError, match="distinct"):
        trial.verify(packet)


def test_unrelated_receipt_is_not_a_race(packet):
    packet["records"][-1]["ledger"] += 1
    with pytest.raises(ValueError, match="same-ledger"):
        trial.verify(packet)


def test_changed_order(packet):
    packet["run"]["nonce"] = "01" * 16
    with pytest.raises(ValueError, match="signed terms"):
        trial.verify(packet)


def test_paid_and_declined_are_distinct(packet):
    packet["records"][-2]["resultMetaXdr"] = packet["records"][-1]["resultMetaXdr"]
    with pytest.raises(ValueError):
        trial.verify(packet)


def test_market_sample():
    study = market.load_archive(HERE / "same-price.json.gz", market.STUDY_SHA)
    assert market.verify(study) == {
        "delivered_base_rows": 6914, "pair_candidates": 100, "unique_receipts": 196,
        "recipient_matched_pairs": 84, "recipients": 50, "distinct_debits_in_matched_pairs": 168,
        "local_replays_passed": 84,
    }


def test_pair_window_and_group():
    first = ["2026-11-01T01:00:00Z", "seller", "host", "GET", 10, "path1", "tx1"]
    second = ["2026-11-01T01:01:00Z", "seller", "host", "GET", 10, "path2", "tx2"]
    assert market.compare([second, first]) == [(first, second)]
    for i, different in enumerate(["2026-11-01T01:01:01Z", "other", "site", "POST", 11, "path1"]):
        changed = second.copy()
        changed[i] = different
        assert not market.compare([first, changed])
    with pytest.raises(ValueError, match="Repeated"):
        market.compare([first, first])
