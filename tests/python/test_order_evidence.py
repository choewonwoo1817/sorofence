"""Cross-check the public walkthrough, local recovery and independent Stellar shop."""
import hashlib
import json
import re
import runpy
from pathlib import Path

import pytest

from scripts.receipts import cost, orders

ROOT = Path(__file__).resolve().parents[2]
MARKET = runpy.run_path(str(ROOT / "scripts/market-activity.py"))


def test_identifier_cache_and_all_published_amounts():
    doc, records = orders.load("payment-identifier", orders.IDENTIFIER)
    verify = cost.verify
    paid = verify(doc, records, identifier=True)[2]
    assert list(map(sum, paid.values())) == [45_000_000, 30_000_000, 15_000_000]
    html = (ROOT / "docs/index.html").read_text("utf8")
    table = html.split('<section id="comparison">')[1].split("</section>")[0]
    assert f'data-seller="{doc["merchant"]}"' in table
    for arm, amounts in paid.items():
        calls = [r for r in doc["transactions"] if r["arm"] == arm and r["kind"].startswith("spend")]
        for tx, amount in zip(calls, amounts, strict=True):
            value = f"{amount / 10_000_000:g}"
            assert (f'data-vault="{doc["vaults"][arm]}" data-paid="{value}" '
                    f'href="{tx["explorer"]}">{value} XLM</a>') in table
    assert table.count("data-vault=") == 8 and table.count(">Cached<") == 1
    doc["requests"][-1]["cache_hit"] = False
    with pytest.raises(ValueError, match="cache record"):
        verify(doc, records, identifier=True)


def test_replay_checks_the_actual_delivery_and_payment():
    doc, records = orders.load("order-delivery", orders.DELIVERY)
    orders.verify_delivery(doc, records)
    digest = hashlib.sha256((ROOT / "docs/delivered.json").read_bytes()).hexdigest()
    assert digest == doc["delivery"]["original_sha256"]
    js = (ROOT / "docs/order.js").read_text("utf8")
    assert digest in js and all(t["hash"] in js for t in doc["transactions"][-2:])
    doc["delivery"]["body"]["resource"]["content"]["venues"] = []
    with pytest.raises(ValueError, match="delivery mismatch"):
        orders.verify_delivery(doc, records)


def test_official_shop_pinned_testnet_order():
    raw = (ROOT / "deploy/stellar-shop.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == orders.SHOP_DIGEST
    doc = json.loads(raw)
    orders.verify_shop(doc)
    assert doc["transaction"] in (ROOT / "docs/index.html").read_text("utf8")
    for field, wrong in [("network", "stellar:pubnet"), ("amount", "100001"), ("payTo", doc["payer"])]:
        with pytest.raises(ValueError, match="payment terms"):
            orders.verify_shop({**doc, "quote": {**doc["quote"], field: wrong}})


def test_public_activity_counts_distinct_transfers_and_time_boundaries():
    def operation(i, timestamp, sender="A", value="1.0000000"):
        return {"id": i, "created_at": timestamp, "transaction_successful": True, "transaction_hash": str(i),
                "asset_balance_changes": [{"type": "transfer", "from": sender, "to": MARKET["TO"],
                                           "asset_code": "USDC", "asset_issuer": MARKET["ISSUER"], "amount": value}]}
    rows = [operation(1, MARKET["START"]), operation(2, "2026-12-01T00:01:00Z", value="1"),
            operation(3, "2026-12-01T00:02:00Z", sender="B"), operation(4, MARKET["END"])]
    result = MARKET["summarize"](rows[::-1])
    assert result["sender_addresses"] == 2 and result["transfers"] == 3
    assert result["equal_amount_recurrences_seconds"]["60"] == 1
    sample = MARKET["SAVED"].read_text("utf8")
    assert re.findall(r'\bG[A-Z2-7]{55}\b', sample) == [MARKET["TO"], MARKET["ISSUER"]]
    assert json.loads(sample)["transactions"] == 103
