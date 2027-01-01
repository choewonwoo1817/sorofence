"""Check the signed comparison, the controls and the price grouping offline."""
import json
import runpy
from pathlib import Path

import pytest

from scripts.receipts import cost, payment

ROOT = Path(__file__).resolve().parents[2]
PRICES = runpy.run_path(str(ROOT / "scripts/catalog-prices.py"))


def test_matched_fees_and_testnet_payouts():
    doc, records = cost.load()
    costs, rents, paid = cost.verify(doc, records)
    assert [sum(costs[a, i] for i in (1, 2, 3)) for a in cost.ARMS] == [77684, 6688126, 466791]
    assert [sum(rents[a, i] for i in (1, 2, 3)) for a in cost.ARMS] == [36495, 6615623, 394289]
    assert paid["control"] == paid["optimized"] == [15_000_000] * 3 + [0, 15_000_000, 0]
    assert paid["basic"] == [15_000_000] * 6


def test_demo_links_and_amounts_match_the_signed_orders():
    doc, records = cost.load()
    costs, _, paid = cost.verify(doc, records)
    page = (ROOT / "docs/index.html").read_text(encoding="utf-8")
    table = page.split('<section id="fees">')[1].split("</section>")[0]
    rows = table.split("<tbody>")[1].split("</tbody>")[0].strip().splitlines()
    assert len(rows) == 3
    totals = {a: sum(costs[a, i] for i in (1, 2, 3)) for a in cost.ARMS}
    for arm, total in totals.items():
        assert f"{total / 10_000_000:.7f} XLM" in table
        if arm == "control":
            continue
        attempts = [tx for tx in doc["transactions"] if tx["arm"] == arm and tx["trial"] == 4
                    and tx["kind"].startswith("spend")]
        for row, tx, amount in zip(rows, attempts, paid[arm][-3:], strict=True):
            assert f'href="{tx["explorer"]}">{amount / 10_000_000:g} XLM</a>' in row
    assert f'{1 - totals["optimized"] / totals["control"]:.2%}' in table


def test_compare_requires_same_intents_and_complete_trials():
    doc, records = cost.load()
    with pytest.raises(ValueError, match="inventory"):
        cost.verify(doc, records[:-1])
    doc["orders"][0]["nonce"] = "another-order"
    with pytest.raises(ValueError, match="parameters"):
        cost.verify(doc, records)


def test_both_http_receipts_use_their_own_build():
    a = json.loads(payment.PROOF.read_bytes())
    b = json.loads((ROOT / "deploy/purchase-http.json").read_bytes())
    assert a["contract_id"] != b["contract_id"]
    payment.verify(a, payment.load_archive())
    records = payment.load_archive(payment.OPTIMIZED_ARCHIVE, payment.OPTIMIZED_HASH)
    payment.verify(b, records, optimized=True)
    with pytest.raises(ValueError, match="WASM"):
        payment.verify(b, records)


def test_catalog_groups_decimal_prices_and_excludes_other_networks():
    rails = {"sets": {"r": {"x402": "x"}, "s": {"x402": "y"}},
             "networks": {"x": [{"network": "stellar:pubnet", "asset": "USDC"}], "y": []}}

    def operation(amount, group="r", mode="fixed"):
        return {"x-payment-info": {"rails": group, "price": {"currency": "USD", "mode": mode, "amount": amount}}}

    paths = {"/a": {"post": operation("0.010"), "get": operation("0.01")},
             "/b": {"get": operation("0.1", "s"), "post": operation(None, mode="dynamic")}}
    data = PRICES["aggregate"](json.dumps({"paths": paths, "x-payment-rails": rails}).encode())
    assert data["fixed_usd"] == {"0.01": 2}
    assert data["dynamic"] == 1
    assert PRICES["summarize"](data)["above_one_cent"] == 0
    paths["/v1/ipo-report"] = {"post": operation("0.050")}
    paths["/api/seller-dossier"] = {"post": operation("0.05")}
    paths["/unique"] = {"get": operation("0.1")}
    sample = PRICES["aggregate"](json.dumps({"paths": paths, "x-payment-rails": rails}).encode())
    assert sample["examples_usd"] == {"POST /v1/ipo-report": "0.05", "POST /api/seller-dossier": "0.05"}
    assert PRICES["summarize"](sample)["above_one_cent"] == 3
    assert PRICES["summarize"](sample)["above_one_cent_shared"] == 2
    assert PRICES["summarize"](json.loads(PRICES["SAVED"].read_bytes())) == {
        "fixed": 592, "distinct_prices": 42, "same_price_as_another": 576, "at_most_one_cent": 516,
        "above_one_cent": 76, "above_one_cent_shared": 60, "dynamic_excluded": 33,
    }
