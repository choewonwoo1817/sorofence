"""Count fixed-price Stellar offers in Agent402's public OpenAPI catalog.

Pass a downloaded OpenAPI document to reproduce the grouping. With no
arguments, validate and summarize the saved aggregate. No paid API calls.
"""
import argparse
import hashlib
import json
from collections import Counter
from decimal import Decimal
from pathlib import Path

SAVED = Path(__file__).resolve().parents[1] / "docs/catalog-prices.json"


def aggregate(raw):
    catalog = json.loads(raw)
    rails = catalog["x-payment-rails"]
    groups = Counter()
    dynamic = 0
    examples = {}
    for path, operations in catalog["paths"].items():
        for method, op in operations.items():
            if method not in {"get", "post", "put", "patch", "delete", "head", "options", "trace"}:
                continue
            offer = op.get("x-payment-info", {})
            if not offer.get("rails"):
                continue
            network_id = rails["sets"][offer["rails"]].get("x402")
            if not network_id or not any(
                n["network"] == "stellar:pubnet" and n["asset"] == "USDC"
                for n in rails["networks"][network_id]
            ):
                continue
            price = offer["price"]
            if price["currency"] != "USD" or price["mode"] not in {"fixed", "dynamic"}:
                raise ValueError("Unexpected pricing model")
            if price["mode"] == "dynamic":
                dynamic += 1
                continue
            amount = Decimal(str(price["amount"]))
            if not amount.is_finite() or amount <= 0:
                raise ValueError("Expected a positive price")
            groups[amount] += 1
            if method == "post" and path in {"/v1/ipo-report", "/api/seller-dossier"}:
                examples[f"POST {path}"] = format(amount.normalize(), "f")
    return {"source": "https://agent402.tools/openapi.json",
            "examples_usd": examples,
            "sha256": hashlib.sha256(raw).hexdigest(), "dynamic": dynamic,
            "fixed_usd": {format(k.normalize(), "f"): v for k, v in sorted(groups.items())}}


def summarize(data):
    groups = data["fixed_usd"]
    if not groups or not all(type(n) is int and n > 0 for n in groups.values()):
        raise ValueError("Invalid price groups")
    if len(set(map(Decimal, groups))) != len(groups):
        raise ValueError("Duplicate decimal price")
    above_cent = [n for price, n in groups.items() if Decimal(price) > Decimal("0.01")]
    return {"fixed": sum(groups.values()), "distinct_prices": len(groups),
            "same_price_as_another": sum(n for n in groups.values() if n > 1),
            "at_most_one_cent": sum(groups.values()) - sum(above_cent),
            "above_one_cent": sum(above_cent),
            "above_one_cent_shared": sum(n for n in above_cent if n > 1),
            "dynamic_excluded": data["dynamic"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, nargs="?")
    args = parser.parse_args()
    if args.catalog:
        data = aggregate(args.catalog.read_bytes())
        print(json.dumps(data, indent=2))
    else:
        data = json.loads(SAVED.read_bytes())
    print(json.dumps(summarize(data)))
