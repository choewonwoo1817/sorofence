"""Measure payments and fees from signed Testnet archives and calculate a threshold in stroops."""
import argparse
import json
import sys
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.receipts import cost, orders  # noqa: E402

ARMS = ("basic", "identifier", "optimized")


def threshold(price, control, approval, extra=0, blocked=1):
    """Fraction of orders with one avoidable, nonrefundable loss. Fees are totals for three orders."""
    if not all(Decimal(x).is_finite() for x in (price, extra, blocked)) or price <= 0 or extra < 0 or not 0 <= blocked <= 1:
        raise ValueError("Invalid price, overhead or prevention fraction")
    if blocked == 0:
        return None
    return max(Decimal(0), (Decimal(approval-control)/3 + extra) / (price * Decimal(blocked)))


def measure():
    purchases, archive = cost.load()
    normal = cost.verify(purchases, archive)[0]
    # Verification binds each method to the signer. Runner time is a local observation.
    work = {}
    for arm in ("basic", "optimized"):
        rows = [tx for tx in purchases["transactions"] if tx["arm"] == arm and 1 <= tx["trial"] <= 3]
        work[arm] = {
            "owner_grants": sum(tx["kind"] == "register_capability" for tx in rows),
            "agent_payments": sum(tx["kind"] in ("spend", "spend_with_capability") for tx in rows),
            "runner_ms": sum(tx["elapsed_ms"] for tx in rows),
        }
    report, records = orders.load("payment-identifier", orders.IDENTIFIER)
    fees, _, seller = cost.verify(report, records, identifier=True)
    totals = {arm: sum(normal[arm, i] for i in range(1, 4)) for arm in work}
    matched = {arm: {"seller": sum(seller[arm]), "fees": fees[arm, 1],
                     "total": sum(seller[arm]) + fees[arm, 1]} for arm in ARMS}
    return {"unit": "stroops", "three_normal_orders": totals, "work_per_three_orders": work,
            "three_requests": matched}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--price", type=Decimal, default=Decimal("1.5"), help="loss per error in XLM")
    parser.add_argument("--overhead", type=Decimal, default=Decimal(0), help="extra cost in XLM per order")
    parser.add_argument("--prevented", type=Decimal, default=Decimal(1), help="fraction of errors prevented")
    args = parser.parse_args()
    result = measure()
    orders.require(result == json.loads((ROOT / "docs/economics.json").read_bytes()), "Fee totals differ")
    charges = result["three_normal_orders"]
    try:
        pct = threshold(args.price*10**7, charges["basic"], charges["optimized"], args.overhead*10**7, args.prevented)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    rate = "no break-even" if pct is None or pct > 1 else f"{pct:.4%}"
    print(f"Required incidence: {rate}. Scenario only. Initial deployment and setup excluded.")
