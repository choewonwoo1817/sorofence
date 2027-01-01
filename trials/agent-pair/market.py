"""Reproduce the same-price study from Settled's public scout export, offline by default."""
import argparse
import csv
import hashlib
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from decimal import Decimal
from io import StringIO
from itertools import pairwise
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from scripts.receipts.delivery import read_base  # noqa: E402
from scripts.receipts.payment import load_archive, require  # noqa: E402
from sorofence_core.capability import Capability, InMemoryCapabilityLedger  # noqa: E402
from sorofence_core.intent import intent_for_x402  # noqa: E402
from sorofence_core.policy import Policy  # noqa: E402

CSV_SHA = "e3dcf16056dfaf140f263115db98bf727ee6cfc14f0e970171892c9ede2518dd"
STUDY_SHA = "d1d404227134329728d62cecaaaae8e29e59d69c8cfcdf42761f196fb479f7d7"


def fingerprint(text):
    return hashlib.sha256(text.encode()).hexdigest()


def reduce_export(raw):
    require(hashlib.sha256(raw).hexdigest() == CSV_SHA, "Expected Settled snapshot of 2027-01-01")
    stream = StringIO(raw.decode("utf8"), newline="")
    require(stream.readline().startswith("# Settled scout purchases"), "Unexpected source")
    result = []
    for row in csv.DictReader(stream, strict=True):
        if row["network"] != "eip155:8453":
            continue
        price = Decimal(row["paid_usd"]) * 1_000_000
        if not price and not row["tx"]:
            continue
        require(price > 0 and int(price) == price and re.fullmatch("0x[0-9a-f]{64}", row["tx"]),
                "Missing transfer or price")
        require(row["delivered"] in ("true", "false"), "Missing outcome")
        if row["delivered"] == "false":
            continue
        u = urlsplit(row["url"])
        # Compare paths only within the same authority and method. Never call a seller.
        result.append([row["checked_at"], row["pay_to"].lower(), fingerprint(u.netloc.lower()),
                       row["method"], int(price), fingerprint(u.path), row["tx"]])
    return result


def compare(rows):
    groups = defaultdict(list)
    require(len({r[-1] for r in rows}) == len(rows), "Repeated transaction")
    for row in rows:
        groups[tuple(row[1:5])].append(row)
    pairs = []
    for group in groups.values():
        ordered = sorted(group, key=lambda r: datetime.fromisoformat(r[0].replace("Z", "+00:00")))
        for first, second in pairwise(ordered):
            t1, t2 = [datetime.fromisoformat(x[0].replace("Z", "+00:00")) for x in (first, second)]
            if first[5] != second[5] and (t2 - t1).total_seconds() <= 60:
                pairs.append((first, second))
    return pairs


def replay(first, second):
    """Assume the second order was approved. Substitute the first path, then retry the second."""
    merchant, amount = second[1], second[4]
    policy = Policy(active=True, allowed_merchants=(merchant,), per_tx_limit=amount, daily_limit=4 * amount)
    vault = InMemoryCapabilityLedger(token="micro-USDC", vault_balance=4 * amount, now=1, ledger=1)
    vault.set_policy("buyer", policy)

    def intent(row, task):
        resource = fingerprint("/".join((row[2], row[3], row[5])))
        return intent_for_x402(resource_id=resource, merchant=merchant, amount_base_units=amount,
                               task_id=task, currency="USDC").commitment_hex()

    def register(row):
        cap = fingerprint(row[6])
        vault.register_capability(Capability(cap_id=cap, agent="buyer", merchant=merchant, token=vault.token,
                                             max_amount=amount, expiry_ledger=10, intent_hash=intent(row, cap)))
        return cap

    def request(cap, item):
        return vault.spend_with_capability(agent="buyer", merchant=merchant, amount=amount,
                                           cap_id=cap, intent_hash=intent(item, cap))

    approval = register(second)
    require(request(approval, first).reason == "IntentMismatch", "Wrong path not refused")
    require(request(approval, second).approved, "Approved path not paid")
    require(request(approval, second).reason == "CapabilityReplayed", "Retry not refused")
    require(request(register(first), first).approved, "Separate approval not accepted")
    require(vault.paid_out == {merchant: 2 * amount}, "Wrong seller total")


def verify(doc, live=False):
    rows = doc["observations"]
    pairs = compare(rows)
    txs = {r[-1]: r for pair in pairs for r in pair}
    require(doc["csv_sha256"] == CSV_SHA and set(txs) == set(doc["debits"]), "Receipt set differs")
    if live:
        require(read_base(sorted(txs)) == doc["debits"], "Base receipt changed")
    matched = []
    for first, second in pairs:
        for row in (first, second):
            require(doc["debits"][row[-1]][3] == row[4], "Price differs from USDC debit")
        if all(doc["debits"][r[-1]][2] == r[1] for r in (first, second)):
            matched.append((first, second))
            replay(first, second)
    return {"delivered_base_rows": len(rows), "pair_candidates": len(pairs), "unique_receipts": len(txs),
            "recipient_matched_pairs": len(matched), "recipients": len({a[1] for a, _ in matched}),
            "distinct_debits_in_matched_pairs": len({r[-1] for pair in matched for r in pair}),
            "local_replays_passed": len(matched)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Look up published Base transfers, read only")
    parser.add_argument("--csv", type=Path, help="Compare the original dated export with the derived rows")
    args = parser.parse_args()
    doc = load_archive(HERE / "same-price.json.gz", STUDY_SHA)
    if args.csv:
        require(reduce_export(args.csv.read_bytes()) == doc["observations"], "Different source observations")
    print(json.dumps(verify(doc, args.live), indent=2))
