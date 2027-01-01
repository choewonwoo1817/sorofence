"""Reconcile paid x402 observations and test a synthetic retry with the buyer's local policy."""
import csv
import hashlib
import io
import re
import time
from collections import Counter
from decimal import Decimal, InvalidOperation

import httpx

from sorofence_core.capability import Capability, InMemoryCapabilityLedger
from sorofence_core.policy import Policy, evaluate_rules

from .payment import ROOT, load_archive, require

FILE = ROOT / "docs/scout-payments.json.gz"
DIGEST = "5c2a866dc5f9da29b866534659e04fb6a94c1a33135605397aafbf1f2cf78881"
SOURCE = "Settled (settled.tools), scout purchases, 2026-12-31, https://settled.tools/data/scout-purchases.csv"
LICENSE = "https://creativecommons.org/licenses/by/4.0/"
SCOUT = "0xa1d1c0cf717402ff3651aa4873ccf96410b01978"
USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def reduce_csv(raw):
    """Reproduce the two months from the publisher's growing export. Discard endpoint details."""
    stream = io.StringIO(raw.decode("utf-8-sig"), newline="")
    require(stream.readline().startswith("# Settled scout purchases"), "Unexpected source")
    rows, seen = [], set()
    for row in csv.DictReader(stream, strict=True):
        month = row["checked_at"][:7]
        if month not in ("2026-10", "2026-11") or row["network"] != "eip155:8453":
            continue
        try:
            price = Decimal(row["paid_usd"]) * 1_000_000
        except InvalidOperation as exc:
            raise ValueError("Invalid scout amount") from exc
        if not price and not row["tx"]:
            continue
        tx = row["tx"].lower()
        require(price.is_finite() and 0 < price <= 10**12 and price == int(price), "Expected positive micro-USDC")
        require(re.fullmatch("0x[0-9a-f]{64}", tx) and tx not in seen, "Invalid or duplicate payment")
        seen.add(tx)
        require(row["delivered"] in ("true", "false"), "Missing delivery verdict")
        if row["delivered"] == "true":
            rows.append([month, int(price), "delivered"])
            continue
        failure = "http" if row["note"].startswith(("HTTP 4", "HTTP 5")) else "other"
        if row["verdict"] == "too_large":
            failure = "oversize"
        rows.append([month, int(price), failure, tx, row["pay_to"].lower()])
    return sorted(rows)


def outgoing(tx, receipt):
    require(receipt["transactionHash"] == tx and receipt["status"] == "0x1", "Unsuccessful or wrong payment")
    prefix = [TRANSFER, "0x" + SCOUT[2:].zfill(64)]
    logs = [item for item in receipt["logs"] if item["address"] == USDC and item["topics"][:2] == prefix]
    require(len(logs) == 1, "Expected one USDC debit from the scout")
    event = logs[0]
    require(event["removed"] is False and event["transactionHash"] == tx
            and event["blockHash"] == receipt["blockHash"] and event["blockNumber"] == receipt["blockNumber"],
            "Detached payment event")
    require(len(event["topics"]) == 3 and re.fullmatch("0x0{24}[0-9a-f]{40}", event["topics"][2])
            and re.fullmatch("0x[0-9a-f]{64}", event["data"]), "Invalid transfer data")
    return [receipt["blockHash"], int(event["logIndex"], 16), "0x" + event["topics"][2][-40:], int(event["data"], 16)]


def read_base(transactions):
    """Read in small batches. Join responses by request ID even if the provider reorders them."""
    with httpx.Client(timeout=30) as client:
        def query(body):
            for delay in (2, 4, 8, None):
                response = client.post("https://mainnet.base.org", json=body)
                if response.status_code not in (429, 502, 503, 504) or delay is None:
                    return response.raise_for_status().json()
                time.sleep(delay)

        chain = query(dict(jsonrpc="2.0", id=0, method="eth_chainId", params=[]))
        require(chain.get("result") == "0x2105", "Expected Base")
        debits = {}
        for start in range(0, len(transactions), 8):
            if start:
                time.sleep(1.25)
            chunk = transactions[start:start+8]
            results = query([dict(jsonrpc="2.0", id=i, method="eth_getTransactionReceipt", params=[tx])
                             for i, tx in enumerate(chunk)])
            require(isinstance(results, list) and len(results) == len(chunk)
                    and {r["id"] for r in results} == set(range(len(chunk))), "Incomplete receipt batch")
            for response in results:
                tx = chunk[response["id"]]
                debits[tx] = outgoing(tx, response["result"])
        return debits


def retry_trial(merchant, amount):
    """Independent desk per observation. Price limits and remaining funds permit all three payments."""
    policy = Policy(active=True, allowed_merchants=(merchant,), per_tx_limit=amount, daily_limit=3 * amount)
    spent = 0
    for _ in range(3):
        decision = evaluate_rules(paused=False, policy=policy, spent_day=0, spent_today=spent,
                                  vault_balance=3 * amount - spent, now=1, merchant=merchant, amount=amount)
        require(decision.approved, "Unexpected seller and amount denial")
        spent = decision.spent_today
    vault = InMemoryCapabilityLedger(token="micro-USDC", vault_balance=3 * amount, now=1, ledger=1)
    vault.set_policy("buyer", policy)
    for order in ("first", "fresh"):
        intent = hashlib.sha256(f"{order}/{merchant}/{amount}".encode()).hexdigest()
        vault.register_capability(Capability(cap_id=order, agent="buyer", merchant=merchant, token=vault.token,
                                             max_amount=amount, expiry_ledger=10, intent_hash=intent))
        request = dict(agent="buyer", merchant=merchant, amount=amount, cap_id=order, intent_hash=intent)
        require(vault.spend_with_capability(**request).approved, "Approved order refused")
        if order == "first":
            repeat = vault.spend_with_capability(**request)
            require(not repeat.approved and repeat.reason == "CapabilityReplayed", "Retry did not hit one-use check")
    require(spent == 3 * amount and vault.paid_out == {merchant: 2 * amount}, "Unexpected payout")
    return spent - vault.paid_out[merchant]


def summarize(rows, debits):
    cases = [row for row in rows if row[2] != "delivered"]
    require(len(cases) == len(debits) and {r[3] for r in cases} == debits.keys(), "Missing or duplicate receipt")
    totals = Counter()
    for _, price, label, tx, advertised in cases:
        _, _, recipient, amount = debits[tx]
        require(amount == price, "Payment and price differ")
        totals[label] += 1
        totals[label + "_micros"] += price
        totals["same_payee"] += recipient == advertised
        totals["retry_micros"] += retry_trial(recipient, price)
    return dict(totals)


def review(rows, threshold):
    flagged = [r for r in rows if r[1] > threshold]
    exceptions = [r for r in flagged if r[2] != "delivered"]
    return len(flagged), len(exceptions), sum(r[1] for r in exceptions)


def verify(source=None, live=False):
    doc = load_archive(FILE, DIGEST)
    rows, debits = doc["purchases"], doc["debits"]
    require(doc["source"] == SOURCE and doc["license"] == LICENSE, "Missing data attribution")
    if source:
        require(reduce_csv(source.read_bytes()) == rows, "Source observations changed")
    if live:
        require(read_base(sorted(debits)) == debits, "Live Base receipts differ")
    stats = summarize(rows, debits)
    require(review(rows, 0) == (7134, 288, 11456812) and sum(r[1] for r in rows) == 145174488
            and stats["same_payee"] == 268 and stats["retry_micros"] == 11456812, "Unexpected scout totals")
    print("Settled scout on Base. 7,134 paid, 288 flagged by publisher, 11.456812 USDC debited.")
    print("268 listing recipients match. 20 differ. No refund or net loss inference.")
    print("Local model on 288 amounts. Same-order retries refused 288, separately approved repeats paid 288.")
    print("Costs in micro-USDC. Outcome counts and simulated retry difference:", stats)
    for month in ("2026-10", "2026-11", "both"):
        group = [r for r in rows if month == "both" or r[0] == month]
        for threshold in (0, 10000, 50000):
            print(month, "above", threshold, "(reviews, flagged, flagged micro-USDC)", review(group, threshold))
