"""Reconcile public loss figures and replay a cooperating seller's order check."""
import hashlib
import json
import sqlite3
from dataclasses import replace
from pathlib import Path

import httpx
from stellar_sdk import xdr

from . import checkout, cost, orders, payment, recovery, shop
from .payment import require

ROOT = Path(__file__).resolve().parents[2]
REPORT = "https://rva.gov/sites/default/files/2026-05/OCA%202026-09%20Continuous%20Monitoring%20-%20Duplicate%20Payments%205.11.26.pdf"


def losses(live=False):
    raw = (ROOT / "docs/payment-loss.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == "75f7f2e56ae408af781e95040fb44a1cca5b92591742fd812382fc2ec7504002",
            "Payment loss snapshot differs")
    data = json.loads(raw)
    city, council = data["richmond"], data["dorset"]
    rows = city["rows"]
    require(len({r[0] for r in rows}) == len(rows) == 11, "Expected eleven departments")
    require(all(type(n) is int and n >= 0 for row in rows for n in row[1:]), "Invalid department amount")
    require(all(gross == recovered + open_amount for _, gross, recovered, open_amount in rows),
            "Department reconciliation failed")
    gross, recovered, outstanding = (sum(row[i] for row in rows) for i in (1, 2, 3))
    require(city["previous_count"] + city["new_count"] == city["duplicates"] == 50
            and city["new_count"] == 27 and city["previous_cents"] + gross == city["total_cents"] == 575956364
            and (gross, recovered, outstanding) == (15173022, 1014211, 14158811)
            and city["currency"] == "USD" and city["source"] == REPORT, "Richmond totals differ")
    require(council["currency"] == "GBP" and council["written_off_pounds"] == 2500, "Dorset amount differs")
    if live:
        pdf = httpx.get(REPORT, timeout=30).raise_for_status().content
        require(hashlib.sha256(pdf).hexdigest() == city["sha256"], "Richmond source PDF changed")
    return outstanding, council["written_off_pounds"]


def reserve(db, order_id, sku, merchant, amount):
    """One row per approved order. A duplicate or different product gets no new settlement."""
    with db:
        result = db.execute(
            "UPDATE approvals SET used = 1 WHERE id = ? AND sku = ? AND merchant = ? AND amount = ? AND used = 0",
            (order_id, sku, merchant, amount))
    return result.rowcount == 1


def compare_seller():
    report, records = orders.load("payment-identifier", orders.IDENTIFIER)
    _, _, paid = cost.verify(report, records, identifier=True)
    order_id = report["orders"][0]["nonce"]
    merchant = report["merchant"]
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE approvals (id TEXT PRIMARY KEY, sku TEXT, merchant TEXT, amount INTEGER, used INTEGER)")
        db.execute("INSERT INTO approvals VALUES (?, ?, ?, ?, 0)", (order_id, "market-intel", merchant, cost.PRICE))
        amounts = [cost.PRICE if reserve(db, order_id, r["item"], merchant, cost.PRICE) else 0
                   for r in report["requests"]]
    finally:
        db.close()
    require(amounts == paid["optimized"] == [0, cost.PRICE, 0], "Seller reference differs")
    return amounts


def grant_metrics(records):
    grant = records[3]
    fee = xdr.TransactionResult.from_xdr(grant["resultXdr"]).fee_charged.int64
    seconds = int(grant["createdAt"]) - int(records[2]["createdAt"])
    return fee, seconds


def verify_interruptions(live=False):
    samples = payment.load_archive(ROOT / "docs/recovery-checkouts.json.gz",
                                   "57c59a0ccaecfdce1c7b2eb15746e6bcc58a3dff0eb504495f4da2f4a7d181f9")
    offer = shop.approved_orders()["mooring"]
    success, paid = samples["received"]
    checkout.verify(success, paid, order=replace(offer, order_id="recovery-31-received"), live=live)
    doc, records = samples["interrupted"]
    returned = samples["returned"]
    order = replace(offer, order_id="recovery-31-interrupted")
    checkout.verify_vault(doc, records, order, returned["ledger"])
    env = recovery.checked_return(dict(owner=doc["owner"], payer=doc["payer"], expiry=returned["expiry"],
                                       return_xdr=returned["envelope_xdr"]), order)
    result = xdr.TransactionResult.from_xdr(returned["result_xdr"])
    require(returned["hash"] == env.hash_hex() and result.result.code == xdr.TransactionResultCode.txSUCCESS
            and result.result.results and len(result.result.results) == 1
            and result.result.results[0].code == xdr.OperationResultCode.opINNER
            and result.result.results[0].tr.type == xdr.OperationType.PAYMENT
            and result.result.results[0].tr.payment_result.code == xdr.PaymentResultCode.PAYMENT_SUCCESS
            and records[5]["ledger"] <= returned["expiry"] < returned["ledger"], "Invalid return")
    if live:
        payment.check_network(doc, records, rpc=False)
        current = recovery.read_horizon("/transactions/" + returned["hash"])
        require(current["successful"] is True and all(current[key] == returned[key]
                for key in ("hash", "ledger", "envelope_xdr", "result_xdr")), "Return mismatch")
    return success["shop"]["transaction"], returned["hash"]
