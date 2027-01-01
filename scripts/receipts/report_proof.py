"""Rebuild the public report from the signed order, without a seller or transaction ID."""

import base64
import json

from stellar_sdk import ChangeTrust, TransactionEnvelope

from . import delivery_history, merchant, payment, public_result, recovery, shop
from .shop import check

PIN = "e3a6a9b5bc838b9a3bda2ed8eef9e12ea50e99f3e79bd824a452cfee8d755b95"
FILE = payment.ROOT / "docs/result-records.js"


def load():
    raw = FILE.read_bytes().replace(b"\r\n", b"\n")
    prefix, suffix = b'globalThis.resultRecords = "', b'";\n'
    check(raw.startswith(prefix) and raw.endswith(suffix), "Invalid record wrapper")
    contents = base64.b64decode(raw[len(prefix) : -len(suffix)], validate=True)
    check(merchant.digest(contents) == PIN, "Public result archive changed")
    return json.loads(contents)


def from_order(quote, buyer):
    terms = quote["data"]["terms"]
    check(terms["buyer"] == buyer and terms["route"] == "conditional", "Wrong buyer or route")
    # The transaction ID is determined by the order, before any of its signatures arrive.
    transaction = public_result.build(quote, terms).hash_hex()
    row = recovery.read_horizon("/transactions/" + transaction)
    check(row["successful"] is True and row["hash"] == transaction, "Missing payment")
    raw, fee = public_result.recover(row, quote, terms)
    return dict(hash=transaction, ledger=row["ledger"], fee=fee, body=raw.decode("ascii"))


def verify(records, live=False):
    setup = records["buyer"]
    src = TransactionEnvelope.from_xdr(setup["envelope_xdr"], shop.NETWORK).transaction
    buyer = src.source.account_id
    buyer_fee = merchant.setup(setup, buyer, [], "0.009")
    recipient, seller_fee = merchant.envelope(records["seller"])
    seller = recipient.transaction.source.account_id
    (trust,) = recipient.transaction.operations
    check(isinstance(trust, ChangeTrust) and trust.source is None and trust.asset == shop.USDC, "Seller setup mismatch")
    worker = records["prepaid-order"]["quote"]["data"]["terms"]["worker"]
    fees = {}
    expiry = {}
    for index, name in enumerate(("prepaid", "silent", "delivered")):
        order = records[name + "-order"]
        quote = order["quote"]
        expiry[name] = quote["data"]["terms"]["expiry"]
        expected = dict(
            network="stellar:testnet",
            buyer=buyer,
            seller=seller,
            worker=worker,
            order=name,
            topic="2026-11",
            amount="0.001",
            asset=shop.USDC.contract_id(shop.NETWORK),
            expiry=expiry[name],
            route="direct" if not index else "conditional",
            sequence=src.sequence + min(2, index + 1),
        )
        check(public_result.build(quote, expected).hash_hex() == order["hash"], "Unexpected order digest")
        if name == "silent":
            pending = records["expired"]
            partial = TransactionEnvelope.from_xdr(pending["partial"], shop.NETWORK)
            public_result.validate(partial, quote, expected, settled=False)
            check(expiry[name] < pending["closed"], "Window still open")
            continue
        body, fees[name] = public_result.recover(records[name], quote, expected)
        if name == "delivered":
            check(body == delivery_history.report_bytes("2026-11"), "Different report from purchase history")
    fees["refund"] = public_result.refund(records["refund"], records["prepaid"]["hash"], seller, buyer)
    rows = [records[k] for k in ("buyer", "seller", "prepaid", "refund", "delivered")]
    check(
        len({r["hash"] for r in rows}) == 5
        and records["silent-order"]["hash"] != records["delivered"]["hash"]
        and records["expired"]["closed"] < expiry["delivered"],
        "Inconsistent sequence or expiry",
    )
    if live:
        payment.check_network(
            {"transactions": [dict(hash=r["hash"], ledger=r["ledger"]) for r in rows]},
            [dict(envelopeXdr=r["envelope_xdr"], resultXdr=r["result_xdr"]) for r in rows],
            rpc=False,
        )
        history = recovery.read_horizon(f"/accounts/{buyer}/transactions?include_failed=true&limit=100")["_embedded"][
            "records"
        ]
        relevant = [r["hash"] for r in history if r["ledger"] >= setup["ledger"]]
        check(len(history) < 100 and relevant == [r["hash"] for r in (setup, *rows[2:])], "Unexpected payment history")
        recovered = from_order(records["delivered-order"]["quote"], buyer)
        check(recovered["body"] == body.decode("ascii"), "Live recovery mismatch")
    return dict(
        live=live,
        transactions=5,
        setup_stroops=buyer_fee + seller_fee,
        fees_stroops=fees,
        prepaid_net_test_usdc="0.000",
        prepaid_roundtrip_stroops=fees["prepaid"] + fees["refund"],
        silent_order_settled=False,
        report=body.decode("ascii"),
        digest=merchant.digest(body),
    )
