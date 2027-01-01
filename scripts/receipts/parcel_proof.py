"""Reconcile the buyer, both signed alternatives and the matched control."""

import base64
import json

import httpx
from stellar_sdk import ChangeTrust, TransactionEnvelope, xdr

from . import merchant, parcel, payment, public_result, recovery, shop
from .shop import check

ARCHIVE = payment.ROOT / "docs/parcel-records.js"
PIN = "99588daed51492f819cb073d07f05af9d44dfbd2bcd7f1d31f79b5399f00dbaf"


def load():
    raw = ARCHIVE.read_bytes().replace(b"\r\n", b"\n")
    prefix, suffix = b'globalThis.parcelRecords = "', b'";\n'
    check(raw.startswith(prefix) and raw.endswith(suffix), "Invalid file wrapper")
    data = base64.b64decode(raw[len(prefix) : -len(suffix)], validate=True)
    check(merchant.digest(data) == PIN, "File records changed")
    return json.loads(data)


def history(buyer):
    rows = recovery.read_horizon(f"/accounts/{buyer}/transactions?include_failed=true&order=desc&limit=100")
    return rows["_embedded"]["records"]


def from_packet(packet):
    """No transaction hash, original wallet, seller, or evidence archive required."""
    terms = parcel.order_terms(packet)
    parcel.inspect(packet, terms)
    # A single sequence can settle at most once. Never fall back to sending a payment.
    for quote in packet["quotes"]:
        txid = public_result.build(quote, quote["data"]["terms"]).hash_hex()
        try:
            row = recovery.read_horizon("/transactions/" + txid)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                continue
            raise
        check(row["hash"] == txid and row["successful"] is True, "Order did not settle")
        return parcel.recover(packet, row)[0]
    raise ValueError("No settlement found. Reconcile before retrying.")


def verify(records, live=False):
    packet = records["packet"]
    terms = parcel.order_terms(packet)
    a, b = packet["quotes"]
    first, second = terms["workers"]
    buyer, seller = terms["buyer"], terms["seller"]
    setup = merchant.setup(records["buyer"], buyer, [], "0.009")
    payer, _ = merchant.envelope(records["buyer"])
    recipient, fee = merchant.envelope(records["seller"])
    (trust,) = recipient.transaction.operations
    check(
        isinstance(trust, ChangeTrust)
        and trust.asset == shop.USDC
        and trust.source is None
        and recipient.transaction.source.account_id == seller,
        "Unexpected seller setup",
    )
    control = dict(
        network="stellar:testnet",
        buyer=buyer,
        seller=seller,
        amount="0.001",
        asset=shop.USDC.contract_id(shop.NETWORK),
        expiry=terms["expiry"],
        topic=terms["topic"],
        order="control",
        sequence=payer.transaction.sequence + 1,
        route="direct",
        worker=first,
    )
    _, plain_fee = public_result.recover(records["control"], records["control-order"], control)
    check(
        terms["sequence"] == control["sequence"] + 1 and first != second and terms["order"] == "exceptions",
        "Wrong order or worker",
    )
    body, paid_fee = parcel.recover(packet, records["delivery"])
    check(public_result.build(a, a["data"]["terms"]).hash_hex() == records["delivery"]["hash"], "Wrong winner")
    backup = records["backup"]
    other = TransactionEnvelope.from_xdr(backup["envelope"], shop.NETWORK)
    public_result.validate(other, b, b["data"]["terms"], settled=True)
    result = xdr.TransactionResult.from_xdr(backup["result"])
    check(
        backup["code"] == "tx_bad_seq"
        and result.result.code == xdr.TransactionResultCode.txBAD_SEQ
        and other.hash_hex() != records["delivery"]["hash"],
        "Wrong backup outcome",
    )
    if live:
        rows = [records[k] for k in ("buyer", "seller", "control", "delivery")]
        payment.check_network(
            {"transactions": [dict(hash=r["hash"], ledger=r["ledger"]) for r in rows]},
            [dict(envelopeXdr=r["envelope_xdr"], resultXdr=r["result_xdr"]) for r in rows],
            rpc=False,
        )
        txs = history(buyer)
        check(
            len(txs) < 100
            and [t["hash"] for t in txs if t["ledger"] >= rows[0]["ledger"]] == [rows[i]["hash"] for i in (3, 2, 0)],
            "Unexpected buyer history",
        )
    return body, dict(
        setup_stroops=setup + fee,
        direct_stroops=plain_fee,
        file_stroops=paid_fee,
        file_hash=merchant.digest(body),
        size=len(body),
        backup=backup["code"],
        live_stellar=live,
    )
