"""Issue one immutable Testnet purchase to any number of keyless workers."""
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from dataclasses import asdict

from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

from .catalog import resource_payload
from .checkout_store import checkout_home
from .handoff import Ticket
from .merchant import capability_terms
from .validation import validate_account_id

RESOURCE = "market-intel"
PRICE = 15_000_000


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def report_digest():
    return hashlib.sha256(canonical(resource_payload(RESOURCE))).hexdigest()


def _approval(ticket, order):
    if not isinstance(order, str) or not re.fullmatch("[0-9a-f]{32}", order) or ticket.amount != PRICE:
        raise ValueError("Unexpected report order")
    terms = capability_terms(RESOURCE, ticket.merchant, PRICE, order)
    if (ticket.cap_id, ticket.intent_hash) not in (
            (None, None), (terms["cap_id"], terms["intent_hash"])):
        raise ValueError("Grant does not match the requested report")
    return canonical({"domain": "sorofence.testnet.report", "order": order, "resource": RESOURCE,
                      "digest": report_digest(), "transaction": ticket.txid, "intent": terms["intent_hash"]})


def issue(owner, ticket, order):
    """Commit one packet per issuer/order before any runner can receive it."""
    message = _approval(ticket, order)
    issuer = owner.public_key
    path = checkout_home() / "approvals.sqlite3"
    path.touch(mode=0o600, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=10)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS approvals(
            issuer TEXT NOT NULL, order_id TEXT NOT NULL, txid TEXT NOT NULL UNIQUE,
            packet BLOB NOT NULL, PRIMARY KEY (issuer, order_id))""")
        existing = _stored(db, issuer, order)
        if existing is not None:
            if existing["ticket"] != asdict(ticket):
                raise ValueError("Order already approved for a different payment")
            return existing
        txid = ticket.txid
        if db.execute("SELECT 1 FROM approvals WHERE txid=?", (txid,)).fetchone():
            raise ValueError("Payment already assigned to another order")
        packet = {"order": order, "ticket": asdict(ticket), "signature": owner.sign(message).hex()}
        open_order(packet, issuer=issuer, order=order)
        db.execute("INSERT INTO approvals VALUES (?, ?, ?, ?)", (issuer, order, txid, canonical(packet)))
    return packet


def _stored(db, issuer, order):
    row = db.execute("SELECT txid, packet FROM approvals WHERE issuer=? AND order_id=?",
                     (issuer, order)).fetchone()
    if row is None:
        return None
    packet = json.loads(row[1])
    if open_order(packet, issuer=issuer, order=order).txid != row[0]:
        raise ValueError("Stored payment differs from original approval")
    return packet


def recall(*, issuer, order):
    """Recover the original packet after interruption, without access to a signing key."""
    path = checkout_home() / "approvals.sqlite3"
    if not path.is_file():
        raise ValueError("Issuer journal unavailable")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        packet = _stored(db, issuer, order)
    if packet is None:
        raise ValueError("No recorded approval for this order")
    return packet


def open_order(bundle, *, issuer, order):
    """The expected public key and order ID must come from the buyer, not the transport."""
    if (not isinstance(bundle, dict) or set(bundle) != {"order", "ticket", "signature"}
            or bundle["order"] != order or not isinstance(bundle["ticket"], dict)):
        raise ValueError("Unexpected purchase")
    signature = bundle["signature"]
    if not isinstance(signature, str) or not re.fullmatch("[0-9a-f]{128}", signature):
        raise ValueError("Expected a lowercase hex approval signature")
    validate_account_id(issuer, field="issuer")
    try:
        ticket = Ticket(**bundle["ticket"])
    except TypeError as exc:
        raise ValueError("Unexpected ticket fields") from exc
    try:
        Keypair.from_public_key(issuer).verify(_approval(ticket, order), bytes.fromhex(signature))
    except BadSignatureError as exc:
        raise ValueError("Approval signature mismatch") from exc
    return ticket


def recover_report(bundle, *, issuer, order, read_only=True):
    """Reopen a deterministic public demo report only after confirming the original payment."""
    ticket = open_order(bundle, issuer=issuer, order=order)
    receipt = ticket.settle(read_only=read_only)
    if receipt["hash"] != ticket.txid or receipt["seller_stroops"] != ticket.amount:
        raise ValueError("No matching seller payment")
    return {"receipt": receipt, "report": resource_payload(RESOURCE), "sha256": report_digest()}
