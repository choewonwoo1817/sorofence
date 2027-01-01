"""Issue one Testnet order to two workers without sharing the issuer key."""

import base64
import copy
import json
import sqlite3
from contextlib import closing

from stellar_sdk import Keypair, Signer, TransactionEnvelope, auth, scval

from x402_demo.checkout_store import checkout_home

from . import shop
from .fulfillment import canonical
from .merchant import check_choice, check_transfer, signed
from .shop import check
from .trial import authorization


def configure(builder, workers):
    """On a new Testnet account, either worker plus the issuer reaches weight three."""
    a, b = workers
    check(a != b, "Choose distinct worker keys")
    return builder.append_set_options_op(signer=Signer.ed25519_public_key(a, 1)).append_set_options_op(
        signer=Signer.ed25519_public_key(b, 1), master_weight=2, low_threshold=3, med_threshold=3, high_threshold=3
    )


def _terms(order, issuer, workers):
    check(
        len(workers) == 2
        and len({issuer, *workers}) == 3
        and all(shop.StrKey.is_valid_ed25519_public_key(key) for key in [issuer, *workers]),
        "Expected three distinct public keys",
    )
    check(order.order_id and order.amount > 0 and order.url.startswith("https://"), "Invalid order")
    return dict(
        domain="sorofence.testnet.threshold.get",
        issuer=issuer,
        workers=list(workers),
        order=order.order_id,
        intent=order.commitment(),
        quote=order.quote,
        url=order.url,
    )


def inspect(packet, order, issuer, workers, ledger):
    data = signed(packet, issuer)
    check(data["terms"] == _terms(order, issuer, workers), "Different order or workers")
    check(type(ledger) is int and 0 < ledger <= data["expiry"], "Expired order. Reconcile before any new purchase.")
    envelope = TransactionEnvelope.from_xdr(data["envelope"], shop.NETWORK)
    check(envelope.transaction.source.account_id == issuer and not envelope.signatures, "Wrong issuer")
    entry = check_transfer(envelope, order, issuer)
    check(data["resource"]["url"] == order.url, "Resource mismatch")
    check(entry.credentials.address_v2.signature_expiration_ledger.uint32 == data["expiry"], "Expiry mismatch")
    payload, signers = authorization({"ledger": ledger, "envelopeXdr": data["envelope"]}, issuer)
    (signature,) = signers
    owner = Keypair.from_public_key(issuer)
    check(signature["public_key"] == owner.raw_public_key().hex(), "Wrong owner")
    owner.verify(payload, bytes.fromhex(signature["signature"]))
    return envelope


def issue(owner, workers, order, offer, ledger, expiry):
    """Commit one private issuer record before returning either worker's approval."""
    issuer = owner.public_key
    shop.approve(offer, order)
    terms = _terms(order, issuer, workers)
    path = checkout_home() / "threshold.sqlite3"
    path.touch(mode=0o600, exist_ok=True)
    # Serialize the check and signing on the issuer. Workers never connect to this store.
    with closing(sqlite3.connect(path, timeout=10)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS approvals(
            issuer TEXT NOT NULL, order_id TEXT NOT NULL, packet BLOB NOT NULL,
            PRIMARY KEY(issuer,order_id))""")
        row = db.execute(
            "SELECT packet FROM approvals WHERE issuer=? AND order_id=?", (issuer, order.order_id)
        ).fetchone()
        if row is None:
            check(
                type(ledger) is int and type(expiry) is int and 0 < ledger < expiry <= ledger + 60,
                "Invalid approval window",
            )
            token = shop.request_payment(owner, offer, order, expiry)
            payload = json.loads(base64.b64decode(token, validate=True))
            data = dict(
                terms=terms, expiry=expiry, envelope=payload["payload"]["transaction"], resource=payload["resource"]
            )
            packet = dict(data=data, signature=owner.sign(canonical(data)).hex())
            db.execute("INSERT INTO approvals VALUES (?,?,?)", (issuer, order.order_id, canonical(packet)))
        else:
            packet = json.loads(row[0])
        inspect(packet, order, issuer, workers, ledger)
        check(packet["data"]["resource"] == offer["resource"], "Seller offer changed")
    return packet


def sign(packet, order, issuer, workers, worker, ledger):
    """Both worker choices preserve the exact same issuer-approved Soroban nonce."""
    check(worker.public_key in workers, "Worker not selected")
    envelope = inspect(packet, order, issuer, workers, ledger)
    entry = envelope.transaction.operations[0].auth[0]
    creds = entry.credentials.address_v2
    own = auth.authorize_entry(copy.deepcopy(entry), worker, packet["data"]["expiry"], shop.NETWORK)
    values = [*creds.signature.vec.sc_vec, *own.credentials.address_v2.signature.vec.sc_vec]
    creds.signature = scval.to_vec(sorted(values, key=lambda v: scval.to_native(v)["public_key"]))
    check_choice(envelope, order, issuer, worker.public_key, ledger)
    return dict(
        x402Version=2,
        accepted=order.quote,
        resource=packet["data"]["resource"],
        payload=dict(transaction=envelope.to_xdr()),
    )
