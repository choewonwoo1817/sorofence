"""Read-only redelivery for a settled Testnet order. Never request another payment."""
import base64
import hashlib
import json
import re

from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

from . import approval, orders
from .recovery import write_once
from .shop import check

MAX_BODY = 8 * 1024 * 1024


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def validate_body(order, body):
    check(isinstance(body, bytes) and 0 < len(body) <= MAX_BODY and body.strip(), "Invalid delivery size")
    content = body.strip()
    check(not content[:32].lower().startswith((b"<!doctype html", b"<html")), "Unexpected HTML response")
    data = None
    if content.startswith((b"{", b"[")):
        data = json.loads(content)
        check(bool(data), "Empty JSON response")
        if isinstance(data, dict):
            check(not data.get("error") and not data.get("errors") and data.get("success") is not False
                  and data.get("ok") is not False, "Seller returned an error")
    if order.order_id == approval.ORDER_ID:
        check(isinstance(data, dict) and data.get("city") == "Seoul",
              "Unexpected city. Reconcile delivery without paying again.")


def needs_recovery(journal, incoming):
    if incoming is not None or journal.has("signed-delivery") or not journal.has_reply():
        return True
    try:
        body = journal.response()
        validate_body(journal.order, body)
    except ValueError:
        print("The saved HTTP response does not satisfy the order.")
        return True
    return False


def request_for(order, payment):
    """Seller-facing reference only. It contains neither an authorization nor a retrieval credential."""
    orders.verify_transfer(payment, order)
    return {"domain": "sorofence.testnet.redelivery", "order": order.order_id, "intent": order.commitment(),
            "transaction": payment["transaction"], "payer": payment["payer"], "merchant": order.merchant}


def _manifest(reference, body):
    return {"request": reference, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def sign_delivery(merchant, order, payment, body):
    """Seller adapter. Use the seller's own authenticated order, settled receipt and stored response."""
    check(merchant.public_key == order.merchant, "Unexpected seller")
    validate_body(order, body)
    manifest = _manifest(request_for(order, payment), body)
    return {"manifest": manifest, "body": base64.b64encode(body).decode("ascii"),
            "signature": merchant.sign(canonical(manifest)).hex()}


def verify_delivery(order, reference, packet):
    check(isinstance(packet, dict) and set(packet) == {"manifest", "body", "signature"},
          "Unexpected delivery packet")
    signature = packet["signature"]
    check(isinstance(signature, str) and re.fullmatch("[0-9a-f]{128}", signature), "Invalid seller signature")
    encoded = packet["body"]
    check(isinstance(encoded, str) and len(encoded) <= 4 * ((MAX_BODY + 2) // 3), "Invalid delivery size")
    body = base64.b64decode(encoded, validate=True)
    check(base64.b64encode(body).decode("ascii") == encoded, "Unexpected delivery encoding")
    expected = canonical(_manifest(reference, body))
    check(canonical(packet["manifest"]) == expected, "Delivery differs from paid order")
    try:
        Keypair.from_public_key(order.merchant).verify(expected, bytes.fromhex(signature))
    except BadSignatureError as exc:
        raise ValueError("Invalid seller signature") from exc
    validate_body(order, body)
    return body


def recover(journal, payment, incoming=None):
    """Persist the signed response atomically. Keep any original HTTP observation separate."""
    journal.validate()
    reference = request_for(journal.order, payment)
    journal.remember("redelivery-request", reference)
    if incoming is not None:
        with incoming.open("rb") as stream:
            raw = stream.read(2 * MAX_BODY + 1)
        check(len(raw) <= 2 * MAX_BODY, "Delivery package too large")
        packet = json.loads(raw)
        verify_delivery(journal.order, reference, packet)
        journal.remember("signed-delivery", packet)
    if not journal.has("signed-delivery"):
        print("Delivery unconfirmed. Give the seller this reference through an authenticated channel:",
              journal.path / "redelivery-request")
        print("Do not pay again. Use --resume --accept-delivery FILE for a seller-signed response.")
        return None

    packet = journal.read("signed-delivery")
    body = verify_delivery(journal.order, reference, packet)
    path = journal.path / "seller-response"
    try:
        write_once(path, body)
    except FileExistsError:
        check(path.read_bytes() == body, "Saved seller response differs")
    print("Seller-signed response verified:", path)
    return packet["manifest"]
