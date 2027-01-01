"""Translate a signed procurement decision into a single Testnet grant for the weather trial."""
import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path

from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

from . import shop
from .shop import check

DOCUMENT = Path(__file__).resolve().parents[2] / "docs/desk-approval.json"
APPROVER = "GAWBERL4GGGEFX7NNVTN2J5TU7WDVSHALO2I3X5PBWSEJ3CDP26XY67P"
ORDER_ID = "desk-weather-2601"


def weather(city):
    check(city in ("Seoul", "Istanbul"), "Unsupported location")
    seller = shop.approved_orders()["rail402"]
    return replace(seller, order_id=ORDER_ID, url=f"{seller.url}?city={city}")


def verify(document, order, approver, at):
    """The trusted key and the intended purchase come from outside the document."""
    data = document["payload"]
    check(set(document) == {"payload", "signature"} and re.fullmatch("[0-9a-f]{128}", document["signature"]),
          "Invalid approval format")
    issued, expires = data["issued"], data["expires"]
    check(type(issued) is int and type(expires) is int and issued <= at < expires <= issued + 3600,
          "Approval outside its validity window")
    expected = dict(scope="sorofence.testnet.purchase", decision="approved", order_id=order.order_id,
                    method="GET", url=order.url, quote=order.quote, issued=issued, expires=expires)
    raw = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()
    check(json.dumps(data, sort_keys=True, separators=(",", ":")).encode() == raw, "Unapproved order terms")
    signature = bytes.fromhex(document["signature"])
    key = Keypair.from_public_key(approver)
    try:
        key.verify(raw, signature)
    except BadSignatureError as exc:
        raise ValueError("Wrong approval signature") from exc
    return hashlib.sha256(key.raw_public_key() + signature).hexdigest()


def grant_id(order, at):
    check(order == weather("Seoul"), "Not the approved Testnet order")
    return verify(json.loads(DOCUMENT.read_bytes()), order, APPROVER, at)


def alternative(order):
    if order.order_id == ORDER_ID:
        return weather("Istanbul").url
    return "urn:sorofence:unapproved-report"
