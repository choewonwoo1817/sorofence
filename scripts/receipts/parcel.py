"""Two independent Stellar workers can settle one pre-positioned public file."""

import base64
import secrets
import subprocess

from . import merchant, parcel_market, public_result, relay
from .shop import check

MAX = 32 * 1024 * 1024
FORMAT = "sorofence.public-file.aes256gcm"


def cipher(mode, key, nonce, data):
    check(len(key) == 32 and len(nonce) == 12, "Invalid file key or nonce")
    result = subprocess.run(
        ["node", parcel_market.CIPHER, mode], input=key + nonce + data, capture_output=True, timeout=45
    )
    check(result.returncode == 0, "Cannot authenticate file")
    return result.stdout


def offer(seller, body, terms):
    check(0 < len(body) <= MAX and seller.public_key == terms["seller"], "Invalid file offer")
    key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    blob = nonce + cipher("encrypt", key, nonce, body)
    file = dict(format=FORMAT, size=len(body), digest=merchant.digest(body), sealed=merchant.digest(blob))
    opening = secrets.token_bytes(32) + key
    quotes = [
        relay.sign(
            seller, dict(terms=dict(terms, worker=worker, file=file), commitment=merchant.digest(opening), size=32)
        )
        for worker in terms["workers"]
    ]
    return dict(blob=base64.b64encode(blob).decode("ascii"), quotes=quotes), opening


def inspect(packet, expected):
    """Validate both alternatives against the buyer's terms before signing or recovering."""
    a, b = packet["quotes"]
    check(len(packet["blob"]) <= 4 * ((MAX + 30) // 3), "Oversize file")
    blob = base64.b64decode(packet["blob"], validate=True)
    first = merchant.signed(a, expected["seller"])
    file = first["terms"]["file"]
    check(
        file["format"] == FORMAT
        and file["digest"] == expected["topic"]
        and type(file["size"]) is int
        and 0 < file["size"] <= MAX
        and len(blob) == file["size"] + 28
        and merchant.digest(blob) == file["sealed"],
        "Wrong sealed file",
    )
    workers = expected["workers"]
    check(len({expected["buyer"], expected["seller"], *workers}) == 4, "Distinct accounts required")
    check(
        len(workers) == 2
        and workers[0] != workers[1]
        and expected["route"] == "conditional"
        and type(expected["expiry"]) is int
        and expected["expiry"] > 0
        and type(expected["sequence"]) is int
        and expected["sequence"] > 0,
        "Invalid order",
    )
    for worker, signed in zip(workers, (a, b), strict=True):
        data = signed["data"]
        check(data["size"] == 32 and data["commitment"] == first["commitment"], "Different unlock conditions")
        public_result.build(signed, dict(expected, file=file, worker=worker))
    return blob, file


def order_terms(packet):
    terms = packet["quotes"][0]["data"]["terms"]
    return {k: v for k, v in terms.items() if k not in ("worker", "file")}


def recover(packet, receipt):
    blob, file = inspect(packet, order_terms(packet))
    for quote in packet["quotes"]:
        terms = quote["data"]["terms"]
        if public_result.build(quote, terms).hash_hex() != receipt["hash"]:
            continue
        key, fee = public_result.recover(receipt, quote, terms)
        body = cipher("decrypt", key, blob[:12], blob[12:])
        check(len(body) == file["size"] and merchant.digest(body) == file["digest"], "Wrong file")
        return body, fee
    raise ValueError("Payment unrelated to this file")
