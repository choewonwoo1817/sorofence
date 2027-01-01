"""Conditional Stellar Testnet payments for public reports up to 32 bytes."""

import hashlib
import secrets
from decimal import Decimal

from stellar_sdk import Account, Keypair, Payment, SignerKey, TransactionBuilder, TransactionEnvelope, xdr

from . import merchant, relay, shop
from .fulfillment import canonical
from .shop import check


def offer(seller, body, terms):
    """The seller retains the opening until the collector has a signed purchase."""
    check(type(body) is bytes and 0 < len(body) <= 32, "Expected 1-32 public bytes")
    opening = secrets.token_bytes(32) + body
    data = dict(terms=terms, commitment=merchant.digest(opening), size=len(body))
    return relay.sign(seller, data), opening


def build(quote, expected):
    data = merchant.signed(quote, expected["seller"])
    check(data["terms"] == expected and 0 < data["size"] <= 32, "Offer mismatch")
    check(len({expected[k] for k in ("buyer", "seller", "worker")}) == 3, "Distinct accounts required")
    check(
        expected["network"] == "stellar:testnet"
        and expected["amount"] == "0.001"
        and expected["asset"] == shop.USDC.contract_id(shop.NETWORK),
        "Unexpected terms",
    )
    check(expected["route"] in ("direct", "conditional"), "Unknown route")
    builder = TransactionBuilder(Account(expected["buyer"], expected["sequence"] - 1), shop.NETWORK, base_fee=1000)
    builder.append_payment_op(expected["seller"], shop.USDC, expected["amount"])
    builder.add_extra_signer(expected["worker"])
    if expected["route"] == "conditional":
        builder.add_extra_signer(SignerKey.sha256_hash(bytes.fromhex(data["commitment"])))
    return (
        builder.add_hash_memo(hashlib.sha256(canonical(quote)).digest()).add_time_bounds(0, expected["expiry"]).build()
    )


def validate(envelope, quote, expected, *, settled):
    check(envelope.hash() == build(quote, expected).hash(), "Unexpected approved transaction")
    protected = expected["route"] == "conditional"
    check(len(envelope.signatures) == 2 + int(settled and protected), "Unexpected signatures")
    for party, signature in zip(("buyer", "worker"), envelope.signatures[:2], strict=True):
        key = Keypair.from_public_key(expected[party])
        check(signature.signature_hint == key.signature_hint(), "Wrong key")
        key.verify(envelope.hash(), signature.signature)
    if settled and protected:
        sig = envelope.signatures[2]
        value = sig.signature
        check(
            merchant.digest(value) == quote["data"]["commitment"]
            and sig.signature_hint == bytes.fromhex(quote["data"]["commitment"])[-4:]
            and len(value) == 32 + quote["data"]["size"],
            "Invalid report opening",
        )
        return value[32:]
    return None


def complete(partial, quote, expected, opening):
    check(expected["route"] == "conditional", "Expected conditional order")
    tx = TransactionEnvelope.from_xdr(partial, shop.NETWORK)
    validate(tx, quote, expected, settled=False)
    check(merchant.digest(opening) == quote["data"]["commitment"], "Content changed")
    tx.sign_hashx(opening)
    validate(tx, quote, expected, settled=True)
    return tx


def settle(row):
    tx = TransactionEnvelope.from_xdr(row["envelope_xdr"], shop.NETWORK)
    result = xdr.TransactionResult.from_xdr(row["result_xdr"])
    check(
        row["hash"] == tx.hash_hex()
        and row["ledger"] > 0
        and result.result.code == xdr.TransactionResultCode.txSUCCESS
        and result.fee_charged.int64 == int(row["fee_charged"]) > 0,
        "Invalid settlement",
    )
    return tx, result.fee_charged.int64


def recover(row, quote, expected):
    tx, fee = settle(row)
    return validate(tx, quote, expected, settled=True), fee


def refund(row, original, seller, buyer):
    tx, fee = settle(row)
    merchant.verify_signature(tx, seller)
    (op,) = tx.transaction.operations
    check(
        tx.transaction.source.account_id == seller
        and isinstance(op, Payment)
        and op.source is None
        and op.destination.account_id == buyer
        and op.asset == shop.USDC
        and Decimal(op.amount) == Decimal("0.001")
        and tx.transaction.memo.memo_hash == bytes.fromhex(original),
        "Unrelated refund",
    )
    return fee
