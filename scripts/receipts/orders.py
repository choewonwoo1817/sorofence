"""Offline by default. Verify the external shop, matched payments and lost-response delivery."""
import argparse
import hashlib
import json
from decimal import Decimal
from pathlib import Path

import httpx
from stellar_sdk import Address, FeeBumpTransactionEnvelope, Keypair, TransactionBuilder, scval, xdr
from stellar_sdk.exceptions import BadSignatureError

from . import cost, payment, shop
from .payment import require

ROOT = Path(__file__).resolve().parents[2]
DELIVERY = "221a8e2904aa67cfef720e7e754e701e69dc4fcb57ba557ddec6fb079aa111d6"
IDENTIFIER = "6dea87107b50ad6c078dbd9ec43971ae545979f6315375042f9b96d0ba58e9b5"
SHOP_DIGEST = "9397135aedc5e9550b04b9a6a37ad01eae31385083a54a74e31d83f9b8accd9f"


def load(name, digest):
    return (json.loads((ROOT / "deploy" / f"{name}.json").read_bytes()),
            payment.load_archive(ROOT / "docs" / f"{name}-xdr.json.gz", digest))


def verify_delivery(doc, records):
    payment.verify(doc, records, optimized=True)
    delivery = doc["delivery"]
    body = delivery["body"]
    require(body["tx"]["hash"] == doc["settlement_tx"]["hash"] == body["settlement"]["transaction"]
            and body["receipt"] == doc["receipt"] and body["resource"]["resource"] == doc["resource"]["id"],
            "wrong order or receipt")
    digest = hashlib.sha256(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    require(delivery["method"] == "GET" and delivery["path"] == doc["resource"]["path"] + "/delivery"
            and delivery["status"] == 200 and delivery["original_sha256"] == digest == delivery["recovered_sha256"],
            "delivery mismatch")
    sample = (ROOT / "docs/delivered.json").read_bytes()
    require(hashlib.sha256(sample).hexdigest() == digest, "published response differs from delivery")


def verify_signature(envelope, source):
    signature, = envelope.signatures
    key = Keypair.from_public_key(source)
    require(signature.signature_hint == key.signature_hint(), "wrong signer hint")
    try:
        key.verify(envelope.hash(), signature.signature)
    except BadSignatureError as exc:
        raise ValueError("invalid transaction signature") from exc


def verify_shop(doc, live=False, order=shop.STELLAR):
    quote = doc["quote"]
    approval = shop.approve({"x402Version": 2, "resource": {"url": doc["url"]}, "accepts": [quote]}, order)
    require(doc["intent"] == approval and doc["http"] == [402, 200] and doc["bytes"] > 0, "unexpected order")
    verify_transfer(doc, order)
    if live:
        url = shop.HORIZON + "/transactions/" + doc["transaction"]
        with httpx.Client(timeout=25, follow_redirects=False) as client:
            horizon = client.get(url).raise_for_status().json()
            require(horizon["successful"] is True and all(horizon[k] == doc[k] for k in (
                "ledger", "envelope_xdr", "result_xdr")), "Horizon mismatch")
            operation, = client.get(url + "/operations").raise_for_status().json()["_embedded"]["records"]
            change, = operation["asset_balance_changes"]
            require(matches_change(change, doc["payer"], order), "wrong balance change")


def matches_change(change, payer, order):
    return (change["type"] == "transfer" and change["from"] == payer and change["to"] == order.merchant
            and change.get("asset_code") == "USDC" and change.get("asset_issuer") == shop.USDC.issuer
            and Decimal(change["amount"]) == Decimal(order.amount) / 10_000_000)


def verify_transfer(doc, order):
    """Check payment independently of whether the merchant's HTTP reply reached the buyer."""
    from .trial import authorization

    quote = order.quote
    env = TransactionBuilder.from_xdr(doc["envelope_xdr"], shop.NETWORK)
    require(isinstance(env, FeeBumpTransactionEnvelope) and env.hash_hex() == doc["transaction"], "wrong envelope")
    result = xdr.TransactionResult.from_xdr(doc["result_xdr"]).result
    require(result.code == xdr.TransactionResultCode.txFEE_BUMP_INNER_SUCCESS
            and result.inner_result_pair.result.result.code == xdr.TransactionResultCode.txSUCCESS,
            "unsuccessful recorded payment")
    inner = env.transaction.inner_transaction_envelope
    verify_signature(env, env.transaction.fee_source.account_id)
    verify_signature(inner, inner.transaction.source.account_id)
    require(result.inner_result_pair.transaction_hash.hash == inner.hash(), "inner transaction differs")
    op, = inner.transaction.operations
    call = op.host_function.invoke_contract
    require(op.source is None and call is not None
            and Address.from_xdr_sc_address(call.contract_address).address == quote["asset"]
            and call.function_name.sc_symbol == b"transfer"
            and call.args == [scval.to_address(doc["payer"]), scval.to_address(quote["payTo"]),
                              scval.to_int128(int(quote["amount"]))], "wrong transfer")
    # The facilitator signs the transaction. The payer separately authorizes the exact token call.
    entry, = op.auth
    if doc["payer"].startswith("G"):
        digest, signers = authorization({"envelopeXdr": inner.to_xdr(), "ledger": doc["ledger"]}, doc["payer"])
        signer, = signers
        key = Keypair.from_public_key(doc["payer"])
        require(set(signer) == {"public_key", "signature"} and signer["public_key"] == key.raw_public_key().hex(),
                "wrong payer signer")
        try:
            key.verify(digest, bytes.fromhex(signer["signature"]))
        except BadSignatureError as exc:
            raise ValueError("invalid payer authorization") from exc
    # The smart-account path also checks its session policy and signer in direct.verify.
    return hashlib.sha256(entry.to_xdr_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also require Horizon and current vault state")
    args = parser.parse_args()
    raw = (ROOT / "deploy/stellar-shop.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SHOP_DIGEST, "shop record changed")
    verify_shop(json.loads(raw), args.live)
    print("Stellar shop: 0.01 Testnet USDC transfer. HTTP 402 and 200 observed locally.")
    doc, records = load("order-delivery", DELIVERY)
    verify_delivery(doc, records)
    if args.live:
        payment.check_network(doc, records, rpc=True)
    print("Delivery: six records, one grant spent, 1.5 XLM transferred. Saved HTTP bodies match.")
    doc, records = load("payment-identifier", IDENTIFIER)
    _, _, paid = cost.verify(doc, records, identifier=True)
    if args.live:
        payment.check_network(doc, records, rpc=False)
    for arm, amounts in paid.items():
        print(f"{arm}: {sum(amounts) / 10_000_000:g} XLM to seller")
    print("19 records checked. Payment-ID cache hits are local observations.")
