"""A single dispatching issuer for the Rail402 Testnet translation service."""

import base64
import json
import os
import sys
from dataclasses import replace

from stellar_sdk import TransactionEnvelope

from . import merchant, orders, recovery, shop
from .fulfillment import canonical
from .merchant import digest, signed
from .shop import check

URL = "https://demo.rail402.dev/translate"
LANGUAGES = ("es", "fr", "de")


def translation(lang, batch):
    check(lang in LANGUAGES, "Unknown trial product")
    raw = canonical({"text": "Hello", "to": lang})
    return replace(
        shop.approved_orders()["rail402"], order_id=batch + "-POST-" + digest(raw), url=URL, amount=20_000
    ), raw


def sign(key, data):
    return {"data": data, "signature": key.sign(canonical(data)).hex()}


def terms(owner, workers, order, raw, expiry):
    check(len(workers) == 2 and len({owner, *workers}) == 3, "Distinct keys required")
    check(all(shop.StrKey.is_valid_ed25519_public_key(k) for k in [owner, *workers]), "Bad signer")
    value = json.loads(raw)
    check((order, raw) == translation(value["to"], order.order_id.split("-POST-")[0]), "Different order")
    check(type(expiry) is int, "Integer ledger required")
    return dict(
        domain="sorofence.rail402.testnet.post",
        order=order.order_id,
        method="POST",
        url=URL,
        body=digest(raw),
        quote=order.quote,
        issuer=owner,
        workers=workers,
        expiry=expiry,
    )


def consent(worker, approval):
    check(worker.public_key in approval["data"]["workers"], "Unassigned worker")
    signed(approval, approval["data"]["issuer"])
    return sign(
        worker, {"domain": "sorofence.dispatch", "approval": digest(canonical(approval)), "worker": worker.public_key}
    )


def authorize(approval, choice, expected, ledger):
    check(signed(approval, expected["issuer"]) == expected, "Approval mismatch")
    check(type(ledger) is int and 0 < ledger < expected["expiry"] <= ledger + 60, "Expired approval")
    worker = choice["data"]["worker"]
    check(worker in expected["workers"], "Unassigned worker")
    check(
        signed(choice, worker)
        == dict(domain="sorofence.dispatch", approval=digest(canonical(approval)), worker=worker),
        "Different worker decision",
    )


def dispatch(folder, owner, workers, order, raw, offer, approval, choice, ledger, send):
    """Run in the collector. The caller may exit as soon as it has sent its signed choice."""
    shop.approve(offer, order)
    expiry = approval["data"]["expiry"]
    expected = terms(owner.public_key, workers, order, raw, expiry)
    authorize(approval, choice, expected, ledger)
    # Claim before signing. A crash after this point requires reconciliation, never another payment.
    slot = folder / digest(canonical([owner.public_key, order.order_id]))
    slot.mkdir(mode=0o700)
    if sys.platform != "win32":
        directory = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def save(name, obj):
        recovery.write_once(slot / name, canonical(obj))

    save("claim.json", dict(approval=approval, choice=choice, ledger=ledger))
    token = shop.request_payment(owner, offer, order, expiry)
    envelope = TransactionEnvelope.from_xdr(json.loads(base64.b64decode(token))["payload"]["transaction"], shop.NETWORK)
    entry = merchant.check_transfer(envelope, order, owner.public_key)
    auth = digest(entry.to_xdr_bytes())
    binding = sign(
        owner, dict(approval=digest(canonical(approval)), choice=digest(canonical(choice)), authorization=auth)
    )
    save("binding.json", binding)
    response = send(token)
    save("response.json", response)
    return slot


def read_product(raw, language):
    item = json.loads(raw)
    check(
        isinstance(item, dict)
        and item.get("to") == language
        and isinstance(item.get("text"), str)
        and item["text"].strip()
        and not item.get("error"),
        "Unexpected translation",
    )
    return item


def verify_order(case, issuer, workers, lang, batch):
    order, raw = translation(lang, batch)
    row = case["payment"]
    tx = row["hash"]
    env, fee = merchant.envelope(row)
    check(env.transaction.fee_source.account_id != issuer, "Expected a sponsor")
    auth = orders.verify_transfer(dict(row, payer=issuer, transaction=tx), order)
    response = case["response"]
    check(response["status"] == 200 and response["transaction"] == tx, "Unmatched result")
    product = base64.b64decode(response["body"], validate=True)
    result = read_product(product, lang)
    if lang == LANGUAGES[0]:
        check(case.get("claim") is None, "Unexpected control worker")
        source = "control"
    else:
        claim = case["claim"]
        approval, choice = claim["approval"], claim["choice"]
        expiry = approval["data"]["expiry"]
        expected = terms(issuer, workers, order, raw, expiry)
        authorize(approval, choice, expected, claim["ledger"])
        check(claim["ledger"] <= row["ledger"] <= expiry, "Wrong ledger")
        source = choice["data"]["worker"]
        check(source == workers[LANGUAGES.index(lang) - 1], "Unexpected worker")
        check(
            signed(case["binding"], issuer)
            == dict(approval=digest(canonical(approval)), choice=digest(canonical(choice)), authorization=auth),
            "Payment differs from release",
        )
    check(
        signed(case["receipt"], issuer)
        == dict(transaction=tx, request=digest(raw), response=digest(product), auth=auth, worker=source),
        "Collector receipt mismatch",
    )
    return dict(
        language=lang,
        transaction=tx,
        worker=source,
        fee=fee,
        response=result,
        echoes_input=result["text"] == json.loads(raw)["text"],
        sha256=digest(product),
    )


def example(archive):
    """Return a public example only for an exact, typed input match. No settlement status change."""
    case = archive["cases"]["translation"]
    info = case["offer"]["extensions"]["bazaar"]["info"]
    plan = signed(case["plan"], archive["translation"]["account"]["payer"])
    model = info["input"]
    check(
        model["type"] == "http"
        and model["bodyType"] == "json"
        and model["method"] == plan["method"] == "POST"
        and plan["url"] == URL
        and digest(canonical(model["body"])) == plan["content"],
        "Example input mismatch",
    )
    check(info["output"]["type"] == "json", "Wrong example format")
    return dict(
        source="seller_published_example",
        transaction=case["payment"]["hash"],
        delivery_confirmed=False,
        result=read_product(canonical(info["output"]["example"]), model["body"]["to"]),
    )
