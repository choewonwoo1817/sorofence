"""Read-only evidence for sponsored single-signer and threshold x402 purchases."""

import base64
import json
from dataclasses import replace
from decimal import Decimal
from hashlib import sha256

from stellar_sdk import FeeBumpTransactionEnvelope, Keypair, Signer, TransactionBuilder, TransactionEnvelope, scval, xdr

from . import fulfillment, orders, payment, recovery, shop
from .fulfillment import canonical
from .orders import verify_signature
from .shop import check
from .trial import authorization

ARCHIVE = payment.ROOT / "docs/merchant-records.js"
PIN = "cd893894d8567ba99a0e14611aecafb742c5544d6a10560f5ec3d806e1e46799"
CITIES = {"seoul": ("Seoul", "portable"), "busan": ("Busan", "sqlite")}


def digest(raw):
    return sha256(raw).hexdigest()


def load():
    script = ARCHIVE.read_bytes()
    prefix, suffix = b'globalThis.merchantRecords = "', b'";\n'
    check(script.startswith(prefix) and script.endswith(suffix), "Invalid record container")
    raw = base64.b64decode(script[len(prefix) : -len(suffix)], validate=True)
    check(digest(raw) == PIN, "Unexpected merchant record archive")
    return json.loads(raw)


def signed(packet, key):
    Keypair.from_public_key(key).verify(canonical(packet["data"]), bytes.fromhex(packet["signature"]))
    return packet["data"]


def terms(name, batch):
    seller = shop.approved_orders()["rail402"]
    if name == "translation":
        body = canonical({"text": "Hello", "to": "tr"})
        return replace(
            seller, order_id=batch + "-POST-" + digest(body), url="https://demo.rail402.dev/translate", amount=20000
        )
    city, suffix = CITIES[name]
    return replace(seller, order_id=batch + "-" + suffix, url=seller.url + "?city=" + city)


def envelope(row):
    env = TransactionBuilder.from_xdr(row["envelope_xdr"], shop.NETWORK)
    result = xdr.TransactionResult.from_xdr(row["result_xdr"])
    fee = result.fee_charged.int64
    check(
        env.hash_hex() == row.get("hash", row.get("transaction"))
        and type(row["ledger"]) is int
        and row["ledger"] > 0
        and fee == int(row.get("fee_charged", fee)) > 0,
        "Wrong receipt",
    )
    if isinstance(env, FeeBumpTransactionEnvelope):
        inner = env.transaction.inner_transaction_envelope
        verify_signature(env, env.transaction.fee_source.account_id)
        pair = result.result.inner_result_pair
        check(
            result.result.code == xdr.TransactionResultCode.txFEE_BUMP_INNER_SUCCESS
            and pair
            and pair.result.result.code == xdr.TransactionResultCode.txSUCCESS
            and pair.transaction_hash.hash == inner.hash(),
            "Fee bump failed",
        )
    else:
        inner = env
        check(result.result.code == xdr.TransactionResultCode.txSUCCESS, "Unsuccessful setup")
    verify_signature(inner, inner.transaction.source.account_id)
    return env, fee


def setup(row, payer, workers, funding):
    env, fee = envelope(row)
    check(isinstance(env, TransactionEnvelope) and env.transaction.source.account_id == payer, "Different owner")
    trust, swap, *options = env.transaction.operations
    check(
        all(op.source is None for op in env.transaction.operations)
        and trust.asset == shop.USDC
        and swap.dest_asset == shop.USDC
        and Decimal(swap.dest_amount) == Decimal(funding)
        and swap.send_asset.is_native()
        and Decimal(swap.send_max) == 1
        and swap.destination.account_id == payer
        and not swap.path,
        "Wrong test funding",
    )
    check(len(options) == len(workers) and len(set([payer, *workers])) == 1 + len(workers), "Unexpected signers")
    if workers:
        a, b = options
        check(
            a.signer == Signer.ed25519_public_key(workers[0], 1)
            and b.signer == Signer.ed25519_public_key(workers[1], 1)
            and (b.master_weight, b.low_threshold, b.med_threshold, b.high_threshold) == (2, 3, 3, 3),
            "Wrong signer weights",
        )
    return fee


def check_transfer(env, order, payer):
    (op,) = env.transaction.operations
    (entry,) = op.auth
    fn = op.host_function.invoke_contract
    check(
        op.source is None
        and fn
        and fn.contract_address == scval.to_address(order.quote["asset"]).address
        and fn.function_name.sc_symbol == b"transfer"
        and fn.args == [scval.to_address(payer), scval.to_address(order.merchant), scval.to_int128(order.amount)],
        "Different asset transfer",
    )
    return entry


def check_choice(env, order, payer, worker, ledger):
    entry = check_transfer(env, order, payer)
    payload, signers = authorization({"ledger": ledger, "envelopeXdr": env.to_xdr()}, payer)
    keys = sorted((Keypair.from_public_key(k) for k in (payer, worker)), key=lambda key: key.raw_public_key())
    for signer, key in zip(signers, keys, strict=True):
        check(
            set(signer) == {"public_key", "signature"} and signer["public_key"] == key.raw_public_key().hex(),
            "Different worker",
        )
        key.verify(payload, bytes.fromhex(signer["signature"]))
    return payload, entry


def content(observation, city):
    raw = base64.b64decode(observation["body"], validate=True)
    check(observation["status"] == 200 and digest(raw) == observation["sha256"], "Invalid response digest")
    result = json.loads(raw)
    check(
        isinstance(result, dict)
        and result.get("city") == city
        and type(result.get("temperature")) in (int, float)
        and -100 < result["temperature"] < 100
        and isinstance(result.get("conditions"), str)
        and result["conditions"].strip()
        and not result.get("error"),
        "Wrong weather response",
    )
    return raw


def control(bundle, city):
    ticket = bundle["ticket"]
    payer = ticket["data"]["payer"]
    t = signed(ticket, payer)
    order = terms(city, t["order"].rsplit("-", 1)[0])
    check(
        t["domain"] == "SoroFence.external.delivery.testnet.1"
        and t["network"] == "stellar:testnet"
        and t["receiver"] != payer
        and t["order"] == order.order_id
        and t["url"] == order.url
        and t["quote"] == order.quote
        and t["intent"] == order.commitment(),
        "Wrong reference order",
    )
    result = signed(bundle["packet"], t["receiver"])
    check(result["approval"] == digest(canonical(ticket)), "Different approval")
    row = result["payment"]
    check(row["payer"] == payer and orders.verify_transfer(row, order) == t["authorization"], "Invalid earlier payment")
    env, fee = envelope(row)
    check(env.transaction.fee_source.account_id != payer and fee == bundle["sponsor_fee"], "Wrong control fee")
    return row, fee, content(result, CITIES[city][0])


def check_case(case, order, payer, workers, index):
    intent = shop.approve(case["offer"], order)
    row = case["payment"]
    env, fee = envelope(row)
    check(
        isinstance(env, FeeBumpTransactionEnvelope) and env.transaction.fee_source.account_id != payer, "Not sponsored"
    )
    ledger = row["ledger"]
    worker = workers[index]
    payload, entry = check_choice(env.transaction.inner_transaction_envelope, order, payer, worker, ledger)
    creds = entry.credentials.address_v2
    expiry = creds.signature_expiration_ledger.uint32
    auth = digest(entry.to_xdr_bytes())
    sims = case.get("preflight", case.get("simulations"))
    check(
        len(sims) == 2 and all(s["success"] is True and not s["error"] and s["ledger"] <= ledger for s in sims),
        "Preflight mismatch",
    )
    if "failed" in case:
        plan = signed(case["plan"], payer)
        check(
            case["intent"] == intent
            and plan
            == dict(
                method="POST",
                content=order.order_id.split("-POST-")[1],
                url=order.url,
                expiry=expiry,
                auth=auth,
                worker=worker,
                header=case["recover-request"]["header"],
            )
            and case["recover-request"] == dict(tx=row["hash"], header=plan["header"], content=plan["content"])
            and "payment-identifier" in case["offer"]["extensions"]
            and case["dispatch"]["application_bytes_read"] == 0
            and case["failed"] == {"status": 402}
            and "response" not in case,
            "Different retry request or outcome",
        )
    else:
        check(
            case["request"]
            == dict(intent=intent, worker=worker, expiry=expiry, signed_auth=auth, nonce=creds.nonce.int64),
            "Wrong order terms",
        )
        alt = TransactionEnvelope.from_xdr(case["after"]["alternative"], shop.NETWORK)
        other, _ = check_choice(alt, order, payer, workers[1 - index], ledger)
        sim = case["after"]["simulation"]
        check(
            payload == other
            and not sim["success"]
            and sim["error"] == "HostError: Error(Auth, ExistingValue)"
            and ledger <= sim["ledger"] < expiry,
            "Different authorization or alternate outcome",
        )
    return fee, creds.nonce.int64


def verify(archive, live=False):
    reports = []
    seen = set()
    baseline = archive["controls"]["seoul"]["ticket"]["data"]["payer"]
    setup_fee = setup(archive["control_setup"], baseline, [], "0.003")
    receipts = [archive["control_setup"]]
    accounts = {baseline: {"fee": setup_fee, "payments": []}}
    for i, name in enumerate(("seoul", "busan", "translation")):
        source = archive["translation" if name == "translation" else "weather"]
        doc = source["account"]
        payer = doc["payer"]
        check(doc["network"] == "stellar:testnet" and len(doc["workers"]) == 2, "Expected two Testnet workers")
        if i != 1:
            check(payer not in accounts, "Reused payer")
            fee = setup(source["setup"], payer, doc["workers"], "0.006" if i == 2 else "0.003")
            accounts[payer] = {"fee": fee, "payments": []}
            receipts.append(source["setup"])
        case = archive["cases"][name]
        row = case["payment"]
        order = terms(name, doc["batch"])
        fee, nonce = check_case(case, order, payer, doc["workers"], i % 2)
        check((payer, nonce) not in seen and source["setup"]["ledger"] < row["ledger"], "Wrong payment order")
        seen.add((payer, nonce))
        accounts[payer]["payments"].append(row["hash"])
        receipts.append(row)
        report = dict(
            order=name,
            transaction=row["hash"],
            payer=payer,
            units=order.amount,
            sponsor_stroops=fee,
            setup_stroops=accounts[payer]["fee"],
            worker=doc["workers"][i % 2],
        )
        if name in CITIES:
            ref, cost, body = control(archive["controls"][name], name)
            check(
                ref["payer"] == baseline and body == content(case["response"], CITIES[name][0]), "Not a matched product"
            )
            receipts.append(ref)
            accounts[baseline]["payments"].append(ref["transaction"])
            report.update(
                status="received",
                control=ref["transaction"],
                control_stroops=cost,
                sponsor_delta=fee - cost,
                bytes=len(body),
            )
        else:
            report.update(status="paid_delivery_unconfirmed", retry_http=case["failed"]["status"])
        reports.append(report)
    txs = [dict(hash=r.get("hash", r.get("transaction")), ledger=r["ledger"]) for r in receipts]
    check(len({t["hash"] for t in txs}) == len(txs) == 8, "Missing or repeated transactions")
    if live:
        payment.check_network(
            {"transactions": txs},
            [dict(envelopeXdr=r["envelope_xdr"], resultXdr=r["result_xdr"]) for r in receipts],
            rpc=False,
        )
        for report in reports:
            payer = report["payer"]
            if accounts[payer].get("checked"):
                continue
            history = recovery.read_horizon(f"/accounts/{payer}/operations?include_failed=true&limit=100")["_embedded"][
                "records"
            ]
            hashes = [op["transaction_hash"] for op in history if op["type"] == "invoke_host_function"]
            check(len(history) < 100 and hashes == accounts[payer]["payments"], "Unexpected payer history")
            accounts[payer]["checked"] = True
    return dict(transactions=len(txs), live=live, single_setup_stroops=setup_fee, orders=reports)


def products(archive, result, incoming=None):
    """Keep accepted service separate from the original HTTP observation."""
    files = {name + ".json": content(archive["cases"][name]["response"], city) for name, (city, _) in CITIES.items()}
    doc = archive["translation"]["account"]
    order = terms("translation", doc["batch"])
    row = result["orders"][-1]
    ref = dict(
        domain="sorofence.testnet.redelivery",
        order=order.order_id,
        intent=order.commitment(),
        transaction=row["transaction"],
        payer=doc["payer"],
        merchant=order.merchant,
        method="POST",
        url=order.url,
        body_sha256=archive["cases"]["translation"]["plan"]["data"]["content"],
    )
    files["translation-request.json"] = canonical(ref)
    if incoming is not None:
        with incoming.open("rb") as inp:
            raw = inp.read(131073)
        check(len(raw) <= 131072, "Delivery packet too large")
        body = fulfillment.verify_delivery(order, ref, json.loads(raw))
        product = json.loads(body)
        check(
            isinstance(product, dict)
            and product.get("to") == "tr"
            and isinstance(product.get("text"), str)
            and product["text"].strip(),
            "Wrong language or empty translation",
        )
        files["translation.json"] = body
        files["seller-proof.json"] = raw
        row["status"] = "seller_signed_delivery"
    result["received"] = sum(x["status"] in {"received", "seller_signed_delivery"} for x in result["orders"])
    result["review"] = sum(x["status"] == "paid_delivery_unconfirmed" for x in result["orders"])
    files["reconciliation.json"] = canonical(result)
    return files
