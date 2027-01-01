"""Connect one Soroban order to a pinned x402 shop through a disposable Testnet payer."""
import argparse
import gzip
import hashlib
import json
import os
import sys
import time
from decimal import Decimal
from pathlib import Path

import httpx
from stellar_sdk import Asset, Keypair, Network, Server, TransactionBuilder, scval

from x402_demo.live_testnet import (
    NETWORK_PASSPHRASE,
    RPC_URL,
    _Chain,
    _fund_with_friendbot,
    capability_calls,
    contract_id_from_create_tx,
)
from x402_demo.rpc import policy_to_scval

from . import approval, checkout, fulfillment, shop
from .payment import receipt
from .payment import require as check
from .recovery import Journal, dispatch, reconcile, return_funds, vault_return, write_once

ROOT = Path(__file__).resolve().parents[2]
ASSET = shop.USDC.contract_id(shop.NETWORK)
NETWORK = Network.TESTNET_NETWORK_PASSPHRASE


def quote(order):
    response = httpx.get(order.url, timeout=25, follow_redirects=False)
    check(response.status_code == 402, "No payment challenge")
    offer = shop.header(response, "payment-required")
    return offer, shop.approve(offer, order)


def read_record(tx):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "getTransaction", "params": {"hash": tx}}
    result = httpx.post(RPC_URL, json=payload, timeout=25).raise_for_status().json()["result"]
    check(result["status"] == "SUCCESS" and result["txHash"] == tx, "Settlement unavailable")
    return {k: result[k] for k in ("txHash", "ledger", "createdAt", "status", "envelopeXdr", "resultXdr", "resultMetaXdr")}


def purchase(journal, offer):
    order = journal.order
    price = order.amount
    intent = shop.approve(offer, order)
    signed_order = order.order_id == approval.ORDER_ID
    cap_id = (approval.grant_id(order, int(time.time())) if signed_order else
              hashlib.sha256(b"sorofence.testnet.checkout/" + order.order_id.encode()).hexdigest())
    journal.start_issuance(cap_id)
    if signed_order:
        other, _ = quote(approval.weather("Istanbul"))
    owner, agent, relay = (Keypair.random() for _ in range(3))
    payer = relay.public_key
    server = Server(shop.HORIZON)
    chain = _Chain()
    _fund_with_friendbot(owner.public_key)
    chain.wait_account(owner.public_key)
    # Only the owner obtains test USDC. The relay starts with a zero balance and no DEX path.
    setup = (TransactionBuilder(server.load_account(owner.public_key), NETWORK, base_fee=1000)
             .append_create_account_op(agent.public_key, "10").append_create_account_op(payer, "10")
             .append_change_trust_op(shop.USDC).append_change_trust_op(shop.USDC, source=payer)
             .append_path_payment_strict_receive_op(owner.public_key, Asset.native(), "1", shop.USDC,
                                                    str(Decimal(price) / 10_000_000), [])
             .set_timeout(90).build())
    setup.sign(owner)
    setup.sign(relay)
    funding = setup.hash_hex()
    journal.save("setup", {"payer": payer, "owner": owner.public_key, "hash": funding})
    check(server.submit_transaction(setup)["hash"] == funding, "Wrong setup transaction")
    wasm = json.loads((ROOT / "deploy/purchase-build.json").read_bytes())["policy"]["wasm_sha256"]
    create = chain.build_tx(owner, lambda b: b.append_create_contract_op(
        wasm, owner.public_key, [scval.to_address(owner.public_key), scval.to_address(ASSET)], salt=os.urandom(32)))
    vault = contract_id_from_create_tx(create)
    rows = []
    doc = {"network": "testnet", "owner": owner.public_key, "agent": agent.public_key,
           "payer": payer, "vault": vault, "wasm": wasm, "setup": funding, "intent": intent,
           "transactions": chain.transactions}
    journal.save("vault", doc)

    def submit(method, key, tx, *, release=False):
        index = len(rows)

        def record(txid):
            if release:
                check(journal.route("release") == "release", "Deposit recovery already selected")
            journal.save(f"tx-{index}", txid)

        row = chain.submit_tx(tx, key, kind=method, label=method, before_send=record)
        print(method, row["hash"], flush=True)
        rows.append(read_record(row["hash"]))
        journal.save(f"xdr-{index}", rows[-1])

    def invoke(method, key, params, *, release=False):
        tx = chain.build_tx(key, lambda b: b.append_invoke_contract_function_op(vault, method, params))
        submit(method, key, tx, release=release)

    submit("create", owner, create)
    journal.save("withdrawal", vault_return(owner, vault, price, chain.rpc.latest_ledger()["sequence"] + 17_280))
    invoke("deposit", owner, [scval.to_int128(price)])
    policy = {"active": True, "per_tx_limit": price, "daily_limit": price * 2, "expires_at": 0,
              "allowed_merchants": [payer]}
    invoke("register_agent", owner, [scval.to_address(agent.public_key), policy_to_scval(policy)])
    if signed_order:
        doc["offers"] = [{k: q[k] for k in ("x402Version", "resource", "accepts")} for q in (offer, other)]
        check(approval.grant_id(order, int(time.time())) == cap_id, "Approval changed")
    terms = {"cap_id": cap_id, "intent_hash": intent}
    grant, spend = capability_calls(agent.public_key, payer, price, chain.rpc.latest_ledger()["sequence"] + 100, terms)
    grant[3] = scval.to_address(ASSET)
    invoke("register_capability", owner, grant)
    for resource, reason in ((order.commitment(approval.alternative(order)), 13), (intent, 0), (intent, 12)):
        if reason == 0:
            # Before releasing funds, bind the latest quote and bank an expiry-locked return.
            offer, _ = quote(order)
            expiry = chain.rpc.latest_ledger()["sequence"] + 36
            if signed_order:
                check(approval.grant_id(order, int(time.time())) == cap_id, "Approval changed")
            signed = shop.request_payment(relay, offer, order, expiry)
            journal.bind_authorization(signed)
            return_xdr = return_funds(server.load_account(payer), relay, owner.public_key, order, expiry)
            journal.save("bridge", {"owner": owner.public_key, "payer": payer,
                                    "expiry": expiry, "return_xdr": return_xdr})
        invoke("spend_with_capability", agent, [*spend[:4], scval.to_bytes(bytes.fromhex(resource))],
               release=reason == 0)
        actual = receipt(rows[-1])
        print("Decision", actual["reason"], flush=True)
        check(actual["approved"] == (reason == 0) and actual["reason"] == reason, "Wrong decision")

    _, final_intent = quote(order)
    check(final_intent == intent, "Quote changed")
    check(chain.rpc.latest_ledger()["sequence"] < expiry, "Authorization expired before dispatch")
    if signed_order:
        check(approval.grant_id(order, int(time.time())) == cap_id, "Approval changed")
    journal.save("manifest", doc)
    try:
        dispatch(journal, signed)
    except httpx.TransportError:
        # The facilitator can settle after the connection drops. Only query Horizon from here.
        print("Merchant connection interrupted. Checking the disposable payer.", file=sys.stderr)


def export(journal, payment, out):
    doc = journal.read("manifest")
    body = journal.response()
    order = journal.order
    digest = hashlib.sha256(body).hexdigest()
    doc["shop"] = dict(payment, url=order.url, quote=order.quote, intent=doc["intent"],
                       http=[402, 200], body_sha256=digest, bytes=len(body))
    doc["buyer_copy_sha256"] = digest
    rows = [journal.read(f"xdr-{i}") for i in range(7)]
    checkout.verify(doc, rows, order=order)
    out.mkdir(parents=True, exist_ok=True)
    for name, raw in (("checkout-xdr.json.gz", gzip.compress(json.dumps(rows).encode(), mtime=0)),
                      ("checkout.json", (json.dumps(doc, indent=2) + "\n").encode())):
        path = out / name
        if path.exists():
            check(path.read_bytes() == raw, "Different checkout in output directory")
        else:
            write_once(path, raw)
    return doc["shop"]


def run(order, out, *, buy=False, return_unspent=False, accept_delivery=None):
    check(accept_delivery is None or not (buy or return_unspent), "Delivery requires read-only recovery")
    check(RPC_URL == "https://soroban-testnet.stellar.org" and NETWORK_PASSPHRASE == NETWORK, "Testnet only")
    from . import session

    if order.order_id == session.SESSION_ID:
        check(not return_unspent, "Direct settlement has no relay return")
        return session.run(order, out, start=buy, accept_delivery=accept_delivery)
    journal = Journal(order)
    if buy and not journal.has("approval"):
        old = ROOT / "output/checkout-claims" / journal.path.name
        check(not old.exists(), "Earlier local claim found. Inspect the original receipt.")
        check(not out.exists(), "Fresh checkout needs a new output directory")
        if order.order_id == approval.ORDER_ID:
            check(not (ROOT / "docs/weather-checkout.json.gz").exists(), "Recorded approval already used")
            approval.grant_id(order, int(time.time()))
        offer, _ = quote(order)
        if journal.claim():
            purchase(journal, offer)
    payment = reconcile(journal, return_unspent=return_unspent)
    if isinstance(payment, str):
        print(payment)
        return None
    print("PAID", payment["transaction"])
    if fulfillment.needs_recovery(journal, accept_delivery):
        if not journal.has("manifest"):
            check(accept_delivery is None, "Order history unavailable")
            print("Missing order history. Delivery unconfirmed. Do not pay again.")
            return None
        doc = journal.read("manifest")
        check(doc["payer"] == payment["payer"], "Different order payer")
        checkout.verify_vault(doc, [journal.read(f"xdr-{i}") for i in range(7)], order, payment["ledger"])
        return fulfillment.recover(journal, payment, accept_delivery)
    result = export(journal, payment, out)
    print("Verified buyer copy", journal.path / "response")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--buy-testnet", action="store_true", help="one purchase, or recover an existing order")
    mode.add_argument("--resume", action="store_true", help="reconcile and export without signing or paying")
    mode.add_argument("--return-unspent-testnet", action="store_true", help="return a stopped deposit or an expired unspent release")
    parser.add_argument("--accept-delivery", type=Path, help="verify a private seller-signed file on --resume")
    parser.add_argument("--new-directory", required=True, type=Path, help="public receipt export directory")
    from .session import SESSION_ID, session_order
    choices = {shop.STELLAR.order_id: shop.STELLAR, SESSION_ID: session_order(), **shop.approved_orders(),
               approval.ORDER_ID: approval.weather("Seoul")}
    parser.add_argument("--order", choices=choices, default=shop.STELLAR.order_id)
    args = parser.parse_args()
    if args.accept_delivery is not None and not args.resume:
        parser.error("--accept-delivery requires --resume")
    try:
        result = run(choices[args.order], args.new_directory, buy=args.buy_testnet,
                     return_unspent=args.return_unspent_testnet, accept_delivery=args.accept_delivery)
    except (FileExistsError, FileNotFoundError, ValueError) as error:
        sys.exit(f"Checkout stopped: {error}. Reconcile with --resume and the same --order.")
    except Exception as error:
        sys.exit(f"Checkout stopped ({type(error).__name__}). Use --resume with the same --order.")
    if result is None:
        sys.exit(2)
