"""Verify the order grant, relay funding, external purchase and recorded buyer digest."""
import argparse
import hashlib
import json
from pathlib import Path

from stellar_sdk import Address, CreateAccount, xdr

from . import approval, orders, payment, shop
from .payment import receipt, transfers
from .payment import require as check
from .shop import STELLAR, approved_orders

ROOT = Path(__file__).resolve().parents[2]
ASSET = STELLAR.quote["asset"]
ARCHIVE = "e49188ce95d31c38a7f7050e8fb6834de2a05ae5afa4256d51c5c0fc22ad3c24"
MANIFEST = "c344a8db2c3eb44ea9a57e23169f145d33a34adef15de9cfa63fc65fced14731"


def load():
    raw = (ROOT / "deploy/checkout.json").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == MANIFEST, "Record changed")
    return json.loads(raw), payment.load_archive(ROOT / "docs/checkout-xdr.json.gz", ARCHIVE)


def policy_wasm():
    return json.loads((ROOT / "deploy/purchase-build.json").read_bytes())["policy"]["wasm_sha256"]


def vault_args(tx, record, signer, vault, method, asset):
    """Check the same signed vault operations in the XLM and USDC trials."""
    env, host = payment.signed_operation(tx, record, signer)
    payment.verified_metadata(record)
    if method == "create":
        create = host.create_contract_v2
        check(create is not None and payment.contract_id_from_create_tx(env) == vault
              and create.executable.wasm_hash.hash.hex() == policy_wasm()
              and [payment.decode(v) for v in create.constructor_args] == [signer, asset], "Wrong vault")
        return []
    call = host.invoke_contract
    check(call is not None and Address.from_xdr_sc_address(call.contract_address).address == vault
          and call.function_name.sc_symbol.decode() == method, "Wrong call")
    return [payment.decode(v) for v in call.args]


def verify(doc, records, live=False, order=STELLAR):
    shop = doc["shop"]
    check(shop["payer"] == doc["payer"] and doc["intent"] == shop["intent"]
          and shop["body_sha256"] == doc["buyer_copy_sha256"], "Order link mismatch")
    verify_vault(doc, records, order, shop["ledger"])
    orders.verify_shop(shop, live=live, order=order)
    if live:
        payment.check_network(doc, records, rpc=False)


def verify_vault(doc, records, order, end_ledger):
    amount = order.amount
    owner, agent, relay, vault = (doc[k] for k in ("owner", "agent", "payer", "vault"))
    check(len(set((owner, agent, relay, order.merchant))) == 4, "Distinct actors required")
    check(doc["network"] == "testnet" and doc["intent"] == order.commitment(), "Order link mismatch")
    kinds = ["create", "deposit", "register_agent", "register_capability"] + ["spend_with_capability"] * 3
    check(doc["wasm"] == policy_wasm(), "Wrong checkout build")
    policy = {"active": True, "allowed_merchants": [relay], "daily_limit": amount * 2,
              "expires_at": 0, "per_tx_limit": amount}
    last = 0
    for i, (kind, tx, record) in enumerate(zip(kinds, doc["transactions"], records, strict=True)):
        check(tx["kind"] == kind and last < tx["ledger"] < end_ledger, "Order history mismatch")
        last = tx["ledger"]
        params = vault_args(tx, record, owner if i < 4 else agent, vault, kind, ASSET)
        moves = [(topics[1], topics[2], value) for topics, value in transfers(record, ASSET)]
        expected_moves = {1: [(owner, vault, amount)], 5: [(vault, relay, amount)]}
        check(moves == expected_moves.get(i, []), "Unexpected USDC transfer")
        if kind == "create":
            continue
        if i == 1:
            expected = [amount]
        elif i == 2:
            expected = [agent, policy]
        elif i == 3:
            cap, expiry = params[0], params[5]
            if order.order_id == approval.ORDER_ID:
                accepted, other = doc["offers"]
                shop.approve(accepted, order)
                shop.approve(other, approval.weather("Istanbul"))
                check(cap == approval.grant_id(order, int(record["createdAt"])), "Approval and grant differ")
            expected = [cap, agent, relay, ASSET, amount, expiry, doc["intent"]]
        else:
            expected = [agent, relay, amount, cap, order.commitment(approval.alternative(order)) if i == 4 else doc["intent"]]
            decision = receipt(record)
            check(tx["ledger"] <= expiry and decision["reason"] == (13, 0, 12)[i-4]
                  and decision["approved"] is (i == 5) and decision["spent_today"] == (0 if i == 4 else amount),
                  "Wrong decision")
        check(params == expected, "Wrong parameters")


def browser(live=False):
    records = payment.load_archive(ROOT / "docs/browser-xdr.json.gz",
                                "cc7543813e8a882983f49721f522aebf846037077cf8f7d8025a3246675077e0")
    check(len(records) == 8, "Browser run incomplete")
    ledger = [r["ledger"] for r in records]
    check(ledger == list(range(6509704, 6509712)), "Unexpected browser ledgers")
    txs = [{"hash": r["txHash"], "ledger": r["ledger"]} for r in records]
    vault, grant = receipt(records[1]), receipt(records[4])
    check(grant["token"] == payment.XLM and grant["max_amount"] == 15_000_000, "Wrong browser grant")
    agent, merchant = grant["agent"], grant["merchant"]
    funding = records[0]
    env = payment.TransactionEnvelope.from_xdr(funding["envelopeXdr"], payment.NETWORK)
    owner = env.transaction.source.account_id
    orders.verify_signature(env, owner)
    result = xdr.TransactionResult.from_xdr(funding["resultXdr"]).result
    check(funding["status"] == "SUCCESS" and env.hash_hex() == funding["txHash"]
          and result.code == xdr.TransactionResultCode.txSUCCESS and len(result.results) == 2
          and len(xdr.TransactionMeta.from_xdr(funding["resultMetaXdr"]).v4.operations) == 2
          and len({agent, merchant, owner}) == 3, "Wrong browser funding")
    for op, dest in zip(env.transaction.operations, [agent, merchant], strict=True):
        check(isinstance(op, CreateAccount) and op.destination == dest and op.source is None
              and op.starting_balance == "10", "Wrong browser account")
    check(grant["active"] is True and grant["expiry_ledger"] >= ledger[-1], "Invalid grant lifetime")
    for i, kind in enumerate(["create", "deposit", "register_agent", "register_capability"], 1):
        args = vault_args(txs[i], records[i], owner, vault, kind, payment.XLM)
        moves = transfers(records[i], payment.XLM)
        check(moves == ([(["transfer", owner, vault, "native"], 200_000_000)] if i == 2 else []),
              "Wrong browser deposit")
        if kind == "create":
            continue
        if i == 2:
            expected = [200_000_000]
        elif i == 3:
            expected = [agent, {"active": True, "allowed_merchants": [merchant], "daily_limit": 150_000_000,
                                "expires_at": 0, "per_tx_limit": 15_000_000}]
        else:
            cap_id = args[0]
            expected = [cap_id, agent, merchant, payment.XLM, 15_000_000, grant["expiry_ledger"], grant["intent_hash"]]
        check(args == expected, "Wrong browser setup")
    for index, record in enumerate(records[5:]):
        args = vault_args(txs[index + 5], record, agent, vault, "spend_with_capability", payment.XLM)
        check(len(args) == 5 and args[:4] == [agent, merchant, 15_000_000, cap_id] and
              (args[-1] == grant["intent_hash"]) == (index != 0), "Wrong browser request")
        decision = receipt(record)
        check(decision["reason"] == (13, 0, 12)[index] and decision["approved"] is (index == 1),
              "Unexpected browser outcome")
        moves = transfers(record, payment.XLM)
        check(moves == ([(["transfer", vault, grant["merchant"], "native"], 15_000_000)] if index == 1 else []),
              "Browser transfer differs")
    if live:
        payment.check_network({"transactions": txs}, records, rpc=False)


SELLERS = "09771e8d454cbf9c3e7aeba91915db322fac153ff4a5dde79477c533ba5c3f22"


def seller_trials(live=False):
    approvals = approved_orders()
    trials = payment.load_archive(ROOT / "docs/seller-checkouts.json.gz", SELLERS)
    check(trials.keys() == approvals.keys(), "Incomplete seller set")
    for field in ("payer", "owner", "vault", "agent"):
        check(len({doc[field] for doc, _ in trials.values()}) == len(trials), "Reused checkout identity")
    for name, order in approvals.items():
        doc, records = trials[name]
        verify(doc, records, live=live, order=order)
    return trials


WEATHER = "b6f24b7676c2e3aacff6e5aeff2a6df8b963882e95c457d541ee700cffd85f3a"


def verify_weather(live=False):
    from .recovery import read_horizon

    bundle = payment.load_archive(ROOT / "docs/weather-checkout.json.gz", WEATHER)
    doc, records = bundle["checkout"], bundle["records"]
    order = approval.weather("Seoul")
    verify(doc, records, live=live, order=order)
    sale = doc["shop"]
    check(bundle["buyer_observation"] == dict(city="Seoul", resume_transaction=sale["transaction"],
                                              resume_sha256=sale["body_sha256"]), "Buyer observation differs")
    check(len(bytes.fromhex(sale["body_sha256"])) == 32 and sale["bytes"] == 54, "Wrong response digest or size")
    if live:
        rows = read_horizon(f"/accounts/{doc['payer']}/operations?order=asc&limit=100")["_embedded"]["records"]
        payments = [op["transaction_hash"] for op in rows if op["transaction_successful"]
                    for change in (op.get("asset_balance_changes") or [])
                    if orders.matches_change(change, doc["payer"], order)]
        check(len(rows) < 100 and payments == [sale["transaction"]], "Expected one matching seller transfer")
    print("Rail402: one signed approval, Istanbul denied, Seoul funded, reuse denied. Seller paid once:",
          sale["transaction"])
    return doc, records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also query Stellar Testnet Horizon")
    args = parser.parse_args()
    from .desk import verify_desk
    from .direct import verify_session

    verify_weather(args.live)
    verify_desk(args.live)
    verify_session(args.live)
    verify(*load(), live=args.live)
    print("Seven vault transactions and external payment verified. Buyer copy matches the recorded digest.")
    for name, (doc, _) in seller_trials(args.live).items():
        sale = doc["shop"]
        print(name, sale["quote"]["amount"], "Testnet USDC base units", sale["transaction"])
    browser(args.live)
    print("Browser run verified. Alternate order refused, 1.5 XLM transferred, retry refused.")
