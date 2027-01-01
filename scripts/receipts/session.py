"""Disposable Testnet session. The smart account is the payer in the x402 transfer."""
import base64
import gzip
import json
import os
import time
from dataclasses import replace
from decimal import Decimal

from stellar_sdk import Asset, Keypair, Server, TransactionBuilder, auth, scval, xdr

from sorofence_core.zk_budget import commit_budget, prove_zk_budget_spend
from x402_demo.live_testnet import _Chain, _fund_with_friendbot, contract_id_from_create_tx

from . import direct, payment, shop
from .recovery import Journal, dispatch, write_once
from .shop import NETWORK, check

SESSION_ID = "session-direct"


def session_order():
    return replace(shop.approved_orders()["mooring"], order_id=SESSION_ID)


def proof_args(order, owner, vault, account, blinding, day):
    intent = bytes.fromhex(order.commitment())
    proof = prove_zk_budget_spend(
        contract=vault, agent=owner, merchant=account, intent_hash=intent, day=day,
        limit_units=100, blinding=blinding, spent_before_units=0, spend_amount_units=10, bit_width=16,
    )
    bits = [scval.to_struct({k: scval.to_bytes(bytes.fromhex(v)) for k, v in bit.items()})
            for bit in proof.to_hex_dict()["bits"]]
    return [scval.to_address(owner), scval.to_address(account), scval.to_uint32(10),
            scval.to_bytes(intent), scval.to_struct({"bits": scval.to_vec(bits)})]


def session_policy(order, expiry):
    return scval.to_struct({
        "active": scval.to_bool(True),
        "allowed_merchants": scval.to_vec([scval.to_address(order.merchant)]),
        "allowed_token": scval.to_address(order.quote["asset"]),
        "daily_limit": scval.to_int128(order.amount),
        "expires_at": scval.to_uint64(expiry),
        "per_tx_limit": scval.to_int128(order.amount),
    })


def buy(journal, uploads):
    from .runner import quote, read_record

    order = journal.order
    check(order == session_order() and order.amount == 10_000, "Expected pinned session order")
    quote(order)
    signer, session = Keypair.random(), Keypair.random()
    owner, token = signer.public_key, order.quote["asset"]
    chain = _Chain()
    _fund_with_friendbot(owner)
    chain.wait_account(owner)
    server = Server(shop.HORIZON)
    setup = (TransactionBuilder(server.load_account(owner), NETWORK, base_fee=1000)
             .append_change_trust_op(shop.USDC)
             .append_path_payment_strict_receive_op(owner, Asset.native(), "1", shop.USDC,
                                                    str(Decimal(order.amount) / 10_000_000), [])
             .set_timeout(90).build())
    setup.sign(signer)
    journal.save("funding", setup.hash_hex())
    check(server.submit_transaction(setup)["hash"] == setup.hash_hex(), "Testnet funding mismatch")
    rows = list(uploads)

    def submit(tx, label):
        slot = len(rows)
        result = chain.submit_tx(tx, signer, kind=label, label=label,
                                 before_send=lambda digest: journal.save(f"tx-{slot}", digest))
        print(label, result["hash"], flush=True)
        row = read_record(result["hash"])
        rows.append(row)
        return payment.receipt(row)

    def deploy(digest, args):
        tx = chain.build_tx(signer, lambda b: b.append_create_contract_op(digest, owner, args, salt=os.urandom(32)))
        address = contract_id_from_create_tx(tx)
        check(submit(tx, "create") == address, "Unexpected contract address")
        return address

    def call(contract, method, args):
        tx = chain.build_tx(signer, lambda b: b.append_invoke_contract_function_op(contract, method, args))
        if contract == wallet:
            op = tx.transaction.operations[0]
            root = xdr.SorobanAuthorizedInvocation(xdr.SorobanAuthorizedFunction(
                xdr.SorobanAuthorizedFunctionType.SOROBAN_AUTHORIZED_FUNCTION_TYPE_CONTRACT_FN,
                contract_fn=op.host_function.invoke_contract), [])
            expiry = chain.rpc.latest_ledger()["sequence"] + 45
            op.auth = [auth.authorize_invocation(shop.account_signer(signer), wallet, expiry, root, NETWORK)]
        return submit(tx, method)

    addr, u32 = scval.to_address, scval.to_uint32
    contracts = json.loads((direct.ROOT / "deploy/release.json").read_bytes())
    wallet = deploy(payment.receipt(uploads[1]), [scval.to_bytes(signer.raw_public_key())])
    journal.save("wallet", wallet)
    vault = deploy(payment.receipt(uploads[0]), [addr(owner), addr(token)])
    registry = deploy(contracts["immune_registry"]["wasm_sha256"], [addr(owner), u32(2), u32(17280)])
    call(vault, "set_immune_registry", [addr(registry)])
    call(wallet, "set_immune_registry", [addr(registry)])
    call(vault, "deposit", [addr(owner), scval.to_int128(order.amount)])
    commitment, salt = commit_budget(100)
    call(vault, "register_zk_agent", [addr(owner), scval.to_bytes(commitment), scval.to_int128(1000), u32(20),
                                      scval.to_vec([addr(wallet)]), scval.to_uint64(0)])
    args = proof_args(order, owner, vault, wallet, salt, int(rows[-1]["createdAt"]) // 86400)
    check(call(vault, "spend_with_zk_proof", args)["approved"] is True, "Budget refused funding")
    check(call(vault, "spend_with_zk_proof", args)["reason"] == 9, "Unexpected replay outcome")
    call(wallet, "add_session_key", [scval.to_bytes(session.raw_public_key()),
                                     session_policy(order, int(time.time()) + 900)])
    journal.save("records", rows)
    offer, _ = quote(order)
    expiry = chain.rpc.latest_ledger()["sequence"] + 40
    payload = shop.request_payment(session, offer, order, expiry, smart_account=wallet)
    encoded = json.loads(base64.b64decode(payload))["payload"]["transaction"]
    op = TransactionBuilder.from_xdr(encoded, NETWORK).transaction.operations[0]
    simulation = chain.build_tx(signer, lambda b: b.append_invoke_contract_function_op(
        token, "transfer", op.host_function.invoke_contract.args, auth=op.auth))
    check(not chain.server.simulate_transaction(simulation).error, "Session simulation failed")
    dispatch(journal, payload)


def run(order, out, *, start):
    from .runner import read_record

    journal = Journal(order)
    if start and not journal.has("approval"):
        check(not out.exists(), "Fresh checkout needs a new directory")
        uploads = payment.load_archive(direct.ROOT / "docs/session-xdr.json.gz", direct.DIGEST)[:2]
        if journal.claim():
            buy(journal, uploads)
    journal.validate()
    if not journal.has("reported"):
        print("No confirmed seller receipt. Do not send another payment.")
        if journal.has("wallet"):
            print("Check the smart account:", journal.read("wallet"))
        return None
    if not journal.has("seller_record"):
        journal.save("seller_record", read_record(journal.read("reported")))
    rows = [*journal.read("records"), journal.read("seller_record")]
    check(journal.read("reported") == rows[-1]["txHash"], "Merchant receipt mismatch")
    wallet = direct.verify(rows, order)
    check(wallet == journal.read("wallet"), "Session account mismatch")
    journal.response()
    out.mkdir(parents=True, exist_ok=True)
    path = out / "session-xdr.json.gz"
    if path.exists():
        check(json.loads(gzip.decompress(path.read_bytes())) == rows, "Different export")
    else:
        write_once(path, gzip.compress(json.dumps(rows).encode(), mtime=0))
    print("Paid from", wallet, rows[-1]["txHash"])
    return rows[-1]
