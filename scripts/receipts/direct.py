"""Verify a direct x402 transfer from a session account funded by a private budget."""
import json
from dataclasses import replace
from pathlib import Path

from stellar_sdk import Keypair, TransactionBuilder, xdr

from . import orders, payment, shop, trial
from .payment import receipt, require

ROOT = Path(__file__).resolve().parents[2]
DIGEST = "20545164664ece0bb01476d98c894a4b8bf1388f1cdc4478099105afa9c47cb5"


def check_signer(row, account, expected):
    payload, (kind, public_key, signature) = trial.authorization(row, account)
    require(kind == "Ed25519" and public_key == expected, "Unexpected account signer")
    Keypair.from_raw_ed25519_public_key(bytes.fromhex(expected)).verify(payload, bytes.fromhex(signature))


def check_budget(records, owner, wallet, vault, order):
    deposit, registration, spend, replay = records
    token = order.quote["asset"]
    require(trial.invoke(deposit, owner, vault, "deposit") == [owner, order.amount], "Unexpected deposit")
    policy = trial.invoke(registration, owner, vault, "register_zk_agent")
    require(policy == [owner, policy[1], 1_000, 20, [wallet], 0], "Unexpected budget")
    args = trial.invoke(spend, owner, vault, "spend_with_zk_proof")
    agent, target, units, digest, proof = args
    require([agent, target, units * 1_000, digest] == [owner, wallet, order.amount, order.commitment()]
            and len(proof["bits"]) == 16, "Unexpected funding intent")
    trial.check_proof(vault, [owner, wallet, digest, int(spend["createdAt"]) // 86400, policy[1], units, proof])
    require(trial.invoke(replay, owner, vault, "spend_with_zk_proof") == args, "Different replay")
    for row, paid, reason in ((spend, order.amount, 0), (replay, 0, 9)):
        require(receipt(row) == dict(approved=bool(paid), reason=reason, amount_stroops=paid,
                                    spent_today_units=units), "Unexpected budget decision")
    moves = [(i, topics[1:3], amount) for i, row in enumerate(records)
             for topics, amount in payment.transfers(row, token)]
    require(moves == [(0, [owner, vault], order.amount), (2, [vault, wallet], order.amount)], "Funding differs")


def check_settlement(row, order, wallet, session):
    doc = dict(transaction=row["txHash"], envelope_xdr=row["envelopeXdr"],
               result_xdr=row["resultXdr"], payer=wallet)
    orders.verify_transfer(doc, order)
    env = TransactionBuilder.from_xdr(row["envelopeXdr"], shop.NETWORK)
    inner = env.transaction.inner_transaction_envelope
    check_signer(dict(row, envelopeXdr=inner.to_xdr()), wallet, session)
    payment.verified_metadata(row)
    (issuer, topics, amount), = payment.events(row)
    require(issuer == order.quote["asset"]
            and topics == ["transfer", wallet, order.merchant, "USDC:" + shop.USDC.issuer]
            and amount == order.amount, "Expected one direct token transfer")


def check_session(grant, sale, wallet, order, key, session, policy):
    require(session != key and policy["active"] is True and policy["allowed_token"] == order.quote["asset"]
            and policy["allowed_merchants"] == [order.merchant]
            and policy["daily_limit"] == policy["per_tx_limit"] == order.amount
            and int(sale["createdAt"]) < policy["expires_at"] <= int(grant["createdAt"]) + 900,
            "Session policy differs")
    check_settlement(sale, order, wallet, session)


def verify(rows, order):
    build = json.loads((ROOT / "deploy/release.json").read_bytes())
    require(len(rows) == 13 and all(r["status"] == "SUCCESS" for r in rows)
            and [r["ledger"] for r in rows] == sorted({r["ledger"] for r in rows}), "Invalid session records")
    owner = trial.source(rows[2])
    key = Keypair.from_public_key(owner).raw_public_key().hex()
    account_hash = build["smart_account"]["wasm_sha256"]
    trial.upload(rows[1], trial.source(rows[1]), account_hash)
    wallet = trial.create(rows[2], owner, account_hash, [key])
    trial.upload(rows[0], trial.source(rows[0]), build["zk_budget"]["wasm_sha256"])
    vault = trial.create(rows[3], owner, build["zk_budget"]["wasm_sha256"], [owner, order.quote["asset"]])
    registry = trial.create(rows[4], owner, build["immune_registry"]["wasm_sha256"], [owner, 2, 17280])
    for row, contract in zip(rows[5:7], [vault, wallet], strict=True):
        require(trial.invoke(row, owner, contract, "set_immune_registry") == [registry], "Registry differs")
    check_signer(rows[6], wallet, key)
    check_budget(rows[7:11], owner, wallet, vault, order)
    session, policy = trial.invoke(rows[11], owner, wallet, "add_session_key")
    check_signer(rows[11], wallet, key)
    check_session(rows[11], rows[12], wallet, order, key, session, policy)
    return wallet


def verify_session(live=False):
    rows = payment.load_archive(ROOT / "docs/session-xdr.json.gz", DIGEST)
    order = replace(shop.approved_orders()["mooring"], order_id="session-direct")
    wallet = verify(rows, order)
    if live:
        payment.check_network({"transactions": [trial.tx(row) for row in rows]}, rows, rpc=False)
    fee = xdr.TransactionResult.from_xdr(rows[9]["resultXdr"]).fee_charged.int64
    print(f"Session: {wallet}. Private budget funding fee {fee} stroops. One direct transfer to Mooring.")
