"""One Testnet buyer, from private budget release through the two-vote seller cutoff."""
import json
from dataclasses import replace
from hashlib import sha256

from stellar_sdk import Asset, ChangeTrust, CreateAccount, Keypair, PathPaymentStrictReceive, xdr

from . import direct, orders, payment, shop, trial
from .payment import XLM, receipt, require
from .trial import invoke

ARCHIVE = "ebfbe040e3531ac7cc834de10b3893e42b63e62b019bdf82dd1f813ac398f485"
PRICE = 15_000_000


def check_setup(row, owner):
    env = payment.TransactionEnvelope.from_xdr(row["envelopeXdr"], payment.NETWORK)
    orders.verify_signature(env, owner)
    result = xdr.TransactionResult.from_xdr(row["resultXdr"]).result
    require(env.transaction.source.account_id == owner and env.hash_hex() == row["txHash"] and result.code == xdr.TransactionResultCode.txSUCCESS
            and len(result.results) == 5, "Invalid account setup")
    *accounts, trust, swap = env.transaction.operations
    require(all(op.source is None for op in env.transaction.operations)
            and all(isinstance(op, CreateAccount) for op in accounts)
            and [op.starting_balance for op in accounts] == ["20", "20", "10"], "Unexpected starting balance")
    require(isinstance(trust, ChangeTrust) and trust.asset == shop.USDC
            and isinstance(swap, PathPaymentStrictReceive) and swap.send_asset == Asset.native()
            and swap.send_max == "1" and swap.dest_asset == shop.USDC and swap.dest_amount == "0.001"
            and swap.destination.account_id == owner and not swap.path, "Unexpected Testnet USDC funding")
    agent, reporter, seller = [op.destination for op in accounts]
    require(len({agent, reporter, seller, owner}) == 4, "Duplicate role")
    return agent, reporter, seller


def report_digest(seller, resource, task):
    order = dict(action="GET", currency=XLM, max_unit_price=PRICE, merchant=seller,
                 qty=1, resource=resource, task_id=task)
    return sha256(json.dumps(order, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check_report(rows, owner, account, device, policy, agent, seller, task):
    grant, *attempts = rows
    intent = report_digest(seller, "market-intel", task)
    alternate = report_digest(seller, "archive", task)
    cap = sha256(bytes.fromhex(intent)).hexdigest()
    terms = invoke(grant, owner, policy, "register_capability")
    expiry = receipt(grant)["expiry_ledger"]
    require(receipt(grant)["active"] is True and receipt(grant)["intent_hash"] == intent
            and terms == [cap, agent, seller, XLM, PRICE, expiry, intent]
            and expiry >= attempts[-1]["ledger"], "Wrong report permission")
    trial.assertion(grant, account, device, rp="localhost")
    for row, digest, reason, spent in zip(attempts, (alternate, intent, intent), (13, 0, 12),
                                          (0, PRICE, PRICE), strict=True):
        require(invoke(row, agent, policy, "spend_with_capability") == [agent, seller, PRICE, cap, digest],
                "Unexpected report request")
        result = receipt(row)
        require(result["approved"] is (reason == 0) and result["reason"] == reason
                and result["spent_today"] == spent, "Unexpected report decision")


def check_cutoff(rows, registry, voters, policy, agent, seller):
    *votes, blocked = rows
    for i, (row, voter) in enumerate(zip(votes, voters, strict=True)):
        evidence = sha256(f"fixture-{i}".encode()).hexdigest()
        require(invoke(row, voter, registry, "report_threat") == [voter, seller, 2, 1, evidence],
                "Unexpected registry vote")
        state = receipt(row)
        require(state["target"] == seller and state["reports"] == i + 1 and state["blocked"] is (i == 1),
                "Quorum decision differs")
    require(invoke(blocked, agent, policy, "spend") == [agent, seller, PRICE]
            and receipt(blocked)["reason"] == 25 and receipt(blocked)["approved"] is False
            and receipt(blocked)["spent_today"] == PRICE, "Expected a registry refusal")


def verify(rows):
    require(len(rows) == len({r["txHash"] for r in rows}) == 27 and all(r["status"] == "SUCCESS" for r in rows)
            and [r["ledger"] for r in rows] == sorted({r["ledger"] for r in rows}), "Invalid buyer history")
    build = json.loads((payment.ROOT / "deploy/release.json").read_bytes())
    owner = trial.source(rows[0])
    agent, reporter, seller = check_setup(rows[0], owner)
    setup = Keypair.from_public_key(owner).raw_public_key().hex()
    order = replace(shop.approved_orders()["mooring"], order_id="desk-order-01")
    require(seller != order.merchant, "Test votes must target only the disposable seller")
    account = trial.create(rows[1], owner, build["smart_account"]["wasm_sha256"], [setup])
    budget = trial.create(rows[2], owner, build["zk_budget"]["wasm_sha256"], [owner, order.quote["asset"]])
    registry = trial.create(rows[3], owner, build["immune_registry"]["wasm_sha256"], [owner, 2, 17280])
    policy = trial.create(rows[4], owner, build["policy"]["wasm_sha256"], [account, XLM])

    device, = invoke(rows[5], owner, account, "set_owner_passkey")
    site, = invoke(rows[6], owner, account, "set_webauthn_policy")
    require(site == {"origin": b"https://localhost".hex(), "rp_id_hash": sha256(b"localhost").hexdigest()},
            "Wrong relying party")
    for i in (5, 6, 7, 9, 13):
        direct.check_signer(rows[i], account, setup)
    for row, contract in zip(rows[7:10], (policy, budget, account), strict=True):
        require(invoke(row, owner, contract, "set_immune_registry") == [registry], "Registry differs")
    voters = (owner, reporter)
    for row, voter in zip(rows[10:12], voters, strict=True):
        require(invoke(row, owner, registry, "set_vault_accredited") == [voter, True], "Unknown voter")
    require(invoke(rows[12], owner, XLM, "transfer") == [owner, policy, PRICE * 2], "Wrong XLM funding")
    require(invoke(rows[13], owner, policy, "register_agent") == [agent, dict(
        active=True, allowed_merchants=[seller], per_tx_limit=PRICE, daily_limit=PRICE * 2, expires_at=0)],
        "Unexpected agent policy")

    direct.check_budget(rows[14:18], owner, account, budget, order)
    session, limits = invoke(rows[18], owner, account, "add_session_key")
    trial.assertion(rows[18], account, device, rp="localhost")
    require(session == Keypair.from_public_key(agent).raw_public_key().hex(), "Agent differs from session")
    direct.check_session(rows[18], rows[19], account, order, setup, session, limits)
    check_report(rows[20:24], owner, account, device, policy, agent, seller, order.order_id)
    check_cutoff(rows[24:], registry, voters, policy, agent, seller)
    require(trial.moves(rows[1:]) == [(11, ["transfer", owner, policy, "native"], PRICE * 2),
                                      (21, ["transfer", policy, seller, "native"], PRICE)], "XLM transfers differ")


def verify_desk(live=False):
    rows = payment.load_archive(payment.ROOT / "docs/desk.json.gz", ARCHIVE)
    verify(rows)
    if live:
        payment.check_network({"transactions": [trial.tx(row) for row in rows]}, rows, rpc=False)
    print("Buyer desk: 27 records, 4 contracts, 2 passkey approvals, 1 direct sale and a two-vote cutoff.")
