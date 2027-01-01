"""Verify the three Testnet handoff purchases and separate setup fees from order fees."""
import json
import re

from stellar_sdk import Address, StrKey, scval, xdr

from sorofence_core.capability import ZERO_HASH_HEX, compute_audit_head

from . import payment
from .payment import DEPOSIT, PRICE, XLM, decode, require

ARMS = ("sqlite", "sealed", "grant")
SETUP = ("create", "deposit", "register_agent")
LIMITS = {"per_tx_limit": PRICE, "daily_limit": 10 * PRICE, "expires_at": 0}


def _charged_fee(envelope, record, meta):
    """Reconcile the result with the signer's fee debit and resource refund."""
    fee = xdr.TransactionResult.from_xdr(record["resultXdr"]).fee_charged.int64
    tx = envelope.transaction
    topics = [scval.to_symbol("fee"), scval.to_address(tx.source.account_id)]
    stages = (xdr.TransactionEventStage.TRANSACTION_EVENT_STAGE_BEFORE_ALL_TXS,
              xdr.TransactionEventStage.TRANSACTION_EVENT_STAGE_AFTER_ALL_TXS)
    require(1 <= len(meta.events) <= 2, "unexpected fee event count")
    amounts = []
    for entry, stage in zip(meta.events, stages, strict=False):
        event = entry.event
        require(entry.stage == stage and event.contract_id is not None
                and StrKey.encode_contract(event.contract_id.contract_id.hash) == XLM
                and event.body.v0.topics == topics, "unexpected fee payer or asset")
        amounts.append(decode(event.body.v0.data))
    charges = meta.soroban_meta.ext.v1
    refundable = charges.total_refundable_resource_fee_charged.int64
    resources = charges.total_non_refundable_resource_fee_charged.int64 + refundable
    require(0 <= charges.rent_fee_charged.int64 <= refundable <= resources < fee <= amounts[0] <= tx.fee
            and sum(amounts) == fee
            and amounts[0] - tx.soroban_data.resource_fee.int64 == fee - resources,
            "charged fee differs from fee events or resource charges")
    return fee


def _expected(doc, arm, kind, record):
    """Expected arguments, return value and ordered events for one fresh vault."""
    owner, agent, merchant = doc["owner"], doc["agent"], doc["merchant"]
    vault = doc["vaults"][arm]
    if kind == "create":
        return [owner, XLM], vault, []
    if kind == "deposit":
        return [DEPOSIT], DEPOSIT, [
            (XLM, ["transfer", owner, vault, "native"], DEPOSIT),
            (vault, ["deposited", owner], {"amount": DEPOSIT, "vault_balance": DEPOSIT}),
        ]
    if kind == "register_agent":
        policy = {**LIMITS, "active": True, "allowed_merchants": [merchant]}
        return [agent, policy], None, [(vault, ["agent_registered", agent], LIMITS)]

    order = doc["orders"][arm]
    expiry = order["expiry"]
    ledger, closed = record["ledger"], int(record["createdAt"])
    require(type(expiry) is int and ledger <= expiry, "order outside ledger window")
    # Plain spends do not commit to an order nonce or expiry on chain.
    cap = ZERO_HASH_HEX
    if arm == "grant":
        terms = payment.capability_terms("market-intel", merchant, PRICE, order["nonce"])
        cap, intent = terms["cap_id"], terms["intent_hash"]
        if kind == "register_capability":
            args = [cap, agent, merchant, XLM, PRICE, expiry, intent]
            grant = {"merchant": merchant, "expiry_ledger": expiry, "intent_hash": intent, "max_amount": PRICE}
            result = {**grant, "agent": agent, "token": XLM, "active": True}
            return args, result, [(vault, ["capability_registered", cap, agent], grant)]

    args = [agent, merchant, PRICE]
    totals = {"spent_today": PRICE, "daily_remaining": LIMITS["daily_limit"] - PRICE}
    result = {**totals, "approved": True, "reason": 0, "day": closed // 86400}
    audit = dict(prev_head=ZERO_HASH_HEX, ledger=ledger, timestamp=closed, event_kind=1, reason=0,
                 amount=PRICE, cap_id=cap, agent=agent, merchant=merchant)
    audit["new_head"] = compute_audit_head(seq=1, **audit)
    events = [
        (XLM, ["transfer", vault, merchant, "native"], PRICE),
        (vault, ["audit_chain_advanced", 1], audit),
        (vault, ["spend_approved", agent, merchant], {**totals, "amount": PRICE}),
    ]
    if arm == "grant":
        args.extend([cap, intent])
        events.append((vault, ["capability_spent", agent, cap], {
            **totals, "amount": PRICE, "merchant": merchant, "intent_hash": intent, "consumed_ledger": ledger,
        }))
    return args, result, events


def verify(doc, records):
    """Verify an ordered RPC archive offline. Return all amounts in stroops."""
    parties = (doc["owner"], doc["agent"], doc["merchant"])
    require(doc["network"] == "testnet" and len(set(parties)) == 3
            and all(StrKey.is_valid_ed25519_public_key(p) for p in parties), "wrong network or parties")
    build = json.loads((payment.ROOT / "deploy/purchase-build.json").read_bytes())
    require(doc["wasm"] == build["policy"]["wasm_sha256"], "wrong policy WASM")
    orders, vaults, txs = doc["orders"], doc["vaults"], doc["transactions"]
    require(set(orders) == set(vaults) == set(ARMS) and len(set(vaults.values())) == len(ARMS),
            "expected one fresh vault and order per arm")
    nonces = [o["nonce"] for o in orders.values()]
    require(len(set(nonces)) == len(ARMS) and all(re.fullmatch("[0-9a-f]{32}", n) for n in nonces),
            "invalid or repeated order nonce")
    schedule = [(arm, kind) for arm in ARMS for kind in
                SETUP + (("register_capability", "spend_with_capability") if arm == "grant" else ("spend",))]
    require(len(txs) == len(records) == len({tx["hash"] for tx in txs}) == len(schedule), "wrong inventory")
    require([(t["arm"], t["kind"]) for t in txs] == schedule, "unexpected handoff schedule")
    require([t["ledger"] for t in txs] == sorted({t["ledger"] for t in txs}), "unexpected ledger order")
    costs = {arm: dict(setup_stroops=0, payment_stroops=0, grant_stroops=0, seller_stroops=0) for arm in ARMS}
    for tx, record in zip(txs, records, strict=True):
        arm, kind = tx["arm"], tx["kind"]
        vault = vaults[arm]
        signer = doc["agent"] if kind.startswith("spend") else doc["owner"]
        envelope, host = payment.signed_operation(tx, record, signer)
        payment.verified_metadata(record)
        meta = xdr.TransactionMeta.from_xdr(record["resultMetaXdr"]).v4
        fee = _charged_fee(envelope, record, meta)
        args, result, events = _expected(doc, arm, kind, record)
        if kind == "create":
            create = host.create_contract_v2
            require(create is not None and payment.contract_id_from_create_tx(envelope) == vault
                    and create.executable.wasm_hash.hash.hex() == doc["wasm"]
                    and [decode(a) for a in create.constructor_args] == args, "wrong vault deployment")
        else:
            call = host.invoke_contract
            require(call is not None and Address.from_xdr_sc_address(call.contract_address).address == vault
                    and call.function_name.sc_symbol.decode() == kind
                    and [decode(a) for a in call.args] == args, f"wrong {kind} invocation")
        require(decode(meta.soroban_meta.return_value) == result, f"unexpected {kind} result")
        actual = payment.events(record)
        require(actual == events, f"unexpected {kind} events")
        if kind in SETUP:
            costs[arm]["setup_stroops"] += fee
        elif kind == "register_capability":
            costs[arm]["grant_stroops"] = fee
        else:
            costs[arm]["payment_stroops"] = fee
            costs[arm]["seller_stroops"] = actual[0][2]
    return costs
