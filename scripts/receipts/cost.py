"""Verify the three matched Testnet arms. Offline by default. Never signs."""
import argparse
import gzip
import hashlib
import json
from collections import defaultdict
from pathlib import Path

from stellar_sdk import Address, xdr

from . import payment
from .payment import PRICE, XLM, decode, require

ROOT = Path(__file__).resolve().parents[2]
ARMS = ("basic", "control", "optimized")
DIGEST = "2c8772ada91fc620f4dfeb0894afcffe01352daf04e720b3ee15d860740ae5a8"


def load():
    doc = json.loads((ROOT / "deploy/purchase-cost.json").read_bytes())
    raw = (ROOT / "docs/purchase-cost-xdr.json.gz").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == DIGEST, "corrupt cost archive")
    return doc, json.loads(gzip.decompress(raw))


def schedule():
    yield "control", 0, "upload", None
    yield "optimized", 0, "upload", None
    for arm in ARMS:
        for kind in ("create", "deposit", "register_agent"):
            yield arm, 0, kind, None
    for i in range(4):
        offset = i % 3
        for arm in ARMS[offset:] + ARMS[:offset]:
            if arm != "basic":
                yield arm, i + 1, "register_capability", None
            for attempt in range(3) if i == 3 else [1]:
                yield arm, i + 1, "spend" if arm == "basic" else "spend_with_capability", attempt


def identifier_schedule():
    yield "optimized", 0, "upload", None
    for arm in ("basic", "identifier", "optimized"):
        for kind in ("create", "deposit", "register_agent"):
            yield arm, 0, kind, None
    yield "optimized", 1, "register_capability", None
    for attempt in range(3):
        yield "basic", 1, "spend", attempt
        if attempt != 2:
            yield "identifier", 1, "spend", attempt
        yield "optimized", 1, "spend_with_capability", attempt


def verify(doc, records, *, identifier=False):
    txs, orders = doc["transactions"], doc["orders"]
    expected_schedule = list(identifier_schedule() if identifier else schedule())
    arms = ("basic", "identifier", "optimized") if identifier else ARMS
    owner, agent, merchant = (doc[name] for name in ("owner", "agent", "merchant"))
    require(doc["network"] == "testnet" and len({owner, agent, merchant}) == 3, "wrong parties")
    require(len(orders) == len({o["nonce"] for o in orders}) == (1 if identifier else 4), "wrong order count")
    require(len(txs) == len(records) == len(set(t["hash"] for t in txs)) == len(expected_schedule), "wrong inventory")
    require([t["ledger"] for t in txs] == sorted(set(t["ledger"] for t in txs)), "ledger order")
    require(len({int(r["createdAt"]) // 86400 for r in records}) == 1, "day boundary")
    require(len(set(doc["vaults"].values())) == 3, "vault reuse")
    control = json.loads((ROOT / "deploy/x402-capability-proof.json").read_bytes())["wasm"]["sha256"]
    current = json.loads((ROOT / "deploy/purchase-build.json").read_bytes())["policy"]["wasm_sha256"]
    expected_builds = {"optimized": current} if identifier else {"control": control, "optimized": current}
    require(doc["wasm"] == expected_builds and current != control, "build mismatch")
    policy = {"active": True, "per_tx_limit": PRICE, "daily_limit": 10 * PRICE,
              "allowed_merchants": [merchant], "expires_at": 0}
    paid = {arm: [] for arm in arms}
    costs = defaultdict(int)
    rents = defaultdict(int)
    for spec, tx, record in zip(expected_schedule, txs, records, strict=True):
        arm, trial, kind, attempt = spec
        vault = doc["vaults"][arm]
        require((tx["arm"], tx["trial"], tx["kind"]) == spec[:3], "unexpected schedule")
        require(tx["explorer"] == "https://stellar.expert/explorer/testnet/tx/" + tx["hash"], "wrong link")
        env, host = payment.signed_operation(tx, record, owner if attempt is None else agent)
        payment.verified_metadata(record)
        meta = xdr.TransactionMeta.from_xdr(record["resultMetaXdr"]).v4
        fee = xdr.TransactionResult.from_xdr(record["resultXdr"]).fee_charged.int64
        rent = meta.soroban_meta.ext.v1.rent_fee_charged.int64
        require(0 <= rent <= fee, "invalid rent")
        costs[arm, trial] += fee
        rents[arm, trial] += rent
        expected = control if arm == "control" else current
        transfers = [(topics, amount) for issuer, topics, amount in payment.events(record)
                     if issuer == XLM and topics[:1] == ["transfer"]]
        moves = []
        if kind == "upload":
            require(hashlib.sha256(host.wasm).hexdigest() == expected, "wrong uploaded module")
        elif kind == "create":
            create = host.create_contract_v2
            require(payment.contract_id_from_create_tx(env) == vault and
                    create.executable.wasm_hash.hash.hex() == expected and
                    [decode(v) for v in create.constructor_args] == [owner, XLM], "wrong deployment")
        else:
            call = host.invoke_contract
            require(Address.from_xdr_sc_address(call.contract_address).address == vault and
                    call.function_name.sc_symbol.decode() == kind, "wrong invocation")
            if kind == "deposit":
                args = [200_000_000]
                moves = [(["transfer", owner, vault, "native"], args[0])]
            elif kind == "register_agent":
                args = [agent, policy]
            else:
                order = orders[trial - 1]
                nonce = order["nonce"]
                terms = payment.capability_terms("market-intel", merchant, PRICE, nonce)
                cap, intent = terms["cap_id"], terms["intent_hash"]
                if kind == "register_capability":
                    args = [cap, agent, merchant, XLM, PRICE, order["expiry"], intent]
                else:
                    args = [agent, merchant, PRICE]
                    if kind == "spend_with_capability":
                        if attempt == 0:
                            intent = payment.capability_terms("archive", merchant, PRICE, nonce)["intent_hash"]
                        args.extend([cap, intent])
                    reason = 0 if kind == "spend" else (13, 0, 12)[attempt]
                    result = decode(meta.soroban_meta.return_value)
                    require(result["approved"] is (reason == 0) and result["reason"] == reason, "wrong decision")
                    if reason == 0:
                        moves = [(["transfer", vault, merchant, "native"], PRICE)]
                    paid[arm].append(PRICE if moves else 0)
                    require(result["spent_today"] == sum(paid[arm]), "daily total mismatch")
                require(tx["ledger"] <= order["expiry"], "outside common window")
            require([decode(a) for a in call.args] == args, "different trial parameters")
        require(transfers == moves, "wrong transfer")
    if identifier:
        hashes = [t["hash"] for t in txs if t["arm"] == "identifier" and t["kind"] == "spend"]
        expected = [
            {"item": name, "cache_hit": i == 2, "identifier_receipt": hashes[min(i, 1)],
             "extensions": {"payment-identifier": {"info": {"id": "pay_" + ("a" if i == 0 else "b") * 32}}}}
            for i, name in enumerate(("archive", "market-intel", "market-intel"))
        ]
        require(doc["requests"] == expected, "identifier cache record mismatch")
    return costs, rents, paid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also match all signed transactions against Horizon")
    args = parser.parse_args()
    doc, records = load()
    costs, rents, paid = verify(doc, records)
    if args.live:
        payment.check_network(doc, records, rpc=False)
        print("Horizon matched all 37 envelopes, outcomes and ledgers.")
    print("37/37 Testnet records verified. Charges in stroops. Each permission includes its registration.")
    for arm in ARMS:
        fees = [costs[arm, i] for i in (1, 2, 3)]
        rent = sum(rents[arm, i] for i in (1, 2, 3))
        print(f"{arm}: {fees}, total {sum(fees)}, rent {rent}. Separate order trial: {paid[arm][-3:]}")
    totals = [sum(costs[arm, i] for i in (1, 2, 3)) for arm in ARMS]
    print(f"Grant and payment fee reduction vs control: {1 - totals[2] / totals[1]:.2%}")
