"""Check the two-worker trial offline or match every envelope and result with Horizon."""
import argparse
import gzip
import hashlib
import json
import sys
from pathlib import Path

from stellar_sdk import Address, Keypair, TransactionEnvelope, xdr
from stellar_sdk.operation import CreateAccount

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from scripts.receipts import payment as p  # noqa: E402
from scripts.receipts.payment import PRICE, XLM, require  # noqa: E402

ARCHIVE = "9d0ba2024ac06f08148e75ebcf3c8909c5c7d12c11dbd0ccf82792bc14889ab9"
PAIR = "58e0d790c61473cdf8864e9f093725571628be8f5221cbce78117266e0b40e84"
POLICY = json.loads((p.ROOT / "deploy/purchase-build.json").read_bytes())["policy"]["wasm_sha256"]
STEPS = ["accounts", "upload", "vault", "pair", "deposit", "policy", "grant", "other_item", "primary", "backup"]


def check_accounts(record, owner, recipients):
    env = TransactionEnvelope.from_xdr(record["envelopeXdr"], p.NETWORK)
    require(env.hash_hex() == record["txHash"] and env.transaction.source.account_id == owner,
            "Unexpected funding account")
    sig, = env.signatures
    Keypair.from_public_key(owner).verify(env.hash(), sig.signature)
    require(xdr.TransactionResult.from_xdr(record["resultXdr"]).result.code == xdr.TransactionResultCode.txSUCCESS,
            "Account funding failed")
    for op, recipient in zip(env.transaction.operations, recipients, strict=True):
        require(isinstance(op, CreateAccount) and op.source is None and op.destination == recipient
                and op.starting_balance == "10", "Unexpected funding instruction")


def check_pay(env, record, vault, pair, seller, cap, intent, reason):
    op, = env.transaction.operations
    auth, = op.auth
    tree = auth.root_invocation
    require(auth.credentials.type == xdr.SorobanCredentialsType.SOROBAN_CREDENTIALS_SOURCE_ACCOUNT
            and tree.function.contract_fn == op.host_function.invoke_contract,
            "Worker must authorize its own signed call")
    receipt = p.receipt(record)
    spent = 0 if reason == 13 else PRICE
    require(receipt["approved"] is (reason == 0) and receipt["reason"] == reason
            and receipt["spent_today"] == spent and receipt["daily_remaining"] == 3 * PRICE - spent,
            "Wrong outcome or accounting")
    name = "capability_spent" if reason == 0 else "capability_denied"
    decisions = [(topics, body) for issuer, topics, body in p.events(record)
                 if issuer == vault and topics[0] in ("capability_spent", "capability_denied")]
    (topics, body), = decisions
    require(topics == [name, pair, cap] and body["merchant"] == seller and body["intent_hash"] == intent
            and body["amount"] == PRICE, "Wrong vault decision")
    if reason:
        require(body["reason"] == reason, "Wrong denial code")
    else:
        require(body["consumed_ledger"] == record["ledger"], "Wrong consumption ledger")


def verify(packet, live=False, *, same_ledger=True):
    doc, rows = packet["run"], packet["records"]
    owner, seller, vault, pair = (doc[k] for k in ("owner", "seller", "vault", "pair"))
    a, b = doc["workers"]
    require(doc["network"] == "testnet" and len({owner, seller, a, b, vault, pair}) == 6,
            "Expected distinct Testnet roles")
    require([name for name, _ in doc["transactions"]] == STEPS and len(rows) == len(STEPS)
            and len({r["txHash"] for r in rows}) == len(rows), "Incomplete trial")
    txs = []
    for (_, digest), r in zip(doc["transactions"], rows, strict=True):
        require(digest == r["txHash"] and r["status"] == "SUCCESS", "Unexpected transaction")
        txs.append({"hash": digest, "ledger": r["ledger"]})
    ledgers = [r["ledger"] for r in rows]
    require(ledgers[:8] == sorted(set(ledgers[:8])) and ledgers[7] < min(ledgers[-2:])
            and max(ledgers) <= doc["expiry"], "Unexpected ledger order or expiry")
    if same_ledger:
        require(ledgers[-1] == ledgers[-2], "Expected a same-ledger race")
    check_accounts(rows[0], owner, [a, b, seller])
    terms = p.capability_terms("market-intel", seller, PRICE, doc["nonce"])
    wrong = p.capability_terms("supplier-dossier", seller, PRICE, doc["nonce"])["intent_hash"]
    cap, intent = terms["cap_id"], terms["intent_hash"]
    policy = dict(active=True, allowed_merchants=[seller], daily_limit=3 * PRICE, per_tx_limit=PRICE, expires_at=0)
    calls = [
        (vault, "deposit", [3 * PRICE]),
        (vault, "register_agent", [pair, policy]),
        (vault, "register_capability", [cap, pair, seller, XLM, PRICE, doc["expiry"], intent]),
        (pair, "pay", [a, seller, PRICE, cap, wrong]),
        (pair, "pay", [a, seller, PRICE, cap, intent]),
        (pair, "pay", [b, seller, PRICE, cap, intent]),
    ]
    reasons = [p.receipt(r)["reason"] for r in rows[7:]]
    require(reasons[0] == 13 and sorted(reasons[1:]) == [0, 12], "Expected one match and one replay")
    winner = 7 + reasons.index(0)
    require(ledgers[winner] == min(ledgers[-2:]), "Payment must precede replay")
    fees = []
    for i in range(1, len(rows)):
        row = rows[i]
        signer = owner if i < 7 else calls[i - 4][2][0]
        env, host = p.signed_operation(txs[i], row, signer)
        p.verified_metadata(row)
        fees.append(xdr.TransactionResult.from_xdr(row["resultXdr"]).fee_charged.int64)
        if i == 1:
            require(hashlib.sha256(host.wasm).hexdigest() == PAIR, "Wrong adapter binary")
        elif i in (2, 3):
            address, code, args = (vault, POLICY, [owner, XLM]) if i == 2 else (pair, PAIR, [vault, a, b])
            create = host.create_contract_v2
            require(p.contract_id_from_create_tx(env) == address and create.executable.wasm_hash.hash.hex() == code
                    and [p.decode(v) for v in create.constructor_args] == args, "Wrong deployment")
        else:
            call = host.invoke_contract
            actual = (Address.from_xdr_sc_address(call.contract_address).address,
                      call.function_name.sc_symbol.decode(), [p.decode(v) for v in call.args])
            require(actual == calls[i - 4], f"Wrong signed terms for {STEPS[i]}")
            if i >= 7:
                check_pay(env, row, vault, pair, seller, cap, actual[2][-1], reasons[i - 7])
        transfers = []
        if i == 4:
            transfers = [(["transfer", owner, vault, "native"], 3 * PRICE)]
        if i == winner:
            transfers = [(["transfer", vault, seller, "native"], PRICE)]
        require(p.transfers(row, XLM) == transfers, f"Unexpected XLM movement at {STEPS[i]}")
    if live:
        p.check_network({"transactions": txs}, rows, rpc=False)
    return {"worker_ledgers": ledgers[-2:], "worker_keys": 2, "decision_codes": reasons, "paid_by": STEPS[winner],
            "seller_stroops": PRICE, "grant_and_race_fees": fees[5] + sum(fees[-2:]),
            "other_item_fee": fees[6], "setup_excluding_funding": sum(fees[:5])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Compare all ten results to Testnet Horizon")
    parser.add_argument("--wasm", type=Path, help="Compare a rebuilt adapter")
    parser.add_argument("--recording", type=Path, help="Verify a new run against Horizon, requires --live")
    args = parser.parse_args()
    if args.wasm:
        require(hashlib.sha256(args.wasm.read_bytes()).hexdigest() == PAIR, "Build differs")
    if args.recording:
        if not args.live:
            parser.error("--recording requires --live")
        with gzip.open(args.recording, "rb") as stream:
            packet = json.load(stream)
    else:
        packet = p.load_archive(HERE / "proof.json.gz", ARCHIVE)
    print(json.dumps(verify(packet, args.live, same_ledger=args.recording is None), indent=2))
