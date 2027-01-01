"""Check two independently authorized transactions against one Stellar Testnet grant."""
import hashlib
import json

from stellar_sdk import Address, Keypair, scval, xdr
from stellar_sdk.exceptions import BadSignatureError

from console.spend_receipts import verified_metadata

from . import payment, trial
from .payment import PRICE, ROOT, XLM, require

RACE = "3cc1e7782088c066854416d0efa235e9b2897fceedb7595086036b5f0095a5b0"
EVENTS = "94af63aaef7b0515ed87d8f11a9e73a870cecbc8663aafe705dfe29d2a4f92a4"


def load():
    raw = (ROOT / "docs/worker-race.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == RACE, "Race records changed")
    return json.loads(raw), payment.load_archive(ROOT / "docs/worker-events.json.gz", EVENTS)


def invocation(row, meta, method):
    record = dict(txHash=row["hash"], ledger=row["ledger"], status="SUCCESS",
                  envelopeXdr=row["envelope_xdr"], resultXdr=row["result_xdr"], resultMetaXdr=meta)
    _, host = payment.signed_operation(row, record, row["source_account"])
    verified_metadata(record)
    result = xdr.TransactionResult.from_xdr(record["resultXdr"])
    require(str(result.fee_charged.int64) == row["fee_charged"], "Wrong net fee")
    call = host.invoke_contract
    vault = Address.from_xdr_sc_address(call.contract_address).address
    params = [scval.to_address(vault), scval.to_symbol(method), *call.args]
    require(call.function_name.sc_symbol == method.encode() and
            [arg.to_xdr() for arg in params] == row["parameters"], "Horizon parameters differ")
    return record, vault, [payment.decode(arg) for arg in call.args]


def verify(rows, metadata, live=False):
    deposit, grant, first, second = rows
    require(len({r["hash"] for r in rows}) == 4 and
            deposit["source_account"] == grant["source_account"] and
            len({r["source_account"] for r in rows}) == 3, "Expected two independent fee payers")
    ledger = first["ledger"]
    require(deposit["ledger"] < grant["ledger"] < ledger == second["ledger"], "Expected one shared ledger")
    methods = ["deposit", "register_capability", "spend_with_capability", "spend_with_capability"]
    records, vaults, args = zip(*(invocation(*parts) for parts in zip(rows, metadata, methods, strict=True)), strict=True)
    vault = vaults[0]
    cap, agent, seller, asset, price, expiry, intent = args[1]
    require(len(set(vaults)) == 1 and args[0] == [3 * PRICE] and price == PRICE and asset == XLM
            and expiry >= ledger and args[2] == args[3] == [agent, seller, PRICE, cap, intent]
            and first["parameters"] == second["parameters"], "Different purchase terms")
    transfers = [(deposit["source_account"], vault, 3 * PRICE), None, (vault, seller, PRICE), None]
    for row, record, move in zip(rows, records, transfers, strict=True):
        expected, changes = [], None
        if move:
            src, dst, amount = move
            expected = [(["transfer", src, dst, "native"], amount)]
            changes = [{"asset_type": "native", "type": "transfer", "from": src, "to": dst,
                        "amount": f"{amount // 10_000_000}.{amount % 10_000_000:07d}"}]
        require(payment.transfers(record, XLM) == expected and row["asset_balance_changes"] == changes,
                "Unexpected seller transfer")
    key = Keypair.from_public_key(agent)
    payloads = set()
    for record, reason in zip(records[2:], [0, 12], strict=True):
        digest, (signer,) = trial.authorization(record, agent)
        require(signer["public_key"] == key.raw_public_key().hex(), "Different signing agent")
        try:
            key.verify(digest, bytes.fromhex(signer["signature"]))
        except BadSignatureError as exc:
            raise ValueError("Invalid agent signature") from exc
        payloads.add(digest)
        decision = payment.receipt(record)
        require(decision["approved"] is (reason == 0) and decision["reason"] == reason
                and decision["spent_today"] == PRICE, "Unexpected vault decision")
    require(len(payloads) == 2, "Expected distinct authorizations")
    if live:
        payment.check_network({"transactions": rows}, records, rpc=False)
    return sum(int(r["fee_charged"]) for r in rows[1:])
