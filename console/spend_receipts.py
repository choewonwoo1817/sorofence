"""Verify the Stellar operation result commitment for each recorded spend."""

import hashlib
import json
from datetime import datetime

from stellar_sdk import Address, FeeBumpTransactionEnvelope, Network, StrKey, TransactionBuilder, scval, xdr

from sorofence_core.resources import DATA_ROOT
from x402_demo.live_testnet import NATIVE_SAC_TESTNET
from x402_demo.rpc import DENY_REASONS, _decode_event

ROOT = DATA_ROOT


def _event(contract, name, topics, data):
    body = xdr.ContractEventV0([scval.to_symbol(name), *topics], data)
    return xdr.ContractEvent(
        xdr.ExtensionPoint(0), xdr.ContractID(xdr.Hash(StrKey.decode_contract(contract))),
        xdr.ContractEventType.CONTRACT, xdr.ContractEventBody(0, body),
    )


def check_result_commitment(result_xdr, receipt, events, *, inner_hash=None):
    result = xdr.TransactionResult.from_xdr(result_xdr).result
    if result.code == xdr.TransactionResultCode.txFEE_BUMP_INNER_SUCCESS:
        pair = result.inner_result_pair
        if pair is None or (inner_hash is not None and pair.transaction_hash.hash != inner_hash):
            raise ValueError("Fee bump inner transaction mismatch")
        result = pair.result.result
    elif inner_hash is not None:
        raise ValueError("Expected successful fee bump result")
    if result.code != xdr.TransactionResultCode.txSUCCESS:
        raise ValueError("Unsuccessful Stellar result")
    results = result.results or []
    encoded = xdr.InvokeHostFunctionSuccessPreImage(receipt, events).to_xdr_bytes()
    op = results[0].tr if len(results) == 1 else None
    host = op.invoke_host_function_result if op else None
    if not host or not host.success or hashlib.sha256(encoded).digest() != host.success.hash:
        raise ValueError("Contract events or return value differ from Stellar result")


def verified_metadata(record):
    meta = xdr.TransactionMeta.from_xdr(record["resultMetaXdr"]).v4
    operation, = meta.operations
    check_result_commitment(record["resultXdr"], meta.soroban_meta.return_value, operation.events)
    return operation.events


def verify_spend(row, evidence, tx, audit=None):
    """Compare the expected return value and ordered events with the result XDR.

    The caller first checks the network, transaction hash, ledger and outcome.
    Stellar CAP-0046-02 commits to the entire event list, including token transfers.
    """
    vault = evidence["contract_id"]
    envelope = TransactionBuilder.from_xdr(row["envelope_xdr"], Network.TESTNET_NETWORK_PASSPHRASE)
    if envelope.hash_hex() != row["hash"]:
        raise ValueError("Unexpected spend envelope")
    inner_hash = None
    if isinstance(envelope, FeeBumpTransactionEnvelope):
        envelope = envelope.transaction.inner_transaction_envelope
        inner_hash = envelope.hash()
    elif xdr.TransactionResult.from_xdr(row["result_xdr"]).result.code != xdr.TransactionResultCode.txSUCCESS:
        raise ValueError("Expected a regular successful Stellar result")
    operations = envelope.transaction.operations
    if len(operations) != 1 or row["hash"] != tx["hash"] or row["ledger"] != tx["ledger"]:
        raise ValueError("Unexpected spend transaction")
    host = getattr(operations[0], "host_function", None)
    call = host.invoke_contract if host else None
    if not call:
        raise ValueError("Missing spend invocation")
    accounts = evidence["accounts"]
    agent = scval.to_address(accounts[tx["agent_id"].replace("-", "_")])
    merchant = scval.to_address(accounts[tx["merchant_id"].replace("-", "_")])
    amount = scval.to_int128(int(tx["amount"]))
    if (Address.from_xdr_sc_address(call.contract_address).address != vault
            or call.function_name.sc_symbol != b"spend" or call.args != [agent, merchant, amount]):
        raise ValueError("Spend invocation differs from the receipt")
    if type(tx["approved"]) is not bool or tx["approved"] != (tx["reason"] == "None"):
        raise ValueError("Inconsistent spend decision")
    reason = scval.to_uint32(DENY_REASONS.index(tx["reason"]))
    totals = {key: scval.to_int128(int(tx[key])) for key in ("daily_remaining", "spent_today")}
    receipt = scval.to_struct({
        "approved": scval.to_bool(tx["approved"]), "day": scval.to_uint64(tx["day"]), "reason": reason, **totals,
    })
    events = []
    if tx["approved"]:
        events.append(_event(NATIVE_SAC_TESTNET, "transfer", [
            scval.to_address(vault), merchant, scval.to_string("native"),
        ], amount))
    if evidence["kind"] == "submission":
        recorded = xdr.ContractEvent.from_xdr(audit[tx["hash"]])
        if (StrKey.encode_contract(recorded.contract_id.contract_id.hash) != vault
                or scval.to_native(recorded.body.v0.topics[0]) != "audit_chain_advanced"):
            raise ValueError("Expected the owner vault audit event")
        events.append(recorded)
    name = "spend_approved" if tx["approved"] else "spend_denied"
    fields = totals if tx["approved"] else {"reason": reason}
    events.append(_event(vault, name, [agent, merchant], scval.to_struct({"amount": amount, **fields})))
    check_result_commitment(row["result_xdr"], receipt, events, inner_hash=inner_hash)
    body = events[-1].body.v0
    event = _decode_event(vault, "", [scval.to_native(t) for t in body.topics], scval.to_native(body.data))
    event.update(tx_hash=tx["hash"], ledger=tx["ledger"])
    if "created_at" in row:
        event["ledger_close_at"] = int(datetime.fromisoformat(row["created_at"].replace("Z", "+00:00")).timestamp())
    return event


def check_spends(rows, root=ROOT):
    audit = json.loads((root / "deploy/owner-audit-events.json").read_bytes())
    decisions = {}
    for filename, count in (("testnet-evidence", 13), ("rehearsal-evidence", 13), ("x402-session-evidence", 11)):
        doc = json.loads((root / "deploy" / f"{filename}.json").read_bytes())
        spends = [t for t in doc["transactions"] if t["kind"] == "spend"]
        if len(spends) != count:
            raise ValueError(f"Unexpected spend count in {filename}")
        for tx in spends:
            key = tx["hash"]
            if key in decisions:
                raise ValueError("Duplicate spend transaction")
            decisions[key] = verify_spend(rows[key], doc, tx, audit)
    return decisions
