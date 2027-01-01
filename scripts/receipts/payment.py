"""Verify the separate x402 market-intel purchase. Read only, no wallet required."""

import argparse
import gzip
import hashlib
import json
from collections import Counter
from pathlib import Path

import httpx
from stellar_sdk import Address, Keypair, Network, TransactionEnvelope, scval, xdr

from console.history import HORIZON, RPC, check_transaction, fetch
from console.spend_receipts import verified_metadata
from x402_demo.live_testnet import NATIVE_SAC_TESTNET as XLM
from x402_demo.live_testnet import contract_id_from_create_tx
from x402_demo.merchant import capability_terms
from x402_demo.rpc import SorobanRpcClient, _plain

ROOT = Path(__file__).resolve().parents[2]
PROOF = ROOT / "deploy/x402-capability-proof.json"
ARCHIVE = ROOT / "docs/x402-capability-xdr.json.gz"
ARCHIVE_HASH = "cb33171979259e88a3592780d8d34281088c44b65b73dd072bb160ed40c99eea"
OPTIMIZED_ARCHIVE = ROOT / "docs/purchase-http-xdr.json.gz"
OPTIMIZED_HASH = "925689de564b2983db2dd7f2e4486eb96ec731aeaa23521bd971f564617faaef"
NETWORK = Network.TESTNET_NETWORK_PASSPHRASE
KINDS = ["upload", "create", "deposit", "register", "register_capability", "spend_with_capability"]
PRICE = 15_000_000
DEPOSIT = 200_000_000


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load_archive(path=ARCHIVE, expected=ARCHIVE_HASH):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, "XDR archive checksum mismatch")
    return json.loads(gzip.decompress(raw))


def decode(value):
    return _plain(scval.to_native(value))


def signed_operation(tx, record, signer):
    require((record["txHash"], record["ledger"], record["status"]) == (tx["hash"], tx["ledger"], "SUCCESS"),
            "transaction hash, ledger or status differs")
    envelope = TransactionEnvelope.from_xdr(record["envelopeXdr"], NETWORK)
    require(envelope.hash_hex() == tx["hash"], "wrong Testnet envelope hash")
    require(xdr.TransactionResult.from_xdr(record["resultXdr"]).result.code == xdr.TransactionResultCode.txSUCCESS,
            "transaction result is not SUCCESS")
    require(envelope.transaction.source.account_id == signer, "wrong transaction source")
    signature, = envelope.signatures
    Keypair.from_public_key(signer).verify(envelope.hash(), signature.signature)
    op, = envelope.transaction.operations
    require(op.source is None, "unexpected operation source override")
    return envelope, op.host_function


def events(record):
    meta = xdr.TransactionMeta.from_xdr(record["resultMetaXdr"]).v4
    operation, = meta.operations
    return [(Address.from_raw_contract(e.contract_id.contract_id.hash).address,
             [decode(t) for t in e.body.v0.topics], decode(e.body.v0.data))
            for e in operation.events if e.contract_id is not None]


def verify(doc, records, *, optimized=False):
    txs = doc["transactions"]
    require(len(records) == 6 and [t["kind"] for t in txs] == KINDS, "incomplete payment history")
    require([r["ledger"] for r in records] == sorted({r["ledger"] for r in records}), "wrong ledger order")
    require(doc["network_passphrase"] == NETWORK and doc["network"] == "testnet" and doc["rpc_url"] == RPC,
            "wrong network")
    require(doc["ok"] is True and doc["settlement_tx"] == txs[-1] and doc["payment_method"] == KINDS[-1],
            "invalid settlement summary")
    owner, vault = doc["owner_address"], doc["contract_id"]
    resource, quote, receipt = doc["resource"], doc["requirement"], doc["receipt"]
    agent, merchant = resource["agent_address"], resource["merchant_address"]
    require(len({owner, agent, merchant}) == 3, "expected three separate accounts")
    require((resource["id"], resource["path"], resource["amount"], resource["amount_xlm"]) ==
            ("market-intel", "/x402/market-intel", str(PRICE), "1.5"), "incorrect resource or price")
    extra = quote["extra"]
    terms = capability_terms("market-intel", merchant, PRICE, extra["nonce"])
    cap, intent = terms["cap_id"], terms["intent_hash"]
    require((quote["network"], quote["scheme"], quote["asset"], quote["payTo"], quote["amount"]) ==
            ("stellar:testnet", "exact", XLM, merchant, str(PRICE)), "wrong payment terms")
    require(extra["contract_id"] == vault and all(extra.get(k) == v for k, v in terms.items()),
            "challenge is not bound to this grant")
    ledger, closed = txs[-1]["ledger"], int(records[-1]["createdAt"])
    expiry = doc["expiry_ledger"]
    require(ledger <= expiry and extra["expires_at"] - quote["maxTimeoutSeconds"] <= closed <= extra["expires_at"],
            "payment outside grant or quote lifetime")

    policy = {"active": True, "allowed_merchants": [merchant], "daily_limit": 2 * PRICE,
              "per_tx_limit": PRICE, "expires_at": 0}
    require(doc["policy"] == {"allowed_merchants": [merchant], "daily_limit": str(2 * PRICE),
                              "per_tx_limit": str(PRICE), "expires_at": 0}, "policy summary mismatch")
    calls = [
        ("deposit", [DEPOSIT]),
        ("register_agent", [agent, policy]),
        ("register_capability", [cap, agent, merchant, XLM, PRICE, expiry, intent]),
        ("spend_with_capability", [agent, merchant, PRICE, cap, intent]),
    ]
    if optimized:
        wasm = json.loads((ROOT / "deploy/purchase-build.json").read_bytes())["policy"]
    else:
        reference = json.loads((ROOT / "deploy/current-onchain-proof.json").read_bytes())
        wasm = reference["contracts"]["org_a_sentinel_policy"]
    for i, (tx, record) in enumerate(zip(txs, records, strict=True)):
        envelope, host = signed_operation(tx, record, agent if i == 5 else owner)
        if i == 0:
            require(hashlib.sha256(host.wasm).hexdigest() == doc["wasm"]["sha256"] == wasm["wasm_sha256"]
                    and len(host.wasm) == doc["wasm"]["size"] == wasm["wasm_bytes"], "wrong uploaded WASM")
        elif i == 1:
            create = host.create_contract_v2
            require(contract_id_from_create_tx(envelope) == vault
                    and create.executable.wasm_hash.hash.hex() == wasm["wasm_sha256"]
                    and [decode(a) for a in create.constructor_args] == [owner, XLM], "wrong vault creation")
        else:
            call = host.invoke_contract
            require(Address.from_xdr_sc_address(call.contract_address).address == vault and
                    (call.function_name.sc_symbol.decode(), [decode(a) for a in call.args]) == calls[i - 2],
                    f"wrong {tx['kind']} invocation")

    batches = [events(r) for r in records]
    transfers = [(i, topics, data) for i, batch in enumerate(batches) for source, topics, data in batch
                 if source == XLM and topics[:1] == ["transfer"]]
    require(transfers == [(2, ["transfer", owner, vault, "native"], DEPOSIT),
                          (5, ["transfer", vault, merchant, "native"], PRICE)], "unexpected native XLM movement")
    totals = {"amount": PRICE, "daily_remaining": PRICE, "spent_today": PRICE}
    expected = [
        (4, ["capability_registered", cap, agent], {"expiry_ledger": expiry, "intent_hash": intent,
                                                   "max_amount": PRICE, "merchant": merchant}),
        (5, ["spend_approved", agent, merchant], totals),
        (5, ["capability_spent", agent, cap], {**totals, "merchant": merchant, "intent_hash": intent,
                                               "consumed_ledger": ledger}),
    ]
    names = {topics[0] for _, topics, _ in expected}
    actual = [(i, topics, data) for i, batch in enumerate(batches) for source, topics, data in batch
              if source == vault and topics and topics[0] in names]
    require(actual == expected, "grant or settlement events differ")
    returned = decode(xdr.TransactionMeta.from_xdr(records[-1]["resultMetaXdr"]).v4.soroban_meta.return_value)
    require(returned == {"approved": True, "reason": 0, "day": closed // 86400,
                         "spent_today": PRICE, "daily_remaining": PRICE}, "wrong contract return value")
    require(doc["preview"] == {**returned, "reason": "None"}, "preview does not match contract result")
    fields = {**terms, "transaction": txs[-1]["hash"], "ledger": ledger, "consumed_ledger": ledger,
              "created_at": closed, "nonce": extra["nonce"], "contract_id": vault, "merchant": merchant,
              "payer": agent, "amount": str(PRICE), "asset": XLM, "network": "stellar:testnet",
              "settlement_mode": "vault_capability", "policy_event": "SpendApproved",
              "capability_event": "CapabilitySpent", "spent_today": str(PRICE), "daily_remaining": str(PRICE)}
    require(receipt["approved"] is True and all(receipt.get(k) == v for k, v in fields.items()),
            "merchant receipt does not match the payment")
    require([r["status"] for r in doc["http"]] == [402, 200, 402, 402] and
            [r["code"] for r in doc["http"][1:]] == ["settled", "nonce_already_used", "tx_already_redeemed"],
            "unexpected recorded HTTP flow")
    for rows in (doc["steps"], doc["verification_checks"]):
        require(len(rows) == len({r["id"] for r in rows}) == 10 and all(r["ok"] is True for r in rows),
                "incomplete merchant checks")

    for record in records:
        verified_metadata(record)


def compare_rpc(saved, current):
    require(all(current.get(k) == v for k, v in saved.items() if k != "resultMetaXdr"),
            f"RPC transaction unavailable or different for {saved['txHash']}")
    # RPC nodes can return different diagnostics and different ordering of
    # ledger changes. Preserve multiplicity and compare contract events in order.
    a, b = (xdr.TransactionMeta.from_xdr(r["resultMetaXdr"]).v4 for r in (saved, current))
    before, = a.operations
    after, = b.operations
    require(a.events == b.events and before.events == after.events and a.soroban_meta == b.soroban_meta,
            "RPC event or return value mismatch")
    for left, right in [(a.tx_changes_before, b.tx_changes_before), (before.changes, after.changes),
                        (a.tx_changes_after, b.tx_changes_after)]:
        require(Counter(x.to_xdr() for x in left.ledger_entry_changes) ==
                Counter(x.to_xdr() for x in right.ledger_entry_changes), "RPC ledger changes differ")


def check_network(doc, records, *, rpc):
    rpc_matches = 0
    with httpx.Client(base_url=HORIZON, timeout=30, follow_redirects=False) as client:
        require(fetch(client, "/")["network_passphrase"] == NETWORK, "wrong Horizon network")
        for tx, saved in zip(doc["transactions"], records, strict=True):
            item = fetch(client, "/transactions/" + tx["hash"])
            check_transaction(item, {**tx, "status": "SUCCESS"})
            require(item["envelope_xdr"] == saved["envelopeXdr"] and item["result_xdr"] == saved["resultXdr"],
                    "live Horizon envelope or result mismatch")
            if rpc:
                response = client.post(RPC, json={"jsonrpc": "2.0", "id": 1, "method": "getTransaction",
                                                  "params": {"hash": tx["hash"]}})
                current = response.raise_for_status().json().get("result") or {}
                if (current.get("status") == "NOT_FOUND"
                        and saved["ledger"] < current.get("oldestLedger", 0) <= current.get("latestLedger", 0)):
                    verified_metadata(saved)
                else:
                    compare_rpc(saved, current)
                    rpc_matches += 1
    if rpc:
        client = SorobanRpcClient(RPC)
        vault = doc["contract_id"]
        try:
            cap = scval.to_bytes(bytes.fromhex(doc["receipt"]["cap_id"]))
            require(client.get_config(vault) == {"owner": doc["owner_address"], "token": XLM, "paused": False},
                    "current vault configuration mismatch")
            require(client.simulate_call(vault, "get_nullifier", [cap]) == {
                "consumed_ledger": doc["receipt"]["ledger"], "consumed_at": doc["receipt"]["created_at"],
            }, "consumption record differs")
            require(client.simulate_call(vault, "vault_balance") == DEPOSIT - PRICE, "current balance differs")
        finally:
            client.close()
    return rpc_matches


def receipt(record):
    meta = xdr.TransactionMeta.from_xdr(record["resultMetaXdr"]).v4
    return decode(meta.soroban_meta.return_value)


def transfers(record, asset):
    return [(topics, amount) for issuer, topics, amount in events(record)
            if issuer == asset and topics[0] == "transfer"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true", help="verify Horizon results and current vault state, plus retained RPC metadata")
    mode.add_argument("--horizon", action="store_true", help="require live Horizon, use saved event metadata")
    parser.add_argument("--optimized", action="store_true", help="check the independent low-rent vault")
    args = parser.parse_args()
    if args.optimized:
        doc = json.loads((ROOT / "deploy/purchase-http.json").read_bytes())
        records = load_archive(OPTIMIZED_ARCHIVE, OPTIMIZED_HASH)
    else:
        doc, records = json.loads(PROOF.read_bytes()), load_archive()
    verify(doc, records, optimized=args.optimized)
    print("Archive: 6/6 signed Testnet transactions, grant, 1.5 XLM transfer and receipt matched.")
    print("Recorded HTTP: 402 -> 200 -> 402 -> 402. Both replay responses were merchant-side decisions.")
    if args.live or args.horizon:
        rpc_matches = check_network(doc, records, rpc=args.live)
        print("Horizon: 6/6 live envelopes, ledgers and outcomes matched.")
    if args.live:
        print(f"6/6 result commitments matched, {rpc_matches} direct RPC matches. Grant consumed in ledger", doc["receipt"]["ledger"],
              "and vault balance is 18.5 XLM.")
