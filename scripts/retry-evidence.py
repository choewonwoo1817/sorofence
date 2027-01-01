"""Reconcile published Stellar and Base USDC debits. No wallet, signature or submission."""
import argparse
import csv
import hashlib
import io
import json
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "docs/retry-receipts.json"
SOURCE = "https://github.com/Dexter-DAO/dexter-x402-sdk/blob/06c49daa4db5411a49c26f95e082fbc4be511fc7/FINDINGS-pay-timeout-double-charge-2026-05-21.md"
TX = ("0x9c2001108c46d8b5a048897e4e604ff7a1b5dbe654089c214226c679b32e09d0",
      "0x8cd421e0246bee1792674c751e187b2ffbda8710e3c8939fa8b69b40f0d8e3ad")
TOKEN = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
FROM = "e1b4eec2f02c8e55d5d68e2fd060cd282923e73d"
TO = "29322ea7ecb34aa6164cb2ddeb9ce650902e4f60"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read():
    def rpc(method, params):
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        return httpx.post("https://mainnet.base.org", json=payload, timeout=20).raise_for_status().json()["result"]
    require(rpc("eth_chainId", []) == "0x2105", "Not Base")
    rows = []
    for tx in TX:
        r = rpc("eth_getTransactionReceipt", [tx])
        log, = [item for item in r["logs"] if item["address"].lower() == TOKEN and item["topics"][:1] == [TRANSFER]]
        require(not log["removed"] and log["transactionHash"] == tx and log["blockHash"] == r["blockHash"],
                "Inconsistent transfer")
        rows.append({**{k: r[k] for k in ("transactionHash", "blockNumber", "blockHash", "status")},
                     "transfer": {k: log[k] for k in ("address", "topics", "data", "logIndex")}})
    return {"source": SOURCE, "network": "Base", "receipts": rows}


def verify(doc):
    require(doc["source"] == SOURCE and doc["network"] == "Base", "Source mismatch")
    for tx, block, row in zip(TX, (46267735, 46267744), doc["receipts"], strict=True):
        require(row["transactionHash"] == tx and row["status"] == "0x1" and int(row["blockNumber"], 16) == block,
                "Wrong receipt")
        log = row["transfer"]
        require(log["address"].lower() == TOKEN and log["topics"] == [TRANSFER, "0x"+FROM.zfill(64), "0x"+TO.zfill(64)]
                and int(log["data"], 16) == 250000, "USDC transfer mismatch")


PUBLIC_SOURCE = "https://useagentledger.xyz/blog/x402-phantom-charge/"
STELLAR_TX = ("f03a5d5b1da5c888b7d42936052241f75af8a217a55900136e8d4b4597ca4e99",
              "9f102575897c5e277b6adee0ff7ab452373c79f6a951778b528b79db7ea40c31")
PUBLIC_ISSUER = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"


def stellar_debit(operations, expected):
    """Keep only the public payment facts. Delivery and reimbursement come from the publisher."""
    op, = operations
    change, = op["asset_balance_changes"]
    require(op["transaction_hash"] == expected and op["transaction_successful"] is True
            and op["type"] == "invoke_host_function", "Expected a successful Stellar invocation")
    require(change["type"] == "transfer" and change["asset_code"] == "USDC"
            and change["asset_issuer"] == PUBLIC_ISSUER and change["amount"] == "0.0200000"
            and change["from"] != change["to"], "Unexpected Stellar payment")
    return {k: op[k] for k in ("transaction_hash", "created_at", "asset_balance_changes")}


def load_base():
    raw = FILE.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == "68c87686ebbf37f788afcc7467c120c7d5dc809e66219491bab747d9afb4d0ac",
            "Base debit snapshot changed")
    data = json.loads(raw)
    verify(data)
    return data


def stellar_fees(payer, live):
    from stellar_sdk import FeeBumpTransactionEnvelope, Network, xdr

    from scripts.receipts.orders import verify_signature

    raw = (ROOT / "docs/stellar-fees.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == "a844b9164f06e08d390f3d2de1e721552c75260278d817448cb438993c86bd9a",
            "Mainnet fee records changed")
    sponsors = set()
    fees = []
    for tx, row in zip(STELLAR_TX, json.loads(raw), strict=True):
        outer = FeeBumpTransactionEnvelope.from_xdr(row["envelope_xdr"], Network.PUBLIC_NETWORK_PASSPHRASE)
        inner = outer.transaction.inner_transaction_envelope
        sponsor = outer.transaction.fee_source.account_id
        require(outer.hash_hex() == row["hash"] == tx and sponsor == row["fee_account"] != payer,
                "Unexpected sponsored transaction")
        verify_signature(outer, sponsor)
        verify_signature(inner, inner.transaction.source.account_id)
        result = xdr.TransactionResult.from_xdr(row["result_xdr"])
        pair = result.result.inner_result_pair
        require(result.result.code == xdr.TransactionResultCode.txFEE_BUMP_INNER_SUCCESS and
                pair.transaction_hash.hash == inner.hash() and pair.result.result.code == xdr.TransactionResultCode.txSUCCESS
                and str(result.fee_charged.int64) == row["fee_charged"], "Unexpected fee result")
        if live:
            actual = httpx.get(f"https://horizon.stellar.org/transactions/{tx}", timeout=25).raise_for_status().json()
            require(actual["successful"] is True and all(actual[k] == v for k, v in row.items()),
                    "Mainnet fee record changed")
        sponsors.add(sponsor)
        fees.append(result.fee_charged.int64)
    require(len(sponsors) == 1 and fees == [23579, 23579], "Unexpected sponsor or fee schedule")
    return sum(fees)


def verify_stellar(live=False):
    raw = (ROOT / "docs/stellar-retry.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == "fec2e4e435ccb24d3a174502061afa51873dc44df3aaa36edb6e6bb228147bc6",
            "Stellar debit snapshot changed")
    data = json.loads(raw)
    require(data["source"] == PUBLIC_SOURCE, "Unexpected Stellar case")
    first, second = data["operations"]
    require(first["asset_balance_changes"] == second["asset_balance_changes"]
            and [first["created_at"], second["created_at"]] == ["2026-08-05T07:29:36Z", "2026-08-05T07:32:23Z"],
            "Expected the same transfer terms 167 seconds apart")
    for sample, tx in zip(data["operations"], STELLAR_TX, strict=True):
        debit = stellar_debit([sample], tx)
        if live:
            url = f"https://horizon.stellar.org/transactions/{tx}/operations"
            response = httpx.get(url, timeout=25).raise_for_status().json()
            require(stellar_debit(response["_embedded"]["records"], tx) == debit, "Stellar receipt changed")
    fees = stellar_fees(first["asset_balance_changes"][0]["from"], live)
    print(f"Mainnet network fees: {fees} stroops paid by one sponsor, separate from the buyer's USDC.")
    return first["asset_balance_changes"][0]["to"]


def paired_comparison(pairs):
    """Reconcile the two external arms without inventing acceptance, refunds or operating costs."""
    from scripts import order_audit
    from scripts.receipts.delivery import retry_trial

    def observations(arm):
        stream = io.StringIO()
        writer = csv.writer(stream)
        writer.writerow(order_audit.COST_HEADER)
        for pair in pairs:
            key = pair["seller"] + "-" + pair["pattern"]
            for event in pair[arm]:
                ref = event["tx"] + ":" + str(event["log_index"])
                writer.writerow([key, key, key, "settled", ref, "unconfirmed", "micro_USDC",
                                 event["micros"], "", "", "", "", ""])
        stream.seek(0)
        return stream

    comparison = order_audit.compare(observations("control"), observations("gate"))
    control, gate = comparison["baseline"], comparison["candidate"]
    require(control["orders_with_multiple_transfers"] == 10 and gate["orders_with_multiple_transfers"] == 0
            and comparison["baseline_minus_candidate"] is None, "Unexpected external comparison")
    # Run each labelled order independently. retry_trial also tests a separately approved repeat.
    refused = sum(retry_trial(p["control"][0]["recipient"], p["control"][0]["micros"]) for p in pairs)
    require(refused == control["gross"] - gate["gross"], "Local retry replay differs")
    return comparison, refused


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    data = load_base()
    if args.live:
        require(read() == data, "Base receipts differ")
    sys.path.insert(0, str(ROOT))
    from scripts import paired_retries
    from scripts.receipts.delivery import retry_trial

    result, rejected = paired_comparison(paired_retries.verify(live=args.live))
    print("External Base trial, 10 orders: control", result["baseline"]["gross"],
          "vs gate", result["candidate"]["gross"], "micro-USDC. Net difference unknown.")
    print("Local SoroFence replay: 10 retries refused,", rejected,
          "micro-USDC withheld. 10 new approvals accepted.")
    seller = verify_stellar(args.live)
    require(retry_trial(seller, 20_000) == 20_000, "Stellar replay differs")
    print("Stellar mainnet: two 0.02 USDC transfers, 167 seconds apart. Publisher reports the first unrefunded.")
    print("Local model: one approval with a settled debit holds the retry. Service may still be missing.")
    price = int(data["receipts"][0]["transfer"]["data"], 16)
    require(retry_trial(TO, price) == price, "Unexpected retry payout")
    print("Local policy replay: a shared grant refuses a second 0.25 USDC. A fresh grant pays again.")
    print("Two transfers of 0.25 USDC, nine blocks apart. Timeout and retry attribution comes from the publisher.")
