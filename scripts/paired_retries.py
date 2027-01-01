"""Check twzrd-sol's November 24 retry experiment against Base USDC receipts."""
import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.receipts.delivery import TRANSFER, USDC  # noqa: E402
from scripts.receipts.payment import require  # noqa: E402

FILE = ROOT / "docs/paired-retries.json"
DIGEST = "e60a21c80e23810a1653cde116ea5db29b478e072d87ade1a8470360e76a67b2"
SOURCE = "https://github.com/x402-foundation/x402/issues/4367#issuecomment-7144909920"
PAYER = "0xfb9819456bd9248a9d3c9e12f4cb7bbda5fc2578"
SELLERS = ("bitrefill", "slamai", "laso", "api-xpay", "clashofcoins")


def debit(tx, receipt, *, payer=PAYER):
    """Reduce one successful receipt to its single USDC transfer from the published payer."""
    require(receipt and receipt["transactionHash"] == tx and receipt["status"] == "0x1", "Wrong receipt")
    logs = [e for e in receipt["logs"] if e["address"] == USDC and e["topics"][:1] == [TRANSFER]]
    require(len(logs) == 1, "Expected one USDC transfer")
    log = logs[0]
    require(log["removed"] is False and all(log[k] == receipt[k] for k in
            ("transactionHash", "blockHash", "blockNumber")), "Detached transfer")
    _, sender, recipient = log["topics"]
    require(sender == "0x" + payer[2:].zfill(64) and re.fullmatch("0x0{24}[0-9a-f]{40}", recipient)
            and re.fullmatch("0x[0-9a-f]{64}", log["data"]), "Wrong payer or malformed transfer")
    return {"tx": tx, "block_hash": log["blockHash"], "log_index": int(log["logIndex"], 16),
            "recipient": "0x" + recipient[-40:], "micros": int(log["data"], 16)}


def batch_read(client, method, params):
    """Match JSON-RPC results to requests even if the server changes their order."""
    requests = [dict(jsonrpc="2.0", id=i, method=method, params=p) for i, p in enumerate(params)]
    replies = client.post("/", json=requests).raise_for_status().json()
    require(isinstance(replies, list) and len(replies) == len(requests)
            and all(isinstance(r, dict) and type(r.get("id")) is int and r.get("result")
                    and "error" not in r for r in replies)
            and {r["id"] for r in replies} == set(range(len(requests))), f"Incomplete {method} batch")
    return [r["result"] for r in sorted(replies, key=lambda r: r["id"])]


def check_live(transfers, *, payer=PAYER, timestamps=False):
    with httpx.Client(base_url="https://mainnet.base.org", timeout=30) as client:
        chain = client.post("/", json=dict(jsonrpc="2.0", id=0, method="eth_chainId", params=[]))
        require(chain.raise_for_status().json().get("result") == "0x2105", "Expected Base")
        for start in range(0, len(transfers), 8):
            if start:
                time.sleep(1.25)
            batch = transfers[start:start + 8]
            receipts = batch_read(client, "eth_getTransactionReceipt", [[r["tx"]] for r in batch])
            for row, receipt in zip(batch, receipts, strict=True):
                actual = debit(row["tx"], receipt, payer=payer)
                if timestamps:
                    actual["block"] = int(receipt["blockNumber"], 16)
                require(actual == {k: row[k] for k in actual}, "Base transfer differs")
            if timestamps:
                blocks = batch_read(client, "eth_getBlockByNumber", [[hex(r["block"]), False] for r in batch])
                for row, block in zip(batch, blocks, strict=True):
                    require(block["hash"] == row["block_hash"] and int(block["number"], 16) == row["block"]
                            and int(block["timestamp"], 16) == row["timestamp"] and row["tx"] in block["transactions"],
                            "Base block or timing differs")


def verify(live=False):
    """Return ten publisher-labeled pairs and their gross debit totals in micro-USDC."""
    raw = FILE.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == DIGEST, "Retry snapshot changed")
    doc = json.loads(raw)
    require(doc["source"] == SOURCE and doc["network"] == "Base" and doc["token"] == USDC
            and doc["payer"] == PAYER, "Unexpected trial")
    pairs, excluded = doc["pairs"], doc["excluded"]["outbid.sh"]
    require([(p["seller"], p["pattern"]) for p in pairs] == [(s, t) for s in SELLERS for t in ("T1", "T2")]
            and len(excluded) == 2, "Unexpected trial groups")
    transfers = []
    for pair in pairs:
        first, second = pair["control"]
        gate, = pair["gate"]
        rows = [first, second, gate]
        require(len({(r["recipient"], r["micros"]) for r in rows}) == 1 and first["micros"] > 0,
                "Payment terms differ within a pair")
        transfers.extend(rows)
        pair["control_micros"] = first["micros"] + second["micros"]
        pair["gate_micros"] = gate["micros"]
    transfers.extend(excluded)
    require(len({r["tx"] for r in transfers}) == 32 and sum(r["micros"] for r in transfers) == 56_000,
            "Unexpected transaction count or total")
    if live:
        check_live(transfers)
    return pairs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="compare all 32 receipts with Base mainnet")
    args = parser.parse_args()
    pairs = verify(args.live)
    print("Base USDC, 32 transfers.", "Live receipts matched." if args.live else "Pinned snapshot only.")
    for arm in ("control", "gate"):
        print(arm, sum(len(p[arm]) for p in pairs), "transfers,", sum(p[arm + "_micros"] for p in pairs), "micro-USDC")
    print("Excluded two separate outbid.sh transfers. Seller, retry and arm labels come from twzrd-sol.")
    print("Gross debits only. Delivery, refunds and net losses are unknown.")
