"""Check the two JarvisClaw payments and a bounded search for direct Base USDC returns."""
import hashlib
import json

import httpx

from .delivery import TRANSFER, USDC
from .payment import ROOT, require

FILE = ROOT / "docs/return-window.json"
DIGEST = "f435f1fce66b835ee525b6dc9fef68136c1a221ddef8cb3c84369f4a57005e8b"
QUERY = ("https://base.blockscout.com/api?module=logs&action=getLogs&fromBlock=49722531&toBlock=77290811"
         "&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
         f"&topic0={TRANSFER}&topic0_1_opr=and&topic1={{}}&topic0_2_opr=and&topic1_2_opr=and&topic2={{}}")


def _read(url):
    response = httpx.get(url, timeout=25).raise_for_status()
    require(response.status_code == 200, "Incomplete Blockscout response")
    return response.json()


def _topics(doc):
    return tuple("0x" + doc[key][2:].zfill(64) for key in ("payer", "payee"))


def _snapshot():
    raw = FILE.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == DIGEST, "Return window snapshot changed")
    doc = json.loads(raw)
    payer, payee = _topics(doc)
    forward, reverse = QUERY.format(payer, payee), QUERY.format(payee, payer)
    require(doc["forward_url"] == forward and doc["reverse_url"] == reverse, "Unexpected Blockscout queries")
    require(doc["reverse"] == {"status": "0", "message": "No logs found", "result": []},
            "Expected an empty reverse search")
    return doc


def _check(doc, forward, reverse):
    require(isinstance(forward, dict) and set(forward) == {"status", "message", "result"}
            and forward["status"] == "1" and forward["message"] == "OK"
            and isinstance(forward["result"], list) and len(forward["result"]) == 2,
            "Expected both Blockscout payments")
    payer, payee = _topics(doc)
    for log, row in zip(forward["result"], doc["payments"], strict=True):
        expected = {"transactionHash": row["tx"], "blockNumber": hex(row["block"]),
                    "logIndex": hex(row["log_index"]), "data": f"0x{row['micros']:064x}",
                    "address": USDC, "topics": [TRANSFER, payer, payee, None]}
        require(isinstance(log, dict) and log.get("removed", False) is False
                and all(log.get(k) == v for k, v in expected.items()), "Base payment differs")
    require(reverse == doc["reverse"], "Blockscout reverse search changed or unavailable")
    return [row["tx"] for row in doc["payments"]]


def verify_exports(forward, reverse):
    """Compare parsed JSON responses saved from the two published URLs, offline."""
    return _check(_snapshot(), forward, reverse)


def verify(live=False):
    """Return the two payment hashes in order. Other reimbursement paths remain unknown."""
    doc = _snapshot()
    if live:
        return _check(doc, _read(doc["forward_url"]), _read(doc["reverse_url"]))
    return [row["tx"] for row in doc["payments"]]
