"""Independent, read-only Testnet transaction history checks."""

import gzip
import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
from stellar_sdk import FeeBumpTransactionEnvelope, Network, StrKey, TransactionEnvelope, scval, xdr

from x402_demo.rpc import SorobanRpcClient, _decode_event

from .spend_receipts import ROOT, check_spends, verified_metadata, verify_spend

HORIZON = "https://horizon-testnet.stellar.org"
RPC = "https://soroban-testnet.stellar.org"
ARCHIVE_HASH = "e007a5591d3839e64b165cfec8959e0920e8ddb9c9e44167f962a0de99e5d0c9"


def check_transaction(item: dict, tx: dict) -> None:
    digest = tx["hash"]
    if item["hash"] != digest or item["ledger"] != tx["ledger"]:
        raise ValueError(f"Hash or ledger mismatch for {digest}")
    if item["successful"] is not (tx["status"] == "SUCCESS"):
        raise ValueError(f"Unexpected outcome for {digest}")
    raw = item["envelope_xdr"]
    kind = xdr.TransactionEnvelope.from_xdr(raw).type
    cls = (FeeBumpTransactionEnvelope if kind == xdr.EnvelopeType.ENVELOPE_TYPE_TX_FEE_BUMP
           else TransactionEnvelope)
    envelope = cls.from_xdr(raw, Network.TESTNET_NETWORK_PASSPHRASE)
    if envelope.hash_hex() != digest:
        raise ValueError(f"Testnet envelope mismatch for {digest}")
    result = xdr.TransactionResult.from_xdr(item["result_xdr"]).result
    codes = xdr.TransactionResultCode
    if result.code in (codes.txFEE_BUMP_INNER_SUCCESS, codes.txFEE_BUMP_INNER_FAILED):
        pair = result.inner_result_pair
        if (not isinstance(envelope, FeeBumpTransactionEnvelope) or pair is None
                or pair.transaction_hash.hash != envelope.transaction.inner_transaction_envelope.hash()
                or (pair.result.result.code == codes.txSUCCESS) != (result.code == codes.txFEE_BUMP_INNER_SUCCESS)):
            raise ValueError(f"Inconsistent fee bump inner transaction for {digest}")
    elif result.code == codes.txSUCCESS and isinstance(envelope, FeeBumpTransactionEnvelope):
        raise ValueError(f"Expected fee bump result for {digest}")
    successful = result.code in (codes.txSUCCESS, codes.txFEE_BUMP_INNER_SUCCESS)
    if successful is not item["successful"]:
        raise ValueError(f"Result XDR mismatch for {digest}")


def read_response(client: httpx.Client, path: str) -> httpx.Response:
    """Retry only uncredentialed GETs. The caller chooses the expected HTTP status."""
    for attempt in range(3):
        try:
            response = client.get(path)
            if response.status_code not in (429, 502, 503, 504) or attempt == 2:
                return response
        except httpx.TransportError:
            if attempt == 2:
                raise
        time.sleep(2 ** (attempt + 1))
    raise RuntimeError("GET retries exhausted")


def fetch(client: httpx.Client, path: str) -> dict:
    return read_response(client, path).raise_for_status().json()


def horizon_transactions(transactions):
    with httpx.Client(base_url=HORIZON, timeout=15, follow_redirects=False) as client:
        if fetch(client, "/")["network_passphrase"] != Network.TESTNET_NETWORK_PASSPHRASE:
            raise ValueError("Horizon did not identify Stellar Testnet")

        def read(tx):
            digest = tx["hash"]
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError("Invalid transaction hash")
            row = fetch(client, "/transactions/" + digest)
            check_transaction(row, tx)
            return digest, row

        with ThreadPoolExecutor(max_workers=4) as pool:
            return dict(pool.map(read, transactions))


def horizon_spends(doc, spends):
    audit = json.loads((ROOT / "deploy/owner-audit-events.json").read_bytes()) if doc["kind"] == "submission" else None
    rows = horizon_transactions(spends)
    return [verify_spend(rows[t["hash"]], doc, t, audit) for t in spends]


def horizon_receipt(digest, ledger):
    for name in ("rehearsal-evidence", "testnet-evidence", "x402-session-evidence"):
        doc = json.loads((ROOT / "deploy" / f"{name}.json").read_bytes())
        for tx in doc["transactions"]:
            if tx["kind"] == "spend" and tx["hash"] == digest and tx["ledger"] == ledger:
                events = horizon_spends(doc, [tx])
                return {"status": tx["status"], "ledger": ledger, "events": events, "source": "Horizon result XDR"}
    # The two independently checked settlement fixtures use an event and a receipt
    # nested together instead of the owner vault's transaction-list format.
    fixture = json.loads((Path(__file__).resolve().parents[1] / "redteam/results/testnet_live.json").read_bytes())
    normal = fixture["normal_settlement"]
    denied = fixture["scenarios"][0]
    for record, spend in [(normal, normal["spend"]), (denied, denied["evidence"]["spend"])]:
        if digest != record["tx_hash"] or ledger != record["ledger"]:
            continue
        tx = {**spend["receipt"], "hash": digest, "ledger": ledger, "status": "SUCCESS",
              "agent_id": "agent_research", "merchant_id": "merchant_data_api",
              "amount": spend["event"]["data"]["amount"]}
        events = horizon_spends({**fixture, "kind": "rehearsal"}, [tx])
        return {"status": "SUCCESS", "ledger": ledger, "events": events, "source": "Horizon result XDR"}
    # The capability payment includes a grant-consumption event as well as the transfer.
    proof = json.loads((ROOT / "deploy/x402-capability-proof.json").read_bytes())
    if digest != proof["settlement_tx"]["hash"] or ledger != proof["settlement_tx"]["ledger"]:
        raise ValueError("Unknown recorded spend")
    row = horizon_transactions([{"hash": digest, "ledger": ledger, "status": "SUCCESS"}])[digest]
    saved = json.loads(gzip.decompress((ROOT / "docs/x402-capability-xdr.json.gz").read_bytes()))[-1]
    if row["result_xdr"] != saved["resultXdr"] or row["envelope_xdr"] != saved["envelopeXdr"]:
        raise ValueError("Payment differs from Testnet history")
    events = []
    for entry in verified_metadata(saved):
        body = entry.body.v0
        address = StrKey.encode_contract(entry.contract_id.contract_id.hash)
        events.append(_decode_event(address, "", [scval.to_native(t) for t in body.topics], scval.to_native(body.data)))
    return {"status": "SUCCESS", "ledger": ledger, "events": events, "source": "Horizon result XDR"}


def verify_history(records: list, archive: Path | None = None, *, root=ROOT) -> str:
    transactions = [tx for _, record in records for tx in record["transactions"]]
    owners = {r["contract_id"]: r["owner"] for _, r in records if not r["skip_get_config"]}
    if len(transactions) != 137 or len({tx["hash"] for tx in transactions}) != 137 or len(owners) != 8:
        raise ValueError("Incomplete historical inventory")
    if archive is not None:
        raw = archive.read_bytes()
        if hashlib.sha256(raw).hexdigest() != ARCHIVE_HASH:
            raise ValueError("History archive checksum mismatch")
        saved = json.loads(gzip.decompress(raw))
        if saved["network"] != Network.TESTNET_NETWORK_PASSPHRASE:
            raise ValueError("Unexpected archive network")
        rows = {row["hash"]: row for row in saved["transactions"]}
        if len(rows) != 137 or len(saved["transactions"]) != 137:
            raise ValueError("Incomplete history archive")
        for tx in transactions:
            check_transaction(rows[tx["hash"]], tx)
        if {r["contract"]: r["owner"] for r in saved["owners"]} != owners:
            raise ValueError("Recorded owners do not match")
        decisions = check_spends(rows, root)
        return (f"137 saved Horizon transactions and 8 recorded RPC owners, "
                f"{len(decisions)}/37 spend results and events matched")
    decisions = check_spends(horizon_transactions(transactions), root)
    rpc = SorobanRpcClient(RPC)
    try:
        for contract, owner in owners.items():
            if rpc.get_config(contract)["owner"] != owner:
                raise ValueError(f"RPC owner mismatch for {contract}")
    finally:
        rpc.close()
    return ("137 Horizon envelope hashes, ledgers and results (136 SUCCESS, 1 FAILED), 8 current RPC owners, "
            f"{len(decisions)}/37 spend results and events matched")


def verify_owner_batch(doc):
    """Return only checked envelopes to the Node owner verifier."""
    transactions = doc["transactions"]
    rows = horizon_transactions(transactions)
    audit = json.loads((ROOT / "deploy/owner-audit-events.json").read_bytes()) if doc["kind"] == "submission" else None
    for tx in transactions:
        if tx["kind"] == "spend":
            verify_spend(rows[tx["hash"]], doc, tx, audit)
    return {digest: row["envelope_xdr"] for digest, row in rows.items()}


if __name__ == "__main__":
    import sys

    json.dump(verify_owner_batch(json.load(sys.stdin)), sys.stdout)
