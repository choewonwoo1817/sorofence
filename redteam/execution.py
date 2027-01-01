"""Native Soroban tests plus an in-process HTTP round trip. Never submits a transaction."""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
from stellar_sdk import scval

from x402_demo.catalog import AGENT_ROLE_BY_ID, MERCHANT_ROLE_BY_ID, SPECS_BY_ID, X402Config
from x402_demo.live_testnet import NATIVE_SAC_TESTNET, _confirmed_payment, capability_calls
from x402_demo.merchant import MerchantService, build_x402_router, capability_terms
from x402_demo.protocol import (
    HEADER_REQUIRED,
    HEADER_RESPONSE,
    HEADER_SIGNATURE,
    build_payment_payload,
    decode_header,
    encode_header,
)
from x402_demo.registry import X402State
from x402_demo.rpc import SorobanRpcClient

ROOT = Path(__file__).resolve().parents[1]
VAULT = "CABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGCK3"
MERCHANT = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ"
AGENT = "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H"
NOW = 1_797_163_200


def run_contracts(terms: dict) -> dict:
    grant, spend = capability_calls(AGENT, MERCHANT, int(SPECS_BY_ID["market-intel"].amount), 950, terms)
    env = {**os.environ, "SF_GRANT": scval.to_vec(grant).to_xdr_bytes().hex(),
           "SF_SPEND": scval.to_vec(spend).to_xdr_bytes().hex()}
    args = ["test", "--locked", "-p", "orbitguard-policy", "--test", "settlement",
            "--", "--nocapture", "--test-threads=1"]
    command = ["cargo", *args]
    if os.name == "nt" and not shutil.which("cargo"):
        command = ["wsl.exe", "--", "bash", "-lc", "cargo +1.101.0 " + " ".join(args)]
        env["WSLENV"] = "SF_GRANT:SF_SPEND:" + env.get("WSLENV", "")
    result = subprocess.run(
        command,
        cwd=ROOT, env=env, text=True, encoding="utf-8", stdout=subprocess.PIPE, check=True,
    )
    rows = re.findall(r"SF_(RT25|RT28|X402) (\{[^\n]+\})", result.stdout)
    if sorted(key for key, _ in rows) != ["RT25", "RT28", "X402"]:
        raise ValueError("Missing or duplicate Soroban test outputs")
    data = {key: json.loads(row) for key, row in rows}
    if data["RT25"] != {"paid": 30_000_000, "replay": 24}:
        raise ValueError("Unexpected RT-25 balance or replay result")
    if data["RT28"] != {"paid": 10_000_000, "blocked": 25, "reports": 2}:
        raise ValueError("Unexpected RT-28 report count, balance or block result")
    return data


class HostRpc(SorobanRpcClient):
    """Substitute only the RPC transport, native asset identity and transaction metadata."""

    def __init__(self):
        super().__init__()
        self.response = None
        self.digest = None

    def get_config(self, contract_id):
        if contract_id != VAULT:
            raise ValueError("Unexpected vault")
        return {"token": NATIVE_SAC_TESTNET}

    def _s(self):
        return SimpleNamespace(get_transaction=lambda digest: self.response if digest == self.digest else None)

    def load(self, payment):
        if (payment["vault"], payment["merchant"], payment["agent"], payment["paid"]) != (
            VAULT, MERCHANT, AGENT, 15_000_000,
        ):
            raise ValueError("Unexpected contract payment")
        events = [bytes.fromhex(raw) for raw in payment["events"]]
        self.digest = hashlib.sha256(b"host-only" + b"".join(events)).hexdigest()
        self.response = SimpleNamespace(
            status="SUCCESS", ledger=payment["ledger"], create_at=NOW,
            events=SimpleNamespace(contract_events_xdr=[[base64.b64encode(event).decode() for event in events]]),
        )


def execute() -> dict:
    spec = SPECS_BY_ID["market-intel"]
    config = X402Config.from_evidence({
        "contract_id": VAULT,
        "accounts": {AGENT_ROLE_BY_ID[spec.agent_id]: AGENT, MERCHANT_ROLE_BY_ID[spec.merchant_id]: MERCHANT},
    }, source="local-host")
    rpc = HostRpc()
    state = X402State(clock=lambda: NOW, db_path=":memory:")
    service = MerchantService(config, rpc=rpc, state=state, extra_rpcs=[], require_capability=True)
    app = FastAPI()
    app.include_router(build_x402_router(service))
    with state, TestClient(app, base_url="http://127.0.0.1:8791") as client:
        quote = client.get(spec.path)
        if quote.status_code != 402:
            raise ValueError("Missing HTTP 402")
        requirement, = decode_header(quote.headers[HEADER_REQUIRED])["accepts"]
        extra = requirement["extra"]
        terms = capability_terms(spec.id, MERCHANT, int(spec.amount), extra["nonce"])
        if any(extra.get(k) != v for k, v in terms.items()):
            raise ValueError("Challenge does not match the intended purchase")
        data = run_contracts(terms)
        rpc.load(data["X402"])
        proof = build_payment_payload(
            resource_url=str(quote.url), description=spec.description, requirement=requirement,
            tx_hash=rpc.digest, agent=AGENT,
        )
        headers = {HEADER_SIGNATURE: encode_header(proof)}
        paid = client.get(spec.path, headers=headers)
        body = paid.json()
        receipt = body.get("receipt") or {}
        if paid.status_code != 200 or not _confirmed_payment(
            body, paid.headers.get(HEADER_RESPONSE, ""), {"hash": rpc.digest, "ledger": data["X402"]["ledger"]},
            contract_id=VAULT, payer=AGENT, merchant=MERCHANT, amount=int(spec.amount), nonce=extra["nonce"],
        ) or any(receipt.get(k) != v for k, v in terms.items()) or receipt.get("settlement_mode") != "vault_capability":
            raise ValueError(f"Invalid HTTP settlement: {paid.status_code} {body.get('error')}")
        replay = client.get(spec.path, headers=headers)
        if replay.status_code != 402 or replay.json().get("error") != "nonce_already_used":
            raise ValueError("Expected HTTP replay rejection")
        data["X402"] = {"http": [402, 200, 402], "mode": receipt["settlement_mode"],
                        "paid": data["X402"]["paid"], "ledger": receipt["consumed_ledger"]}
        return data


def attach(report: dict) -> None:
    data = execute()
    report["host_execution"] = data
    report["harness"] += " --contracts"
    report["target"]["fixture"] += " + local Soroban host with mocked account auth and RPC transport"
    rows = {scenario["id"]: scenario for scenario in report["scenarios"]}
    for key, title, description in [
        ("RT-25", "Signed payment and single-use co-signature", "3 XLM paid once, CosignerReplayed on second call"),
        ("RT-28", "Canary quorum and recovery", "2 reporters, ImmuneBlocked, then 1 XLM paid after clearance"),
    ]:
        row = rows[key]
        row["evidence"]["host_execution"] = data[key.replace("-", "")]
        row["title"] = title
        row["defense_layer"] += " + native Soroban host"
        row["observed"] += " | " + description

    # Promote a verified record only after execute() confirms the native host decisions.
    row = rows["RT-28"]
    if row["outcome"] == "record_verified":
        row.update(outcome="blocked", blocked=True)
        summary = report["summary"]
        summary["record_verified"] -= 1
        summary["blocked"] += 1
        summary["block_rate"] = round(summary["blocked"] / summary["total"], 4)
        summary["fully_defended_or_partial_rate"] = round(
            (summary["blocked"] + summary["partial"]) / summary["total"], 4)
