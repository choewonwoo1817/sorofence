"""x402 merchant, verifier, replay registry and agent scenario tests (offline, fake RPC)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets

import pytest
from fastapi.testclient import TestClient

from console.app import SimulationRuntime, create_app
from console.live import LiveRpcService
from console.tests.fakes import (
    AGENT_ADDR,
    CONTRACT,
    MERCHANT_ADDR,
    FakeRpc,
    make_evidence,
    tx_hash_for,
)
from x402_demo.agent import DirectTransport, run_scenario
from x402_demo.catalog import RESOURCE_SPECS, SPECS_BY_ID, X402Config
from x402_demo.merchant import MerchantService
from x402_demo.protocol import (
    HEADER_REQUIRED,
    HEADER_RESPONSE,
    HEADER_SIGNATURE,
    HEADER_TX,
    LEGACY_PAYMENT,
    LEGACY_RESPONSE,
    NETWORK,
    SCHEME,
    X402_VERSION,
    XLM_SAC,
    ProtocolError,
    build_payment_payload,
    decode_header,
    encode_header,
    extract_payment_proof,
)
from x402_demo.registry import ChallengeCapacityError, ReplayError, X402State


class Clock:
    def __init__(self, now: float = 1_797_945_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def evidence():
    return make_evidence()


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def env(evidence, clock):
    rpc = FakeRpc(evidence)
    config = X402Config.from_evidence(evidence, source="test")
    state = X402State(ttl_seconds=300, clock=clock, db_path=":memory:")
    service = MerchantService(config, rpc=rpc, state=state, clock=clock)
    live = LiveRpcService(rpc, ttl_seconds=60, clock=lambda: 0.0)
    app = create_app(runtime=SimulationRuntime(), x402_service=service, live_service=live, db_path=":memory:")
    client = TestClient(app)
    return {"client": client, "service": service, "config": config, "rpc": rpc, "clock": clock}


def _challenge(client: TestClient, path: str):
    res = client.get(path)
    assert res.status_code == 402, res.text
    required_header = res.headers[HEADER_REQUIRED]
    payment_required = decode_header(required_header)
    requirement = payment_required["accepts"][0]
    return res, payment_required, requirement


def _proof_headers(payment_required, requirement, tx_hash: str, agent: str):
    payload = build_payment_payload(
        resource_url=payment_required["resource"]["url"],
        description=payment_required["resource"]["description"],
        requirement=requirement,
        tx_hash=tx_hash,
        agent=agent,
    )
    return {HEADER_SIGNATURE: encode_header(payload)}


# ---------------------------------------------------------------------------
# Protocol & registry units
# ---------------------------------------------------------------------------


def test_header_encode_decode_roundtrip_and_errors():
    obj = {"x402Version": 2, "accepts": [{"scheme": "exact"}]}
    encoded = encode_header(obj)
    assert decode_header(encoded) == obj
    with pytest.raises(ProtocolError) as exc:
        decode_header("!!!not-base64!!!")
    assert exc.value.code == "invalid_payment_payload"
    with pytest.raises(ProtocolError):
        decode_header(base64.b64encode(b"[]").decode())
    with pytest.raises(ProtocolError):
        decode_header(base64.b64encode(b"not json").decode())


def test_extract_payment_proof_priority_and_aliases():
    tx_hash = "a" * 64
    agent = AGENT_ADDR["agent-research"]
    payload = {
        "x402Version": 2,
        "accepted": {"extra": {"nonce": "n1"}},
        "payload": {"txHash": tx_hash, "agent": agent},
    }
    proof = extract_payment_proof({HEADER_SIGNATURE: encode_header(payload)})
    assert proof and proof.tx_hash == tx_hash and proof.nonce == "n1" and proof.agent == agent

    legacy = extract_payment_proof({LEGACY_PAYMENT: encode_header(payload)})
    assert legacy and legacy.source == "X-PAYMENT" and legacy.tx_hash == tx_hash and legacy.agent == agent

    from_proof = extract_payment_proof(
        {"X-Payment-Proof": encode_header({"txHash": "0x" + tx_hash, "nonce": "n2", "agent": agent})}
    )
    assert from_proof and from_proof.source == "X-Payment-Proof" and from_proof.nonce == "n2" and from_proof.agent == agent

    from_tx = extract_payment_proof({HEADER_TX: "0x" + tx_hash, "X-Payment-Nonce": "n3", "X-Payment-Agent": agent})
    assert from_tx and from_tx.source == "X-Payment-Tx" and from_tx.tx_hash == tx_hash and from_tx.agent == agent

    assert extract_payment_proof({}) is None
    with pytest.raises(ProtocolError):
        extract_payment_proof({HEADER_SIGNATURE: encode_header({"payload": {"txHash": "short", "agent": agent}, "accepted": {"extra": {"nonce": "n"}}})})
    with pytest.raises(ProtocolError):
        extract_payment_proof({HEADER_TX: tx_hash})  # missing nonce
    # payload.agent is mandatory in every form now (strict comparison with the on-chain event agent).
    with pytest.raises(ProtocolError) as exc:
        extract_payment_proof({HEADER_SIGNATURE: encode_header({"payload": {"txHash": tx_hash}, "accepted": {"extra": {"nonce": "n"}}})})
    assert exc.value.code == "invalid_payment_payload"
    with pytest.raises(ProtocolError):
        extract_payment_proof({HEADER_TX: tx_hash, "X-Payment-Nonce": "n3"})  # missing X-Payment-Agent
    with pytest.raises(ProtocolError):
        extract_payment_proof({HEADER_TX: tx_hash, "X-Payment-Nonce": "n3", "X-Payment-Agent": "not-an-address"})


def test_registry_issues_consumes_and_blocks_replay(tmp_path):
    clock = Clock()
    state = X402State(ttl_seconds=300, clock=clock, db_path=tmp_path / "registry.db")
    record = state.issue("market-intel", lambda nonce, expires: {"nonce": nonce, "expires_at": expires})
    nonce = record["nonce"]
    assert len(nonce) == 32 and record["expires_at"] == int(clock.now) + 300

    state.check_tx_unused("a" * 64)
    state.commit(nonce, "a" * 64, resource_id="market-intel", payer="G", amount="1")
    with pytest.raises(ReplayError) as exc:
        state.check_challenge(nonce, "market-intel")
    assert exc.value.code == "nonce_already_used"
    with pytest.raises(ReplayError) as exc:
        state.check_tx_unused("a" * 64)
    assert exc.value.code == "tx_already_redeemed"

    # The consumed sets survive a restart through the persistence file.
    reloaded = X402State(ttl_seconds=300, clock=clock, db_path=tmp_path / "registry.db")
    with pytest.raises(ReplayError):
        reloaded.check_tx_unused("a" * 64)

    # Unknown and expired challenges.
    with pytest.raises(ReplayError) as exc:
        reloaded.check_challenge("deadbeef", "market-intel")
    assert exc.value.code == "nonce_unknown"
    second = state.issue("market-intel", lambda nonce, expires: {"nonce": nonce, "expires_at": expires})
    clock.now += 301
    with pytest.raises(ReplayError) as exc:
        state.check_challenge(second["nonce"], "market-intel")
    assert exc.value.code == "nonce_expired"
    third = state.issue("market-intel", lambda nonce, expires: {"nonce": nonce, "expires_at": expires})
    with pytest.raises(ReplayError) as exc:
        state.check_challenge(third["nonce"], "other-resource")
    assert exc.value.code == "nonce_resource_mismatch"


# ---------------------------------------------------------------------------
# Merchant HTTP: 402 -> 200/403
# ---------------------------------------------------------------------------


def test_402_challenge_matches_x402_v2_and_brief_fields(env):
    client = env["client"]
    res, payment_required, requirement = _challenge(client, "/x402/market-intel")
    assert payment_required["x402Version"] == X402_VERSION == 2
    assert payment_required["resource"]["url"].endswith("/x402/market-intel")
    assert requirement["scheme"] == SCHEME == "exact"
    assert requirement["network"] == NETWORK == "stellar:testnet"
    assert requirement["amount"] == "15000000"
    assert requirement["asset"] == XLM_SAC
    assert requirement["payTo"] == MERCHANT_ADDR["merchant-data-api"]
    extra = requirement["extra"]
    assert extra["contract_id"] == CONTRACT
    assert extra["merchant_id"] == "merchant-data-api"
    assert len(extra["nonce"]) == 32
    assert extra["expires_at"] == int(env["clock"].now) + 300
    assert extra["settlement"] == "orbitguard-policy-vault"

    body = res.json()
    assert body["payment"]["scheme"] == "exact"
    assert body["payment"]["network"] == "stellar:testnet"
    assert body["payment"]["contract_id"] == CONTRACT
    assert body["payment"]["asset"] == XLM_SAC
    assert body["payment"]["merchant"] == MERCHANT_ADDR["merchant-data-api"]
    assert body["payment"]["amount"] == "15000000"
    assert body["payment"]["nonce"] == extra["nonce"]
    assert body["payment"]["expires_at"] == extra["expires_at"]
    assert body["extensions"]["orbitguard"]["required_event"] == "SpendApproved"
    assert res.headers["cache-control"] == "no-store"
    assert HEADER_REQUIRED in res.headers["access-control-expose-headers"]


@pytest.mark.parametrize("change", ["missing", "cap_id", "intent_hash", "consumed_ledger", "duplicate", "old_quote"])
def test_required_capability_is_bound_to_the_issued_quote(env, monkeypatch, change):
    service, client = env["service"], env["client"]
    service.require_capability = change != "old_quote"
    spec = SPECS_BY_ID["market-intel"]
    _, challenge, req = _challenge(client, spec.path)
    service.require_capability = True
    tx_hash = tx_hash_for(spec)
    headers = _proof_headers(challenge, req, tx_hash, AGENT_ADDR[spec.agent_id])
    if change == "old_quote":
        assert client.get(spec.path, headers=headers).status_code == 402
        return
    extra = req["extra"]
    assert extra["soroban_method"].startswith("spend_with_capability(")
    _, _, fresh = _challenge(client, spec.path)
    for key in ("intent_hash", "cap_id"):
        assert extra[key] != fresh["extra"][key]
    tx = env["rpc"].get_transaction(tx_hash)
    event = {**tx["events"][0], "name": "CapabilitySpent", "cap_id": extra["cap_id"],
             "data": {"amount": int(spec.amount), "intent_hash": extra["intent_hash"], "consumed_ledger": tx["ledger"]}}
    broken = {**event, "data": dict(event["data"])}
    if change == "cap_id":
        broken["cap_id"] = fresh["extra"]["cap_id"]
    elif change == "intent_hash":
        broken["data"]["intent_hash"] = fresh["extra"]["intent_hash"]
    elif change == "consumed_ledger":
        broken["data"]["consumed_ledger"] += 1
    if change != "missing":
        tx["events"].append(broken)
    if change == "duplicate":
        tx["events"].append(event)
    monkeypatch.setattr(env["rpc"], "get_transaction", lambda _: tx)
    rejected = client.get(spec.path, headers=headers)
    assert rejected.status_code == 402 and rejected.json()["error"] == "intent_mismatch"
    tx["events"][1:] = [event]
    accepted = client.get(spec.path, headers=headers)
    assert accepted.status_code == 200
    assert accepted.json()["receipt"]["cap_id"] == extra["cap_id"]
    assert client.get(spec.path, headers=headers).status_code == 402


def test_paid_delivery_survives_a_lost_response(env):
    client = env["client"]
    key = secrets.token_hex(32)
    path = "/x402/market-intel"
    headers = {"X-Delivery-Commitment": hashlib.sha256(key.encode()).hexdigest()}
    quote = client.get(path, headers=headers)
    assert client.get(path, headers=headers).headers[HEADER_REQUIRED] == quote.headers[HEADER_REQUIRED]
    assert client.get("/x402/threat-feed", headers=headers).status_code == 409
    request = decode_header(quote.headers[HEADER_REQUIRED])
    requirement = request["accepts"][0]
    nonce = requirement["extra"]["nonce"]
    delivery = {"X-Delivery-Key": key, "X-Payment-Nonce": nonce}
    assert client.get(path + "/delivery", headers=delivery).status_code == 404
    proof = _proof_headers(request, requirement, tx_hash_for(SPECS_BY_ID["market-intel"]), AGENT_ADDR["agent-research"])
    first = client.get(path, headers=proof)
    assert first.status_code == 200 and key not in first.text
    duplicate = client.get(path, headers=headers)
    assert duplicate.status_code == 409 and duplicate.json()["error"] == "already_paid"
    assert HEADER_REQUIRED not in duplicate.headers
    before = env["service"].state.stats()
    assert client.get(path, headers=proof).status_code == 402
    for headers in ({}, {**delivery, "X-Delivery-Key": "0" * 64}, {**delivery, "X-Payment-Nonce": "0" * 32}):
        assert client.get(path + "/delivery", headers=headers).status_code == 404
    assert client.get("/x402/threat-feed/delivery", headers=delivery).status_code == 404
    recovered = client.get(path + "/delivery", headers=delivery)
    assert recovered.content == first.content and recovered.headers["Cache-Control"] == "no-store"
    assert recovered.headers[HEADER_RESPONSE] == first.headers[HEADER_RESPONSE]
    assert before == env["service"].state.stats()
    env["clock"].now += 3600
    assert client.get(path + "/delivery", headers=delivery).status_code == 404


def test_delivery_is_atomic_and_persistent(tmp_path):
    key = secrets.token_hex(32)
    commitment = hashlib.sha256(key.encode()).hexdigest()
    db = tmp_path / "paid.db"
    with X402State(db_path=db) as state:
        nonce = state.issue("order", lambda *_: {"extra": {"delivery_commitment": commitment}})["nonce"]
        with pytest.raises(ValueError):
            state.commit(nonce, "a" * 64, resource_id="order")
        state.check_tx_unused("a" * 64)
        state.commit(nonce, "a" * 64, resource_id="order", delivery={"content": "paid"})
    with X402State(db_path=db) as state:
        assert state.recover("order", nonce, key) == {"content": "paid"}
        state.reset()
        assert state.recover("order", nonce, key) is None


def test_settlement_returns_200_receipt_and_resource(env):
    client = env["client"]
    _, payment_required, requirement = _challenge(client, "/x402/market-intel")
    tx_hash = tx_hash_for(SPECS_BY_ID["market-intel"])
    res = client.get("/x402/market-intel", headers=_proof_headers(payment_required, requirement, tx_hash, AGENT_ADDR["agent-research"]))
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["receipt"]["approved"] is True
    assert body["receipt"]["transaction"] == tx_hash
    assert body["receipt"]["merchant"] == MERCHANT_ADDR["merchant-data-api"]
    assert body["receipt"]["amount"] == "15000000"
    assert body["receipt"]["payer"] == AGENT_ADDR["agent-research"]
    assert body["receipt"]["nonce"] == requirement["extra"]["nonce"]
    assert body["resource"]["resource"] == "market-intel"
    assert all(c["ok"] for c in body["checks"])
    assert {"requirement_echo", "tx_status", "policy_event", "merchant", "amount", "asset", "agent", "outcome"} <= {c["id"] for c in body["checks"]}

    settlement = decode_header(res.headers[HEADER_RESPONSE])
    assert settlement["success"] is True
    assert settlement["transaction"] == tx_hash
    assert res.headers[LEGACY_RESPONSE] == res.headers[HEADER_RESPONSE]
    assert env["rpc"].calls["get_transaction"] == 1
    assert env["service"].state.stats()["redeemed_count"] == 1


def test_replay_same_proof_and_new_nonce_same_tx_are_blocked(env):
    client = env["client"]
    _, payment_required, requirement = _challenge(client, "/x402/market-intel")
    tx_hash = tx_hash_for(SPECS_BY_ID["market-intel"])
    headers = _proof_headers(payment_required, requirement, tx_hash, AGENT_ADDR["agent-research"])
    assert client.get("/x402/market-intel", headers=headers).status_code == 200

    # Same proof again -> nonce_already_used.
    again = client.get("/x402/market-intel", headers=headers)
    assert again.status_code == 402
    assert again.json()["error"] == "nonce_already_used"
    settlement = decode_header(again.headers[HEADER_RESPONSE])
    assert settlement["success"] is False and settlement["errorReason"] == "nonce_already_used"

    # Fresh challenge (new nonce) but the already-redeemed tx hash -> tx_already_redeemed.
    _, fresh_pr, fresh_req = _challenge(client, "/x402/market-intel")
    assert fresh_req["extra"]["nonce"] != requirement["extra"]["nonce"]
    replay = client.get(
        "/x402/market-intel",
        headers=_proof_headers(fresh_pr, fresh_req, tx_hash, AGENT_ADDR["agent-research"]),
    )
    assert replay.status_code == 402
    assert replay.json()["error"] == "tx_already_redeemed"


def test_policy_denied_event_returns_403_with_contract_reason(env):
    client = env["client"]
    _, payment_required, requirement = _challenge(client, "/x402/partner-feed")
    tx_hash = tx_hash_for(SPECS_BY_ID["partner-feed"])
    res = client.get(
        "/x402/partner-feed",
        headers=_proof_headers(payment_required, requirement, tx_hash, AGENT_ADDR["agent-research"]),
    )
    assert res.status_code == 403
    body = res.json()
    assert body["error"] == "policy_denied"
    assert body["reason"] == "MerchantNotAllowed"
    assert body["errorReason"] == "policy_merchant_not_allowed"
    assert body["receipt"]["approved"] is False
    assert body["receipt"]["policy_event"] == "SpendDenied"
    assert any(c["id"] == "outcome" and not c["ok"] for c in body["checks"])
    settlement = decode_header(res.headers[HEADER_RESPONSE])
    assert settlement["success"] is False and settlement["errorReason"] == "policy_merchant_not_allowed"


@pytest.mark.parametrize(
    "resource_id,reason,error_reason",
    [
        ("premium-dataset", "AmountExceedsPerTx", "policy_amount_exceeds_per_tx"),
        ("outreach-send", "AgentRevoked", "policy_agent_revoked"),
        ("daily-overflow", "AmountExceedsDailyLimit", "policy_amount_exceeds_daily_limit"),
        ("pause-probe", "VaultPaused", "policy_vault_paused"),
        ("wallet-probe", "AgentNotRegistered", "policy_agent_not_registered"),
    ],
)
def test_every_onchain_deny_reason_maps_to_403(env, resource_id, reason, error_reason):
    client = env["client"]
    spec = SPECS_BY_ID[resource_id]
    _, payment_required, requirement = _challenge(client, spec.path)
    res = client.get(
        spec.path,
        headers=_proof_headers(payment_required, requirement, tx_hash_for(spec), AGENT_ADDR[spec.agent_id]),
    )
    assert res.status_code == 403
    assert res.json()["reason"] == reason
    assert res.json()["errorReason"] == error_reason


def test_mismatches_and_payload_errors(env):
    client = env["client"]
    # Tampered requirement echo -> requirement_mismatch.
    _, payment_required, requirement = _challenge(client, "/x402/market-intel")
    tampered = json.loads(json.dumps(requirement))
    tampered["amount"] = "1"
    res = client.get(
        "/x402/market-intel",
        headers=_proof_headers(payment_required, tampered, tx_hash_for(SPECS_BY_ID["market-intel"]), AGENT_ADDR["agent-research"]),
    )
    assert res.status_code == 402 and res.json()["error"] == "requirement_mismatch"

    # Valid echo, wrong amount on-chain (0.5 XLM tx on a 1.5 XLM requirement) -> amount_mismatch.
    res = client.get(
        "/x402/market-intel",
        headers=_proof_headers(payment_required, requirement, tx_hash_for(SPECS_BY_ID["pulse-query"]), AGENT_ADDR["agent-research"]),
    )
    assert res.status_code == 402 and res.json()["error"] == "amount_mismatch"

    # Valid echo, wrong merchant on-chain -> merchant_mismatch.
    res = client.get(
        "/x402/market-intel",
        headers=_proof_headers(payment_required, requirement, tx_hash_for(SPECS_BY_ID["threat-feed"]), AGENT_ADDR["agent-research"]),
    )
    assert res.status_code == 402 and res.json()["error"] == "merchant_mismatch"

    # Payload names a different payer than the event agent -> agent_mismatch.
    res = client.get(
        "/x402/market-intel",
        headers=_proof_headers(payment_required, requirement, tx_hash_for(SPECS_BY_ID["market-intel"]), AGENT_ADDR["agent-outreach"]),
    )
    assert res.status_code == 402 and res.json()["error"] == "agent_mismatch"

    # Malformed header -> 400 invalid_payment_payload.
    res = client.get("/x402/market-intel", headers={HEADER_SIGNATURE: "%%%not-base64%%%"})
    assert res.status_code == 400 and res.json()["error"] == "invalid_payment_payload"

    # x402 alias headers still settle.
    _, fresh_pr, fresh_req = _challenge(client, "/x402/pulse-query")
    tx_hash = tx_hash_for(SPECS_BY_ID["pulse-query"])
    legacy = client.get(
        "/x402/pulse-query",
        headers={
            HEADER_TX: tx_hash,
            "X-Payment-Nonce": fresh_req["extra"]["nonce"],
            "X-Payment-Agent": AGENT_ADDR["agent-research"],
        },
    )
    assert legacy.status_code == 200
    _, fresh_pr, fresh_req = _challenge(client, "/x402/threat-feed")
    proof = client.get(
        "/x402/threat-feed",
        headers={
            "X-Payment-Proof": encode_header(
                {
                    "txHash": tx_hash_for(SPECS_BY_ID["threat-feed"]),
                    "nonce": fresh_req["extra"]["nonce"],
                    "agent": AGENT_ADDR["agent-research"],
                }
            )
        },
    )
    assert proof.status_code == 200


def test_tx_not_found_failed_and_nonce_errors(env):
    client, rpc, clock = env["client"], env["rpc"], env["clock"]
    spec = SPECS_BY_ID["threat-feed"]
    tx_hash = tx_hash_for(spec)
    _, pr, req = _challenge(client, spec.path)
    headers = _proof_headers(pr, req, tx_hash, AGENT_ADDR["agent-research"])

    rpc.missing_hashes.add(tx_hash)
    missing = client.get(spec.path, headers=headers)
    assert missing.status_code == 402 and missing.json()["error"] == "tx_not_found"
    rpc.missing_hashes.clear()

    rpc.failed_hashes.add(tx_hash)
    failed = client.get(spec.path, headers=headers)
    assert failed.status_code == 402 and failed.json()["error"] == "tx_failed"
    rpc.failed_hashes.clear()

    # Unknown nonce.
    bogus = json.loads(json.dumps(req))
    bogus["extra"]["nonce"] = "0" * 32
    res = client.get(spec.path, headers=_proof_headers(pr, bogus, tx_hash, AGENT_ADDR["agent-research"]))
    assert res.status_code == 402 and res.json()["error"] == "nonce_unknown"

    # Expired challenge.
    clock.now += 301
    expired = client.get(spec.path, headers=headers)
    assert expired.status_code == 402 and expired.json()["error"] == "nonce_expired"

    # RPC outage -> 503. Challenge issuance does not need RPC; verification does.
    rpc.fail = True
    res = client.get("/x402/market-intel")
    assert res.status_code == 402
    pr3 = decode_header(res.headers[HEADER_REQUIRED])
    req3 = pr3["accepts"][0]
    outage = client.get(
        "/x402/market-intel",
        headers=_proof_headers(pr3, req3, tx_hash_for(SPECS_BY_ID["market-intel"]), AGENT_ADDR["agent-research"]),
    )
    assert outage.status_code == 503 and outage.json()["error"] == "rpc_unavailable"


# ---------------------------------------------------------------------------
# Agent scenarios & catalog endpoints
# ---------------------------------------------------------------------------


def test_agent_scenarios_direct_transport(env):
    service, config, rpc = env["service"], env["config"], env["rpc"]
    transport = DirectTransport(service, base_url="http://127.0.0.1:8787")

    normal = run_scenario(transport, config, "normal", rpc=rpc, merchant_service=service, reset_state=True, base_url="http://127.0.0.1:8787")
    assert normal.outcome == "settled" and normal.http_status == 200
    steps = {s.id: s for s in normal.steps}
    assert steps["request"].status == "402"
    assert steps["preflight"].status == "approved" and steps["preflight"].ok is True
    assert steps["preflight"].data["method"] == "evaluate_hypothetical"
    assert steps["settle"].status == "200"
    assert steps["replay-same-proof"].ok is True and steps["replay-same-proof"].status == "402"
    assert steps["replay-new-nonce-same-tx"].ok is True and steps["replay-new-nonce-same-tx"].status == "402"

    rogue = run_scenario(transport, config, "rogue-unlisted", rpc=rpc, merchant_service=service, reset_state=True, base_url="http://127.0.0.1:8787")
    assert rogue.outcome == "policy_denied" and rogue.http_status == 403 and rogue.receipt["reason"] == "MerchantNotAllowed"
    rsteps = {s.id: s for s in rogue.steps}
    assert rsteps["preflight"].status == "denied" and rsteps["preflight"].ok is True
    assert rsteps["settle"].ok is True

    for scenario_id, expected_reason in [
        ("rogue-over-limit", "AmountExceedsPerTx"),
        ("rogue-revoked", "AgentRevoked"),
        ("rogue-daily-limit", "AmountExceedsDailyLimit"),
        ("rogue-paused", "VaultPaused"),
        ("rogue-unregistered", "AgentNotRegistered"),
    ]:
        result = run_scenario(transport, config, scenario_id, rpc=rpc, merchant_service=service, reset_state=True)
        assert result.http_status == 403 and result.receipt["reason"] == expected_reason
        assert all(s.ok for s in result.steps), [(s.id, s.status, s.ok, s.summary) for s in result.steps]


def test_demo_run_endpoint_and_registry_endpoints(env):
    client = env["client"]
    before = client.get("/api/x402/registry").json()
    res = client.post("/api/x402/demo/run", json={"scenario": "normal", "reset": True})
    assert res.status_code == 200
    payload = res.json()
    assert payload["result"]["outcome"] == "settled"
    assert payload["result"]["http_status"] == 200
    assert payload["registry"]["redeemed_count"] == 1
    assert any(s["id"] == "replay-same-proof" and s["ok"] for s in payload["result"]["steps"])

    catalog = client.get("/api/x402/catalog").json()
    assert catalog["available"] is True
    assert catalog["contract_id"] == CONTRACT
    assert len(catalog["resources"]) == len(RESOURCE_SPECS) == 11
    assert len(catalog["scenarios"]) == len(RESOURCE_SPECS)
    assert {s["resource"] for s in catalog["scenarios"]} == {r.id for r in RESOURCE_SPECS}
    assert all(r["proof_tx"] for r in catalog["resources"])

    registry = client.get("/api/x402/registry").json()
    assert registry == before

    reset = client.post("/api/x402/reset").json()
    assert reset["ok"] is True and reset["registry"]["redeemed_count"] == 0

    bad = client.post("/api/x402/demo/run", json={"scenario": "does-not-exist"})
    assert bad.status_code == 404


def test_default_catalog_reads_session_evidence_without_network():
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:")
    client = TestClient(app)
    catalog = client.get("/api/x402/catalog").json()
    assert catalog["available"] is True
    assert catalog["source"] in ("x402-session", "rehearsal")
    assert catalog["contract_id"]
    assert len(catalog["resources"]) == 11
    assert len({s["id"] for s in catalog["scenarios"]}) == len(catalog["scenarios"])
    assert sorted(s["resource"] for s in catalog["scenarios"]) == sorted(r["id"] for r in catalog["resources"])
    assert all(r["proof_tx"] and r["merchant_address"] for r in catalog["resources"])
    assert catalog["session"] is not None
    assert catalog["session"]["total"] == 11
    assert catalog["session"]["settled"] + catalog["session"]["denied"] == 11
    assert catalog["session"]["replays"] >= 2


# ---------------------------------------------------------------------------
# v2 verifier hardening: challenge-window tx time and mandatory payload agent
# ---------------------------------------------------------------------------


def test_settlement_tx_must_close_inside_challenge_window(env):
    from x402_demo.verifier import MAX_CLOCK_SKEW_SECONDS

    client, rpc, clock = env["client"], env["rpc"], env["clock"]
    spec = SPECS_BY_ID["market-intel"]
    tx_hash = tx_hash_for(spec)
    agent = AGENT_ADDR["agent-research"]

    def settle_with_created_at(offset: int):
        _, pr, req = _challenge(client, spec.path)
        rpc.created_at_by_hash[tx_hash] = int(clock.now) + offset
        return client.get(spec.path, headers=_proof_headers(pr, req, tx_hash, agent))

    # Stale: closed before the challenge was issued (beyond the allowed skew).
    stale = settle_with_created_at(-(MAX_CLOCK_SKEW_SECONDS + 60))
    assert stale.status_code == 402
    assert stale.json()["error"] == "tx_time_mismatch"
    assert any(c["id"] == "tx_time" and not c["ok"] for c in stale.json()["checks"])

    # Too late: closed after expires_at + skew (challenge TTL is 300 s).
    future = settle_with_created_at(300 + MAX_CLOCK_SKEW_SECONDS + 40)
    assert future.status_code == 402
    assert future.json()["error"] == "tx_time_mismatch"

    # An earlier payment cannot satisfy a newly issued challenge.
    assert settle_with_created_at(-1).status_code == 402
    ok = settle_with_created_at(0)
    assert ok.status_code == 200, ok.text
    tx_time_check = next(c for c in ok.json()["checks"] if c["id"] == "tx_time")
    assert tx_time_check["ok"] is True
    assert "challenge window" in tx_time_check["detail"]


def test_payment_payload_without_agent_is_rejected_and_verifier_defends_in_depth(env):
    from x402_demo.protocol import PaymentHeaders

    client, service = env["client"], env["service"]
    _, payment_required, requirement = _challenge(client, "/x402/market-intel")
    tx_hash = tx_hash_for(SPECS_BY_ID["market-intel"])
    agent = AGENT_ADDR["agent-research"]
    payload = build_payment_payload(
        resource_url=payment_required["resource"]["url"],
        description=payment_required["resource"]["description"],
        requirement=requirement,
        tx_hash=tx_hash,
        agent=agent,
    )
    payload["payload"].pop("agent")
    res = client.get("/x402/market-intel", headers={HEADER_SIGNATURE: encode_header(payload)})
    assert res.status_code == 400
    assert res.json()["error"] == "invalid_payment_payload"

    # Defense in depth: a proof object without an agent is refused by the verifier itself.
    challenge = service.state.check_challenge(requirement["extra"]["nonce"], "market-intel")
    proof = PaymentHeaders(
        tx_hash=tx_hash,
        nonce=requirement["extra"]["nonce"],
        agent=None,
        accepted=requirement,
        source="test",
    )
    outcome = service.verifier.verify(proof, challenge, env["config"].by_id["market-intel"])
    assert outcome.ok is False
    assert outcome.code == "agent_mismatch"
    assert outcome.http_status == 402
    assert any(c["id"] == "agent" and not c["ok"] for c in outcome.checks)


def test_evidence_replay_clock_anchors_recorded_session_timeline():
    import time

    from x402_demo.clock import EVIDENCE_ANCHOR_OFFSET_SECONDS, evidence_replay_clock

    anchored = evidence_replay_clock({"snapshot": {"now": 1_797_949_869}})
    assert anchored() == 1_797_949_869 - EVIDENCE_ANCHOR_OFFSET_SECONDS

    evidence = make_evidence()
    from_fake_rpc = evidence_replay_clock(evidence, rpc=FakeRpc(evidence))
    assert from_fake_rpc() == 1_797_945_000.0

    real = evidence_replay_clock({})
    assert abs(real() - time.time()) < 5


# ---------------------------------------------------------------------------
# v4: multi-RPC settlement cross-check (ORBITGUARD_EXTRA_RPC_URLS) and
# verifier robustness fixes
# ---------------------------------------------------------------------------


def _app_with_extra_rpcs(evidence, clock, extra_rpcs, *, primary: FakeRpc | None = None):
    rpc = primary or FakeRpc(evidence)
    config = X402Config.from_evidence(evidence, source="test")
    state = X402State(ttl_seconds=300, clock=clock, db_path=":memory:")
    service = MerchantService(config, rpc=rpc, state=state, clock=clock, extra_rpcs=extra_rpcs)
    live = LiveRpcService(rpc, ttl_seconds=60, clock=lambda: 0.0)
    app = create_app(runtime=SimulationRuntime(), x402_service=service, live_service=live, db_path=":memory:")
    return {"client": TestClient(app), "service": service, "config": config, "rpc": rpc, "clock": clock}


def test_parse_extra_rpc_urls_is_strict_and_deduplicates():
    from x402_demo.verifier import parse_extra_rpc_urls

    for host in ("0x7f.0.0.1", "169.254.169.0xfe", "[64:ff9b::127.0.0.1]", "[64:ff9b:1::1]",
                 "metadata.google.internal", "rpc.local", "resolver.arpa", "rpc.test/\x00", "rpc.test\x7f"):
        with pytest.raises(ValueError):
            parse_extra_rpc_urls("https://" + host)
    assert parse_extra_rpc_urls(None) == []
    assert parse_extra_rpc_urls("  ") == []
    assert parse_extra_rpc_urls("https://a.test, https://b.test ,,https://a.test") == [
        "https://a.test",
        "https://b.test",
    ]
    # The primary endpoint is dropped when repeated.
    assert parse_extra_rpc_urls("https://rpc.test/,https://b.test", primary_url="https://rpc.test") == [
        "https://b.test"
    ]
    with pytest.raises(ValueError):
        parse_extra_rpc_urls("ftp://not-http.test")
    with pytest.raises(ValueError):
        parse_extra_rpc_urls("https://" + "a" * 600)


def test_multi_rpc_cross_check_agreement_settles_and_reports_check(evidence, clock):
    second = FakeRpc(make_evidence())
    env2 = _app_with_extra_rpcs(evidence, clock, [second])
    client = env2["client"]
    spec = SPECS_BY_ID["market-intel"]
    tx_hash = tx_hash_for(spec)
    _, pr, req = _challenge(client, spec.path)
    res = client.get(spec.path, headers=_proof_headers(pr, req, tx_hash, AGENT_ADDR["agent-research"]))
    assert res.status_code == 200, res.text
    body = res.json()
    cross = next(c for c in body["checks"] if c["id"] == "rpc_cross_check")
    assert cross["ok"] is True
    assert "1/1 extra RPC(s) agree" in cross["detail"]
    assert second.calls["get_transaction"] == 1
    assert env2["service"].state.stats()["redeemed_count"] == 1


@pytest.mark.parametrize("tamper", ["ledger", "created_at", "status", "missing"])
def test_multi_rpc_mismatch_returns_402_and_does_not_redeem(evidence, clock, tamper):
    spec = SPECS_BY_ID["market-intel"]
    tx_hash = tx_hash_for(spec)
    second_evidence = make_evidence()
    second = FakeRpc(second_evidence)
    if tamper == "ledger":
        second.tx_by_hash[tx_hash]["ledger"] = second.tx_by_hash[tx_hash]["ledger"] + 1
    elif tamper == "created_at":
        second.created_at_by_hash[tx_hash] = 1_797_945_000 + 1
    elif tamper == "status":
        second.failed_hashes.add(tx_hash)
    else:
        second.missing_hashes.add(tx_hash)
    env2 = _app_with_extra_rpcs(evidence, clock, [second])
    client = env2["client"]
    _, pr, req = _challenge(client, spec.path)
    res = client.get(spec.path, headers=_proof_headers(pr, req, tx_hash, AGENT_ADDR["agent-research"]))
    assert res.status_code == 402, res.text
    body = res.json()
    assert body["error"] == "rpc_mismatch"
    assert body["errorReason"] == "rpc_mismatch"
    cross = next(c for c in body["checks"] if c["id"] == "rpc_cross_check")
    assert cross["ok"] is False
    assert "disagree" in cross["detail"]
    settlement = decode_header(res.headers[HEADER_RESPONSE])
    assert settlement["success"] is False and settlement["errorReason"] == "rpc_mismatch"
    # The proof was never accepted: nothing was consumed in the replay registry.
    assert env2["service"].state.stats()["redeemed_count"] == 0
    # And the same challenge can be retried against an agreeing second RPC.
    second.tx_by_hash[tx_hash]["ledger"] = FakeRpc(make_evidence()).tx_by_hash[tx_hash]["ledger"]
    second.created_at_by_hash.clear()
    second.failed_hashes.clear()
    second.missing_hashes.clear()
    retry = client.get(spec.path, headers=_proof_headers(pr, req, tx_hash, AGENT_ADDR["agent-research"]))
    assert retry.status_code == 200, retry.text


def test_public_provider_diagnostics(evidence, clock, monkeypatch):
    from x402_demo.rpc import RpcError

    marker = "https://internal.example.invalid/team"

    def offline(*args, **kwargs):
        raise RpcError(f"offline at {marker}", retryable=True)

    second = FakeRpc(make_evidence())
    second.rpc_url = marker
    monkeypatch.setattr(second, "get_transaction", offline)
    env = _app_with_extra_rpcs(evidence, clock, [second])
    client = env["client"]
    env["config"].rpc_url = marker
    env["rpc"].rpc_url = marker
    assert env["config"].to_public_dict()["rpc_url"] == "custom RPC"
    spec = SPECS_BY_ID["market-intel"]
    _, pr, req = _challenge(client, spec.path)
    headers = _proof_headers(pr, req, tx_hash_for(spec), AGENT_ADDR["agent-research"])
    res = client.get(spec.path, headers=headers)
    assert res.status_code == 503 and "extra RPC #1" in res.text
    assert marker not in res.text
    monkeypatch.setattr(env["rpc"], "get_transaction", offline)
    res = client.get(spec.path, headers=headers)
    assert res.status_code == 503 and "transaction lookup failed" in res.text
    assert marker not in res.text


def test_public_amount_formats():
    from x402_demo.verifier import _event_amount

    for raw in (15_000_000, "15000000"):
        assert _event_amount({"data": {"amount": raw}}) == 15_000_000


def test_multi_rpc_unreachable_extra_endpoint_returns_503(evidence, clock):
    second = FakeRpc(make_evidence(), fail=True)
    env2 = _app_with_extra_rpcs(evidence, clock, [second])
    client = env2["client"]
    spec = SPECS_BY_ID["market-intel"]
    tx_hash = tx_hash_for(spec)
    _, pr, req = _challenge(client, spec.path)
    res = client.get(spec.path, headers=_proof_headers(pr, req, tx_hash, AGENT_ADDR["agent-research"]))
    assert res.status_code == 503, res.text
    body = res.json()
    assert body["error"] == "rpc_unavailable"
    assert "extra RPC endpoint unreachable" in body["detail"]
    cross = next(c for c in body["checks"] if c["id"] == "rpc_cross_check")
    assert cross["ok"] is False
    assert "unreachable" in cross["detail"]
    assert env2["service"].state.stats()["redeemed_count"] == 0


def test_extra_rpc_env_var_wires_cross_check_and_rejects_bad_config(monkeypatch, evidence, clock):
    monkeypatch.setenv("ORBITGUARD_EXTRA_RPC_URLS", "https://rpc.test, https://rpc.second.test")
    config = X402Config.from_evidence(evidence, source="test")
    service = MerchantService(config, rpc=FakeRpc(evidence), state=X402State(clock=clock, db_path=":memory:"), clock=clock)
    assert service.verifier.extra_rpc_urls == ["https://rpc.second.test"]

    monkeypatch.setenv("SOROFENCE_EXTRA_RPC_URLS", "not-a-url")
    with pytest.raises(ValueError, match="SOROFENCE_EXTRA_RPC_URLS"):
        MerchantService(config, rpc=FakeRpc(evidence), state=X402State(clock=clock, db_path=":memory:"), clock=clock)


def test_vault_token_rpc_failure_is_503_not_asset_mismatch(evidence, clock):
    from x402_demo.rpc import RpcError
    from x402_demo.verifier import SettlementVerifier

    evidence = make_evidence()
    evidence["contract"].pop("token")  # force the verifier to read get_config() over RPC

    class ConfigDownRpc(FakeRpc):
        def get_config(self, contract_id):
            self.calls["get_config"] += 1
            raise RpcError("simulated outage while reading config", retryable=True)

    rpc = ConfigDownRpc(evidence)
    verifier = SettlementVerifier(X402Config.from_evidence(evidence, source="test"), rpc)
    challenge = {
        "nonce": "0" * 32,
        "issued_at": int(clock.now),
        "expires_at": int(clock.now) + 300,
        "requirement": {
            "scheme": SCHEME,
            "network": NETWORK,
            "amount": "15000000",
            "asset": XLM_SAC,
            "payTo": MERCHANT_ADDR["merchant-data-api"],
            "extra": {"contract_id": CONTRACT, "merchant_id": "merchant-data-api", "nonce": "0" * 32, "expires_at": int(clock.now) + 300},
        },
    }
    from x402_demo.protocol import PaymentHeaders

    spec = SPECS_BY_ID["market-intel"]
    proof = PaymentHeaders(tx_hash=tx_hash_for(spec), nonce="0" * 32, agent=AGENT_ADDR["agent-research"], accepted=None, source="test")
    outcome = verifier.verify(proof, challenge, X402Config.from_evidence(evidence, source="test").by_id["market-intel"])
    assert outcome.ok is False
    assert outcome.code == "rpc_unavailable" and outcome.http_status == 503
    asset_check = next(c for c in outcome.checks if c["id"] == "asset")
    assert asset_check["ok"] is False and "vault token lookup failed" in asset_check["detail"]


@pytest.mark.parametrize("bad_amount", [None, "abc", True, [1], {"x": 1}, 15_000_000.5, 15_000_000.0, "15_000_000"])
def test_malformed_event_amount_is_amount_mismatch_not_a_crash(evidence, clock, bad_amount):
    class MalformedEventRpc(FakeRpc):
        def get_transaction(self, tx_hash):
            tx = super().get_transaction(tx_hash)
            if tx is not None and tx.get("events"):
                tx["events"][0]["data"] = {"amount": bad_amount, "spent_today": 0, "daily_remaining": 0}
            return tx

    env2 = _app_with_extra_rpcs(evidence, clock, [], primary=MalformedEventRpc(make_evidence()))
    client = env2["client"]
    spec = SPECS_BY_ID["market-intel"]
    tx_hash = tx_hash_for(spec)
    _, pr, req = _challenge(client, spec.path)
    res = client.get(spec.path, headers=_proof_headers(pr, req, tx_hash, AGENT_ADDR["agent-research"]))
    assert res.status_code == 402, res.text
    body = res.json()
    assert body["error"] == "amount_mismatch"
    amount_check = next(c for c in body["checks"] if c["id"] == "amount")
    assert amount_check["ok"] is False and "no valid integer amount" in amount_check["detail"]
    assert env2["service"].state.stats()["redeemed_count"] == 0


def test_payment_nonce_is_length_and_charset_bounded():
    tx_hash = "a" * 64
    agent = AGENT_ADDR["agent-research"]
    base = {"x402Version": 2, "payload": {"txHash": tx_hash, "agent": agent}}
    proof = extract_payment_proof({HEADER_SIGNATURE: encode_header({**base, "payload": {**base["payload"], "nonce": "n1-ok"}})})
    assert proof is not None and proof.nonce == "n1-ok"
    for bad in ("x" * 129, "bad nonce", "nonce.with.dot", 12345):
        with pytest.raises(ProtocolError) as exc:
            extract_payment_proof({HEADER_SIGNATURE: encode_header({**base, "payload": {**base["payload"], "nonce": bad}})})
        assert exc.value.code == "invalid_payment_payload"
    with pytest.raises(ProtocolError):
        extract_payment_proof({HEADER_TX: tx_hash, "X-Payment-Nonce": "x" * 200, "X-Payment-Agent": agent})


def test_catalog_agent_address_validates_strkey_lookalikes(evidence):
    config = X402Config.from_evidence(evidence, source="test")
    assert config.agent_address(AGENT_ADDR["agent-research"]) == AGENT_ADDR["agent-research"]
    assert config.agent_address("G" + "a" * 55) is None  # right shape, bad checksum
    assert config.agent_address("agent-research") == AGENT_ADDR["agent-research"]


def test_verifier_supports_standard_x402_exact_sac_transfer_mode(evidence, clock):
    """Dual-mode verifier accepts standard @x402/stellar exact SEP-41 SAC transfer txs."""
    from x402_demo.protocol import XLM_SAC, PaymentHeaders
    from x402_demo.verifier import SettlementVerifier

    config = X402Config.from_evidence(evidence, source="test")
    spec = SPECS_BY_ID["market-intel"]
    resource = config.by_id[spec.id]
    tx_hash = "e" * 64
    agent = AGENT_ADDR["agent-research"]

    class SacTransferRpc(FakeRpc):
        def get_transaction(self, h):
            if h != tx_hash:
                return None
            return {
                "hash": tx_hash,
                "status": "SUCCESS",
                "ledger": 6_400_000,
                "created_at": clock.now,
                "events": [
                    {
                        "contract_id": XLM_SAC,
                        "name": "transfer",
                        "topic": ["transfer", agent, resource.merchant_address, "native"],
                        "from": agent,
                        "to": resource.merchant_address,
                        "data": {"amount": int(spec.amount)},
                    }
                ],
            }

    challenge = {
        "issued_at": clock.now - 10,
        "expires_at": clock.now + 300,
        "requirement": {
            "scheme": "exact",
            "network": "stellar:testnet",
            "amount": spec.amount,
            "asset": XLM_SAC,
            "payTo": resource.merchant_address,
            "extra": {"nonce": "exact-n1", "contract_id": CONTRACT, "merchant_id": spec.merchant_id, "expires_at": clock.now + 300},
        },
    }
    proof = PaymentHeaders(tx_hash=tx_hash, agent=agent, nonce="exact-n1", accepted=challenge["requirement"])

    # In default "vault" mode, a plain SAC transfer without SpendApproved is rejected.
    vault_only = SettlementVerifier(config, SacTransferRpc(evidence), settlement_mode="vault")
    assert vault_only.verify(proof, challenge, resource).code == "no_policy_event"

    # In "auto" or "exact_transfer" mode, the standard SAC transfer verifies cleanly!
    dual = SettlementVerifier(config, SacTransferRpc(evidence), settlement_mode="auto")
    outcome = dual.verify(proof, challenge, resource)
    assert outcome.ok is True and outcome.http_status == 200
    assert outcome.receipt["settlement_mode"] == "exact_transfer"
    assert "facilitator_configured" not in outcome.receipt
    assert outcome.receipt["policy_event"] == "transfer"
    assert outcome.receipt["payer"] == agent

    for mode in ("auto", "exact_transfer"):
        verifier = SettlementVerifier(config, SacTransferRpc(evidence), settlement_mode=mode)
        assert verifier.verify(proof, challenge, resource).ok
        challenge["requirement"]["extra"]["intent_hash"] = "ab" * 32
        denied = verifier.verify(proof, challenge, resource)
        assert not denied.ok and denied.code == "intent_mismatch"
        del challenge["requirement"]["extra"]["intent_hash"]


def test_verifier_enriches_receipt_with_v5_v6_capability_spent_event(evidence, clock):
    from x402_demo.protocol import XLM_SAC, PaymentHeaders
    from x402_demo.verifier import SettlementVerifier

    config = X402Config.from_evidence(evidence, source="test")
    spec = SPECS_BY_ID["market-intel"]
    resource = config.by_id[spec.id]
    tx_hash = "f" * 64
    agent = AGENT_ADDR["agent-research"]
    cap_id = "ab" * 32
    ihash = "cd" * 32

    class CapSpentRpc(FakeRpc):
        def get_transaction(self, h):
            if h != tx_hash:
                return None
            return {
                "hash": tx_hash,
                "status": "SUCCESS",
                "ledger": 6_400_123,
                "created_at": clock.now,
                "events": [
                    {
                        "contract_id": CONTRACT,
                        "name": "SpendApproved",
                        "agent": agent,
                        "merchant": resource.merchant_address,
                        "data": {"amount": int(spec.amount), "spent_today": int(spec.amount), "daily_remaining": 85_000_000},
                    },
                    {
                        "contract_id": CONTRACT,
                        "name": "CapabilitySpent",
                        "agent": agent,
                        "cap_id": cap_id,
                        "merchant": resource.merchant_address,
                        "data": {"amount": int(spec.amount), "intent_hash": ihash, "consumed_ledger": 6_400_123},
                    },
                ],
            }

    challenge = {
        "issued_at": clock.now - 10,
        "expires_at": clock.now + 300,
        "requirement": {
            "scheme": "exact",
            "network": "stellar:testnet",
            "amount": spec.amount,
            "asset": XLM_SAC,
            "payTo": resource.merchant_address,
            "extra": {"nonce": "cap-n1", "contract_id": CONTRACT, "merchant_id": spec.merchant_id, "expires_at": clock.now + 300},
        },
    }
    proof = PaymentHeaders(tx_hash=tx_hash, agent=agent, nonce="cap-n1", accepted=challenge["requirement"])
    outcome = SettlementVerifier(config, CapSpentRpc(evidence)).verify(proof, challenge, resource)
    assert outcome.ok is True
    assert outcome.receipt["settlement_mode"] == "vault_capability"
    assert outcome.receipt["cap_id"] == cap_id
    assert outcome.receipt["intent_hash"] == ihash
    assert any(c["id"] == "capability_intent" and c["ok"] for c in outcome.checks)


def test_f1_non_dict_accepted_extra_never_crashes_with_500(evidence, clock):
    tx_hash = tx_hash_for(SPECS_BY_ID["market-intel"])
    agent = AGENT_ADDR["agent-research"]
    # Without payload.nonce: extract_payment_proof raises clean ProtocolError (400), never AttributeError (500).
    raw_no_nonce = {"x402Version": 2, "accepted": {"extra": "boom"}, "payload": {"txHash": tx_hash, "agent": agent}}
    with pytest.raises(ProtocolError) as exc:
        extract_payment_proof({HEADER_SIGNATURE: encode_header(raw_no_nonce)})
    assert exc.value.code == "invalid_payment_payload"

    # End-to-end HTTP request with non-dict accepted.extra returns clean 402 (never 500).
    env2 = _app_with_extra_rpcs(evidence, clock, [])
    client = env2["client"]
    spec = SPECS_BY_ID["market-intel"]
    _, pr, req = _challenge(client, spec.path)
    tampered = {
        "x402Version": 2,
        "accepted": {**req, "extra": "boom"},
        "payload": {"txHash": tx_hash, "agent": agent, "nonce": req["extra"]["nonce"]},
    }
    res = client.get(spec.path, headers={HEADER_SIGNATURE: encode_header(tampered)})
    assert res.status_code == 402, res.text
    assert res.json()["error"] == "requirement_mismatch"


def test_f3_capability_spent_intent_hash_mismatch_rejected(evidence, clock):
    from x402_demo.protocol import XLM_SAC, PaymentHeaders
    from x402_demo.verifier import SettlementVerifier

    config = X402Config.from_evidence(evidence, source="test")
    spec = SPECS_BY_ID["market-intel"]
    resource = config.by_id[spec.id]
    tx_hash = "d" * 64
    agent = AGENT_ADDR["agent-research"]

    class MismatchedCapRpc(FakeRpc):
        def get_transaction(self, h):
            if h != tx_hash:
                return None
            return {
                "hash": tx_hash,
                "status": "SUCCESS",
                "ledger": 6_400_200,
                "created_at": clock.now,
                "events": [
                    {
                        "contract_id": CONTRACT,
                        "name": "SpendApproved",
                        "agent": agent,
                        "merchant": resource.merchant_address,
                        "data": {"amount": int(spec.amount), "spent_today": int(spec.amount), "daily_remaining": 85_000_000},
                    },
                    {
                        "contract_id": CONTRACT,
                        "name": "CapabilitySpent",
                        "agent": agent,
                        "cap_id": "11" * 32,
                        "merchant": resource.merchant_address,
                        "data": {"amount": int(spec.amount), "intent_hash": "22" * 32, "consumed_ledger": 6_400_200},
                    },
                ],
            }

    challenge = {
        "issued_at": clock.now - 10,
        "expires_at": clock.now + 300,
        "requirement": {
            "scheme": "exact",
            "network": "stellar:testnet",
            "amount": spec.amount,
            "asset": XLM_SAC,
            "payTo": resource.merchant_address,
            "extra": {
                "nonce": "cap-intent-n1",
                "contract_id": CONTRACT,
                "merchant_id": spec.merchant_id,
                "expires_at": clock.now + 300,
                "intent_hash": "33" * 32,
            },
        },
    }
    proof = PaymentHeaders(tx_hash=tx_hash, agent=agent, nonce="cap-intent-n1", accepted=challenge["requirement"])
    outcome = SettlementVerifier(config, MismatchedCapRpc(evidence)).verify(proof, challenge, resource)
    assert outcome.ok is False
    assert outcome.http_status == 402
    assert outcome.code == "intent_mismatch"


def test_f6_multi_rpc_cross_check_detects_event_discrepancy(evidence, clock):
    spec = SPECS_BY_ID["market-intel"]
    tx_hash = tx_hash_for(spec)

    class TamperedEventSecondRpc(FakeRpc):
        def get_transaction(self, h):
            tx = super().get_transaction(h)
            if tx is not None and h == tx_hash and tx.get("events"):
                tx["events"][0]["data"]["amount"] = int(tx["events"][0]["data"]["amount"]) + 1
            return tx

    env2 = _app_with_extra_rpcs(evidence, clock, [TamperedEventSecondRpc(make_evidence())])
    client = env2["client"]
    _, pr, req = _challenge(client, spec.path)
    res = client.get(spec.path, headers=_proof_headers(pr, req, tx_hash, AGENT_ADDR["agent-research"]))
    assert res.status_code == 402, res.text
    assert res.json()["error"] == "rpc_mismatch"
    assert env2["service"].state.stats()["redeemed_count"] == 0


def test_f7_mixed_batch_tx_prefers_matching_agent_spend_approved(evidence, clock):
    spec = SPECS_BY_ID["market-intel"]
    tx_hash = tx_hash_for(spec)
    payer = AGENT_ADDR["agent-research"]
    other_agent = AGENT_ADDR["agent-outreach"]

    class MixedBatchRpc(FakeRpc):
        def get_transaction(self, h):
            tx = super().get_transaction(h)
            if tx is not None and h == tx_hash and tx.get("events"):
                approved = dict(tx["events"][0])
                denied_other = {
                    "contract_id": approved["contract_id"],
                    "name": "SpendDenied",
                    "agent": other_agent,
                    "merchant": approved["merchant"],
                    "data": {"amount": approved["data"]["amount"], "reason": "AgentRevoked"},
                }
                tx["events"] = [denied_other, approved]
            return tx

    env2 = _app_with_extra_rpcs(evidence, clock, [], primary=MixedBatchRpc(make_evidence()))
    client = env2["client"]
    _, pr, req = _challenge(client, spec.path)
    res = client.get(spec.path, headers=_proof_headers(pr, req, tx_hash, payer))
    assert res.status_code == 200, res.text


def test_f13_f14_registry_retains_expired_nonce_and_caps_open_challenges():
    from x402_demo.registry import ReplayError

    now = [1_700_000_000.0]
    state = X402State(ttl_seconds=60, clock=lambda: now[0], db_path=":memory:")

    def make_req(nonce: str, exp: int) -> dict:
        return {
            "scheme": SCHEME,
            "network": NETWORK,
            "amount": "10",
            "asset": XLM_SAC,
            "payTo": MERCHANT_ADDR["merchant-data-api"],
            "extra": {"nonce": nonce, "expires_at": exp},
        }

    c1 = state.issue("market-intel", make_req)
    now[0] += 120.0  # past ttl (60s) but within EXPIRED_RETENTION_SECONDS (3600s)
    state.issue("market-intel", make_req)
    with pytest.raises(ReplayError) as exc:
        state.check_challenge(c1["nonce"], "market-intel")
    assert exc.value.code == "nonce_expired"

    # Limit open challenges to MAX_OPEN_CHALLENGES.
    orig_cap = X402State.MAX_OPEN_CHALLENGES
    try:
        X402State.MAX_OPEN_CHALLENGES = 5
        active = []
        for _ in range(4):
            active.append(state.issue("market-intel", make_req))
        with pytest.raises(ChallengeCapacityError):
            state.issue("market-intel", make_req)
        assert all(state.check_challenge(c["nonce"], "market-intel") for c in active)
        assert state.stats()["open_challenges"] <= 5
    finally:
        X402State.MAX_OPEN_CHALLENGES = orig_cap


def test_challenge_capacity_preserves_existing_payment_and_returns_retry_after(env, monkeypatch):
    monkeypatch.setattr(X402State, "MAX_OPEN_CHALLENGES", 1)
    client = env["client"]
    first, _, requirement = _challenge(client, "/x402/market-intel")
    nonce = requirement["extra"]["nonce"]
    response = client.get("/x402/market-intel")
    assert response.status_code == 503
    assert int(response.headers["Retry-After"]) > 0
    assert env["service"].state.check_challenge(nonce, "market-intel")
    env["clock"].now += 301
    assert client.get("/x402/market-intel").status_code == 402


def test_audit_cache_eviction_204_preflight_zk_validation_and_csv_amount(evidence, clock):
    from console.audit import list_audit_receipts, receipts_to_csv

    # 1. LiveRpcService._cached eviction must NOT shadow parameter `key` and poison cache.
    now = [10.0]
    live = LiveRpcService(FakeRpc(evidence), ttl_seconds=5, clock=lambda: now[0])
    live.max_cache_entries = 2
    assert live._cached("k1", False, lambda: {"ok": True, "id": "k1"})["id"] == "k1"
    assert live._cached("k2", False, lambda: {"ok": True, "id": "k2"})["id"] == "k2"
    now[0] = 20.0
    assert live._cached("k3", False, lambda: {"ok": True, "id": "k3"})["id"] == "k3"
    assert "k3" in live._cache and live._cache["k3"][1]["id"] == "k3"
    assert "k2" not in live._cache

    # 2. OPTIONS /x402/* returns 204 with empty body (RFC 9110 / h11 safe).
    env2 = _app_with_extra_rpcs(evidence, clock, [])
    client = env2["client"]
    opt = client.options("/x402/market-intel")
    assert opt.status_code == 204 and opt.content == b""

    # 3. POST /api/v9/zk-prove rejects non-int / null / bool cleanly with 422 (never 500).
    for bad in ({"limit_units": "abc"}, {"limit_units": None}, {"limit_units": True}, {"limit_units": 100.9}):
        bad_res = client.post("/api/v9/zk-prove", json=bad)
        assert bad_res.status_code == 422, (bad, bad_res.status_code, bad_res.text)

    # 4. CSV audit export populates amount_stroops column cleanly.
    audit_payload = list_audit_receipts(status="all", limit=5)
    if audit_payload.get("receipts"):
        csv_text = receipts_to_csv(audit_payload["receipts"])
        lines = [line for line in csv_text.splitlines() if line.strip()]
        assert len(lines) >= 2
        header = lines[0].split(",")
        amt_idx = header.index("amount_stroops")
        assert lines[1].split(",")[amt_idx] != ""


def test_outreach_report_requires_complete_evidence(env, monkeypatch):
    from x402_demo.agent import _catalog_config

    service = env["service"]
    catalog = env["client"].get("/api/x402/catalog").json()
    monkeypatch.setattr(type(service.config), "load_default", lambda: service.config)
    config = _catalog_config(catalog)
    result = run_scenario(DirectTransport(service), config, "outreach", rpc=env["rpc"], merchant_service=service)
    assert result.to_dict()["passed"] is True
    assert next(s for s in result.steps if s.id == "preflight").data["method"] == "evaluate_hypothetical"
    preflight = next(s for s in result.steps if s.id == "preflight")
    preflight.ok = False
    assert not result.passed
    preflight.ok = True
    result.receipt = None
    assert not result.passed


def test_outreach_report_rpc_unavailable(env):
    env["rpc"].fail = True
    service = env["service"]
    result = run_scenario(DirectTransport(service), service.config, "outreach", rpc=env["rpc"], merchant_service=service)
    assert result.http_status == 503
    assert result.outcome == "rpc_unavailable"
    assert not result.passed


def test_report_distinguishes_expected_refusal_from_approval(capsys):
    from x402_demo.agent import ScenarioResult, Step, _print_result

    result = ScenarioResult(
        scenario="example", resource_id="draft", title="Draft", title_ko="", agent_id="writer",
        expected_http=403, outcome="policy_denied", http_status=403, code="policy_denied",
        steps=[Step(key, key, "", True, "") for key in ("request", "preflight", "settle")],
        receipt={"transaction": "example", "approved": False}, tx={"hash": "example"},
        checks=[{"id": "amount", "ok": True}, {"id": "outcome", "ok": False}],
    )
    assert result.passed
    _print_result(result)
    text = capsys.readouterr().out
    assert "policy decision: denied" in text and "scenario_passed=True" in text
    assert "FAIL" not in text
    result.checks[0]["ok"] = False
    assert not result.passed
    _print_result(result)
    assert "FAIL amount" in capsys.readouterr().out
    result.checks.clear()
    assert not result.passed


def test_demo_requests_are_isolated(env):
    from concurrent.futures import ThreadPoolExecutor

    client = env["client"]
    state = env["service"].state
    issued = state.issue("market-intel", lambda *_: {})
    before = state.stats()
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: client.post("/api/x402/demo/run", json={"scenario": "normal"}), range(2)))
    assert all(r.json()["result"]["outcome"] == "settled" for r in responses)
    assert state.stats() == before
    assert state.check_challenge(issued["nonce"], "market-intel")


def test_http_quota_reserves_capacity_for_another_peer(env):
    from x402_demo.registry import ClientQuotaError

    state = env["service"].state
    state.MAX_CLIENT_CHALLENGES = 1
    state.issue("market-intel", lambda *_: {}, client="one")
    with pytest.raises(ClientQuotaError):
        state.issue("market-intel", lambda *_: {}, client="one")
    assert state.issue("market-intel", lambda *_: {}, client="two")


def test_settlement_mode_setting_precedence(monkeypatch):
    from x402_demo.verifier import SettlementVerifier

    def mode(explicit=None):
        return SettlementVerifier(None, None, extra_rpcs=[], settlement_mode=explicit).settlement_mode

    monkeypatch.setenv("ORBITGUARD_X402_SETTLEMENT_MODE", "auto")
    monkeypatch.delenv("SOROFENCE_X402_SETTLEMENT_MODE", raising=False)
    assert mode() == "auto"
    monkeypatch.setenv("SOROFENCE_X402_SETTLEMENT_MODE", "exact_transfer")
    assert mode() == "exact_transfer"
    assert mode("vault") == "vault"
