"""Tests for the capability lifecycle console API (/api/capabilities)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from console.app import SimulationRuntime, create_app


def _client() -> TestClient:
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:")
    return TestClient(app)


def test_seeded_capability_lifecycle_covers_every_state_and_proof():
    client = _client()
    state = client.get("/api/capabilities").json()
    assert state["available"] is True
    assert state["stats"] == {
        "total": 5,
        "active": 2,
        "consumed": 1,
        "expired": 1,
        "revoked": 1,
        "blocked_attempts": 4,
        "approved_spends": 1,
    }
    by_label = {cap["label"]: cap for cap in state["capabilities"]}
    assert by_label["active"]["status"] == "active" and by_label["active"]["nullifier"] is None
    assert by_label["consumed"]["status"] == "consumed"
    assert by_label["consumed"]["nullifier"]["consumed_ledger"] == state["ledger"] - 100
    # The swap-blocked capability is still active: a denied attempt does not burn the nullifier.
    assert by_label["swap-blocked"]["status"] == "active"
    assert by_label["swap-blocked"]["nullifier_consumed"] is False
    assert by_label["revoked"]["status"] == "revoked" and by_label["revoked"]["active"] is False
    assert by_label["expired"]["status"] == "expired"

    proofs = {proof["label"]: proof for proof in state["proofs"]}
    swap = proofs["swap-blocked"]
    assert swap["approved"] is False and swap["reason"] == "IntentMismatch"
    assert swap["intent_matches"] is False and swap["intent_diff"]["matches"] is False
    assert [field["field"] for field in swap["intent_diff"]["fields"]] == ["resource", "max_unit_price"]
    assert swap["intent_diff"]["fields"][0]["expected"] == "threat-feed"
    assert swap["intent_diff"]["fields"][0]["actual"] == "premium-dataset"
    assert swap["intent_diff"]["fields"][1]["expected"] == 30_000_000
    assert swap["intent_diff"]["fields"][1]["actual"] == 50_000_000
    assert swap["nullifier_after"] is False and swap["status_after"] == "active"

    assert proofs["consumed"]["approved"] is True and proofs["consumed"]["nullifier_after"] is True
    replay = [p for p in state["proofs"] if p["label"] == "consumed" and not p["approved"]][0]
    assert replay["reason"] == "CapabilityReplayed" and replay["nullifier_after"] is True
    assert proofs["revoked"]["reason"] == "CapabilityRevoked"
    assert proofs["expired"]["reason"] == "CapabilityExpired"


def test_mint_redeem_swap_replay_and_revoke_api_flow():
    client = _client()
    minted = client.post(
        "/api/capabilities/mint",
        json={
            "agent_id": "agent-research",
            "merchant_id": "merchant-data-api",
            "resource": "market-intel",
            "task_id": "task-test-001",
            "max_amount_xlm": "1.5",
            "expiry_offset_ledgers": 50,
        },
    )
    assert minted.status_code == 200, minted.text
    cap = minted.json()["result"]
    cap_id = cap["cap_id"]
    assert cap["status"] == "active" and cap["max_amount_xlm"] == "1.5"
    assert cap["intent"]["resource"] == "market-intel" and cap["intent"]["task_id"] == "task-test-001"
    assert len(cap["intent_hash"]) == 64

    # Same-merchant intent swap: denied, nullifier untouched, exact diff returned.
    swapped = client.post(
        f"/api/capabilities/{cap_id}/redeem",
        json={"amount_xlm": "1.5", "attempt_resource": "threat-feed", "attempt_max_unit_price_xlm": "4"},
    )
    assert swapped.status_code == 200
    proof = swapped.json()["result"]
    assert proof["approved"] is False and proof["reason"] == "IntentMismatch"
    assert proof["intent_diff"]["fields"] == [
        {"field": "resource", "expected": "market-intel", "actual": "threat-feed"},
        {"field": "max_unit_price", "expected": 15_000_000, "actual": 40_000_000},
    ]
    assert proof["nullifier_after"] is False and proof["status_after"] == "active"
    assert swapped.json()["state"]["stats"]["active"] == 3

    # Exact intent succeeds once and consumes the nullifier.
    ok = client.post(f"/api/capabilities/{cap_id}/redeem", json={"amount_xlm": "1.5"})
    ok_proof = ok.json()["result"]
    assert ok_proof["approved"] is True and ok_proof["reason"] == "None"
    assert ok_proof["nullifier_after"] is True and ok_proof["status_after"] == "consumed"
    assert ok_proof["capability"]["nullifier"]["consumed_ledger"] == ok.json()["state"]["ledger"]

    # Replay of the same cap_id is denied deterministically.
    replay = client.post(f"/api/capabilities/{cap_id}/redeem", json={"amount_xlm": "1.5"})
    assert replay.json()["result"]["approved"] is False
    assert replay.json()["result"]["reason"] == "CapabilityReplayed"
    assert replay.json()["result"]["nullifier_after"] is True

    # Revoking a consumed capability still flips its status; unknown ids are 404.
    revoked = client.post(f"/api/capabilities/{cap_id}/revoke")
    assert revoked.status_code == 200 and revoked.json()["result"]["status"] == "revoked"
    missing = client.post("/api/capabilities/" + "0" * 64 + "/revoke")
    assert missing.status_code == 404 and missing.json()["detail"]["code"] == "capability_not_found"

    # Reset restores the five seeded demo capabilities.
    reset = client.post("/api/capabilities/reset").json()
    assert reset["state"]["stats"]["total"] == 5


def test_capability_bound_validation_and_attack_overrides(monkeypatch):
    client = _client()
    state = client.get("/api/capabilities").json()
    active = next(cap for cap in state["capabilities"] if cap["label"] == "active")

    # Cross-agent hijack override: outreach cannot redeem the research agent's capability.
    hijack = client.post(
        f"/api/capabilities/{active['cap_id']}/redeem",
        json={"amount_xlm": "1.5", "agent_id": "agent-outreach"},
    ).json()["result"]
    assert hijack["reason"] == "CapabilityAgentMismatch" and hijack["nullifier_after"] is False

    # Amount above the capability max but under the vault per-tx limit.
    over = client.post(
        f"/api/capabilities/{active['cap_id']}/redeem",
        json={"amount_xlm": "4"},
    ).json()["result"]
    assert over["reason"] == "CapabilityAmountExceeds"

    # Merchant override to another allowlisted merchant → binding mismatch.
    wrong_merchant = client.post(
        f"/api/capabilities/{active['cap_id']}/redeem",
        json={"amount_xlm": "1.5", "merchant_id": "merchant-compute"},
    ).json()["result"]
    assert wrong_merchant["reason"] == "CapabilityMerchantMismatch"
    assert wrong_merchant["nullifier_after"] is False

    for field in ("agent_id", "merchant_id"):
        assert client.post("/api/capabilities/mint", json={field: "owner"}).status_code == 400
        assert client.post(f"/api/capabilities/{active['cap_id']}/redeem", json={field: "owner"}).status_code == 400

    # Validation errors.
    assert client.post("/api/capabilities/mint", json={"max_amount_xlm": "0"}).status_code == 422
    assert client.post("/api/capabilities/mint", json={"agent_id": "nobody"}).status_code == 400
    assert client.post("/api/capabilities/mint", json={"expiry_offset_ledgers": 0}).status_code == 422
    bad_id = client.post("/api/capabilities/not-a-cap/redeem", json={})
    assert bad_id.status_code == 400 and bad_id.json()["detail"]["code"] == "invalid_cap_id"
    before = client.get("/api/capabilities").json()
    monkeypatch.setattr("console.capabilities.MAX_CAPABILITIES", len(before["capabilities"]))
    full = client.post("/api/capabilities/mint", json={})
    assert full.status_code == 409 and full.json()["detail"]["code"] == "demo_capacity"
    assert client.get("/api/capabilities").json()["capabilities"] == before["capabilities"]


def test_a2a_delegation_and_circuit_breaker_console_apis():
    client = _client()
    state = client.get("/api/capabilities").json()
    active = next(cap for cap in state["capabilities"] if cap["label"] == "active")
    root_id = active["cap_id"]

    # Fail-safe: delegation fails until enabled
    denied = client.post(
        f"/api/capabilities/{root_id}/delegate",
        json={"sub_agent_id": "agent-outreach", "child_max_amount_xlm": "0.5"},
    )
    assert denied.status_code == 422 and denied.json()["detail"]["code"] == "delegationnotallowed"

    # Enable delegation (max_depth=2) and carve out 0.5 XLM from 1.5 XLM parent -> parent attenuated to 1 XLM
    enabled = client.post(f"/api/capabilities/{root_id}/enable-delegation", json={"max_depth": 2})
    assert enabled.status_code == 200 and enabled.json()["result"]["max_depth"] == 2

    delegated = client.post(
        f"/api/capabilities/{root_id}/delegate",
        json={"sub_agent_id": "agent-outreach", "child_max_amount_xlm": "0.5", "resource": "market-intel"},
    )
    assert delegated.status_code == 200, delegated.text
    res = delegated.json()["result"]
    assert res["parent"]["max_amount_xlm"] == "1"
    assert res["child"]["max_amount_xlm"] == "0.5"
    assert res["child"]["delegation"]["parent_cap_id"] == root_id
    child_id = res["child"]["cap_id"]

    # Revoking parent cascades to child
    client.post(f"/api/capabilities/{root_id}/revoke")
    after_revoke = client.get("/api/capabilities").json()
    child_rec = next(c for c in after_revoke["capabilities"] if c["cap_id"] == child_id)
    assert child_rec["status"] == "parent_revoked"

    # Circuit breaker: configure 2 consecutive denials, trigger 2 IntentMismatch -> auto-quarantine -> owner clear
    client.post("/api/capabilities/reset")
    fresh = client.get("/api/capabilities").json()
    cap_id = next(cap for cap in fresh["capabilities"] if cap["label"] == "active")["cap_id"]
    cfg = client.post("/api/circuit-breaker/configure", json={"agent_id": "agent-research", "max_consecutive_denials": 2})
    assert cfg.status_code == 200 and cfg.json()["result"]["max_consecutive_denials"] == 2

    for _ in range(2):
        r = client.post(
            f"/api/capabilities/{cap_id}/redeem",
            json={"amount_xlm": "1.5", "attempt_resource": "threat-feed"},
        )
        assert r.json()["result"]["reason"] == "IntentMismatch"

    # 3rd attempt with AUTHENTIC intent is blocked by AgentQuarantined!
    q = client.post(f"/api/capabilities/{cap_id}/redeem", json={"amount_xlm": "1.5"}).json()
    assert q["result"]["approved"] is False and q["result"]["reason"] == "AgentQuarantined"
    assert q["state"]["circuit_breakers"]["agent-research"]["quarantined"] is True

    # Owner clears quarantine -> authentic intent succeeds
    cleared = client.post("/api/circuit-breaker/clear", json={"agent_id": "agent-research"})
    assert cleared.status_code == 200 and cleared.json()["result"]["quarantined"] is False
    ok = client.post(f"/api/capabilities/{cap_id}/redeem", json={"amount_xlm": "1.5"}).json()
    assert ok["result"]["approved"] is True


def test_canary_trap_audit_hash_chain_and_smart_account_scan_apis():
    client = _client()
    # 1. Smart account scans Grade A (0 findings) through /api/scan?target=smart-account
    sa_scan = client.get("/api/scan?target=smart-account")
    assert sa_scan.status_code == 200
    assert sa_scan.json()["risk"] == {"score": 0, "grade": "A"}
    assert sa_scan.json()["findings"] == []

    # 2. Plant canary capability trap and touch it once -> 0 XLM moved + instant quarantine
    canary = client.post(
        "/api/capabilities/canary",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "max_amount_xlm": "1.0"},
    )
    assert canary.status_code == 200, canary.text
    canary_id = canary.json()["result"]["cap_id"]
    assert canary.json()["result"]["status"] == "canary_armed"

    trap = client.post(f"/api/capabilities/{canary_id}/redeem", json={"amount_xlm": "1.0"}).json()
    assert trap["result"]["approved"] is False
    assert trap["result"]["reason"] == "CanaryTriggered"
    assert trap["state"]["circuit_breakers"]["agent-research"]["quarantined"] is True

    # 3. O(1) cryptographic audit hash-chain verifies authentically & catches omission tamper
    verify_res = client.get("/api/audit-chain/verify")
    assert verify_res.status_code == 200
    body = verify_res.json()
    assert body["authentic"]["ok"] is True
    assert body["tamper_omit_first"]["ok"] is False
    assert body["tamper_omit_first"]["error"] == "sequence_gap"


def test_default_delegation_spends_only_the_allocated_budget():
    client = _client()
    base = "/api/capabilities"
    before = client.get(base).json()
    parent = next(cap for cap in before["capabilities"] if cap["label"] == "active")
    path = f"{base}/{parent['cap_id']}"
    assert client.post(path + "/enable-delegation", json={}).status_code == 200
    result = client.post(path + "/delegate", json={}).json()["result"]
    child = result["child"]
    assert child["agent_id"] == "agent-data"
    assert before["allowed_merchants"][child["agent_id"]] == [parent["merchant_id"]]
    assert before["allowed_merchants"]["agent-outreach"] == ["merchant-email-api"]
    assert int(result["parent"]["max_amount"]) + int(child["max_amount"]) == int(parent["max_amount"])
    for cap in (child, result["parent"]):
        response = client.post(f"{base}/{cap['cap_id']}/redeem", json={}).json()
        assert response["result"]["approved"]
        assert response["result"]["amount"] == cap["max_amount"]
    assert int(before["vault_balance"]) - int(response["state"]["vault_balance"]) == int(parent["max_amount"])
    assert client.post(base + "/reset").json()["state"] == before


def test_explicit_delegate_keeps_its_own_merchant_policy():
    client = _client()
    base = "/api/capabilities"
    parent = client.get(base).json()["capabilities"][0]
    path = f"{base}/{parent['cap_id']}"
    client.post(path + "/enable-delegation", json={})
    child = client.post(path + "/delegate", json={"sub_agent_id": "agent-outreach"}).json()["result"]["child"]
    response = client.post(f"{base}/{child['cap_id']}/redeem", json={}).json()
    assert response["result"]["reason"] == "MerchantNotAllowed"
    assert not response["result"]["nullifier_after"]


def test_disabling_a_tripped_breaker_records_the_console_owner():
    from console.capabilities import CapabilityConsole

    console = CapabilityConsole()
    armed = console.register_canary({})["result"]
    receipt = console.redeem(armed["cap_id"], {"amount_xlm": "1.0"})
    assert receipt["result"]["reason"] == "CanaryTriggered"
    console.configure_circuit_breaker("agent-research", 0)
    assert console.ledger.audit_chain_entries[-1]["merchant"] == console.accounts["owner"]


def test_redeemed_order_cannot_be_minted_again():
    client = _client()
    data = {"task_id": "purchase-555"}
    first = client.post("/api/capabilities/mint", json=data).json()["result"]
    result = client.post(f"/api/capabilities/{first['cap_id']}/redeem", json={})
    assert result.json()["result"]["approved"] is True
    for args in (data, {**data, "max_amount_xlm": "2"}):
        reply = client.post("/api/capabilities/mint", json=args)
        assert reply.status_code == 409 and "order_already_issued" in reply.text


def test_default_decoy_does_not_claim_the_default_purchase():
    with _client() as client:
        decoy = client.post("/api/capabilities/canary", json={}).json()["result"]
        assert decoy["intent"]["task_id"] == "canary-decoy"
        assert decoy["intent"]["resource"] == "admin-debug-export"
        assert client.post("/api/capabilities/mint", json={}).status_code == 200
        assert client.post("/api/capabilities/mint", json={}).status_code == 409
        assert client.post("/api/capabilities/mint", json={"expiry_offset_ledgers": True}).status_code == 422
