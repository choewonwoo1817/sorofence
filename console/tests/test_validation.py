"""Input validation, bounded parsing and API error-shape tests (offline)."""

from __future__ import annotations

import hashlib

import pytest
from fastapi.testclient import TestClient
from stellar_sdk import Account, Keypair, Network, StrKey, TransactionBuilder, scval

from console.app import SimulationRuntime, create_app
from console.live import LiveRpcService, xlm_to_units
from console.tests.fakes import AGENT_ADDR, CONTRACT, OWNER, FakeRpc, make_evidence
from x402_demo.protocol import ProtocolError, decode_header
from x402_demo.validation import (
    ValidationError,
    is_valid_account_id,
    is_valid_contract_id,
    normalize_tx_hash,
    validate_amount_text,
    validate_contract_id,
    validate_lookup_key,
)


def _contract(label: str) -> str:
    return StrKey.encode_contract(hashlib.sha256(label.encode()).digest())


def test_strkey_validators_accept_real_addresses_and_reject_lookalikes():
    assert is_valid_contract_id(CONTRACT)
    assert is_valid_account_id(OWNER)
    assert not is_valid_contract_id("C" + "A" * 55)  # wrong checksum
    assert not is_valid_contract_id("G" + "A" * 55)
    assert not is_valid_contract_id(CONTRACT + "A")
    assert not is_valid_contract_id(None)
    assert not is_valid_account_id("G" + "O" * 55)
    assert not is_valid_account_id(123)
    with pytest.raises(ValidationError) as exc:
        validate_contract_id("not-an-address")
    assert exc.value.code == "invalid_contract_id"


def test_tx_hash_normalisation_rejects_non_hex_and_wrong_length():
    digest = "AB" * 32
    assert normalize_tx_hash(digest) == "ab" * 32
    assert normalize_tx_hash("0x" + digest) == "ab" * 32
    for bad in ("", "0x1234", "z" * 64, "a" * 63, "a" * 65, None):
        with pytest.raises(ValidationError):
            normalize_tx_hash(bad)


def test_amount_and_lookup_bounds_block_resource_exhaustion_inputs():
    assert validate_amount_text("1.5") == "1.5"
    assert validate_amount_text("-1") == "-1"
    for bad in ("", "nan", "1e999999", "9" * 100, "0." + "1" * 20, "abc", "1,5"):
        with pytest.raises(ValidationError):
            validate_amount_text(bad)

    assert validate_lookup_key("agent-research", field="agent") == "agent-research"
    assert validate_lookup_key(AGENT_ADDR["agent-research"], field="agent") == AGENT_ADDR["agent-research"]
    for bad in ("x" * 100, "G" + "A" * 55, CONTRACT, "UPPER", "bad value", ""):
        with pytest.raises(ValidationError):
            validate_lookup_key(bad, field="agent")

    with pytest.raises(ValueError):
        xlm_to_units("9" * 100)


def test_protocol_header_size_limit():
    huge = "A" * 8193
    with pytest.raises(ProtocolError) as exc:
        decode_header(huge)
    assert exc.value.code == "invalid_payment_payload"


@pytest.fixture()
def app_client():
    evidence = make_evidence()
    rpc = FakeRpc(evidence)
    live = LiveRpcService(rpc, ttl_seconds=60, clock=lambda: 0.0)
    app = create_app(runtime=SimulationRuntime(), live_service=live, db_path=":memory:")
    # Restore the app's own RPC client before its lifespan closes the service.
    with TestClient(app) as client, pytest.MonkeyPatch.context() as services:
        services.setattr(app.state.console.x402, "rpc", rpc)
        services.setattr(app.state.console.x402.verifier, "rpc", rpc)
        yield client, rpc


def test_live_endpoints_reject_malformed_contract_and_agent_queries(app_client):
    client, _ = app_client
    bad_contract = client.get("/api/live/status?contract_id=C" + "A" * 55)
    assert bad_contract.status_code == 400
    assert bad_contract.json()["detail"]["code"] == "invalid_contract_id"

    too_long = client.get("/api/live/events?contract_id=" + "C" * 65)
    assert too_long.status_code == 422

    bad_agent = client.get(f"/api/live/agent?contract_id={CONTRACT}&agent=G" + "A" * 55)
    assert bad_agent.status_code == 400
    assert bad_agent.json()["detail"]["code"] == "invalid_lookup_key"

    bad_merchant = client.get(
        f"/api/live/preview?contract_id={CONTRACT}&agent=agent-research&merchant=bad value&amount_xlm=1"
    )
    assert bad_merchant.status_code == 400
    assert bad_merchant.json()["detail"]["code"] == "invalid_lookup_key"


def test_preflight_rejects_oversized_amount_before_decimal_parsing(app_client):
    client, _ = app_client
    res = client.post(
        "/api/preflight",
        json={"agent_id": "agent-research", "merchant_id": "merchant-data-api", "amount_xlm": "9" * 100},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["code"] == "invalid_amount"


def test_owner_endpoints_validate_contract_id_and_signed_envelope(app_client):
    client, _ = app_client
    bad_contract = client.post(
        "/api/owner/prepare",
        json={"contract_id": "C" + "A" * 55, "owner": OWNER, "action": "set_paused", "params": {"paused": True}},
    )
    assert bad_contract.status_code == 400
    assert bad_contract.json()["detail"]["code"] == "invalid_contract_id"

    garbage = client.post("/api/owner/submit", json={"signed_xdr": "!!!not-xdr!!!"})
    assert garbage.status_code == 400
    assert garbage.json()["detail"]["code"] == "invalid_transaction"

    # A well-formed envelope without any signature must be rejected before RPC submission.
    kp = Keypair.random()
    unsigned = (
        TransactionBuilder(Account(kp.public_key, 0), Network.TESTNET_NETWORK_PASSPHRASE, 100)
        .append_invoke_contract_function_op(CONTRACT, "set_paused", [scval.to_bool(True)])
        .set_timeout(30)
        .build()
    )
    no_sig = client.post("/api/owner/submit", json={"signed_xdr": unsigned.to_xdr()})
    assert no_sig.status_code == 400
    assert no_sig.json()["detail"]["code"] == "invalid_transaction"
    assert "signature" in no_sig.json()["detail"]["detail"]


@pytest.mark.parametrize("origin", ["http://127.0.0.1:8787", "http://localhost:8787"])
@pytest.mark.parametrize(("path", "method", "headers"), [
    ("/api/reset", "POST", "Content-Type, Authorization, X-API-Token"),
    ("/x402/market-intel", "GET", "PAYMENT-SIGNATURE, X-Payment-Agent"),
    ("/x402/market-intel/delivery", "GET", "X-Delivery-Key, X-Payment-Nonce"),
])
def test_console_cors_allows_local_clients(app_client, origin, path, method, headers):
    client, _ = app_client
    res = client.options(path, headers={
        "Origin": origin,
        "Access-Control-Request-Method": method,
        "Access-Control-Request-Headers": headers,
    })
    assert res.status_code == 200
    assert res.headers["access-control-allow-origin"] == origin
    assert "Origin" in res.headers["vary"]
    assert "access-control-allow-credentials" not in res.headers


@pytest.mark.parametrize("origin", ["https://example.invalid", "http://localhost:8888", "null"])
def test_console_cors_rejects_other_origins(app_client, origin):
    client, _ = app_client
    for path in ("/api/health", "/x402/market-intel"):
        preflight = client.options(path, headers={"Origin": origin, "Access-Control-Request-Method": "GET"})
        assert preflight.status_code == 400
        assert "access-control-allow-origin" not in preflight.headers
        assert "access-control-allow-origin" not in client.get(path, headers={"Origin": origin}).headers
    assert "access-control-allow-origin" not in client.options("/x402/market-intel").headers


def test_console_cors_rejects_unknown_headers(app_client):
    client, _ = app_client
    response = client.options("/api/health", headers={
        "Origin": "http://localhost:8787",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "X-Unlisted",
    })
    assert response.status_code == 400


def test_live_rpc_cache_is_bounded(monkeypatch):
    evidence = make_evidence()
    rpc = FakeRpc(evidence)
    live = LiveRpcService(rpc, ttl_seconds=60, max_cache_entries=2, clock=lambda: 0.0)
    ids = [_contract("cache-a"), _contract("cache-b"), _contract("cache-c")]
    for cid in ids:
        status = live.status(cid)
        assert status["ok"] is True
    assert len(live._cache) == 2


def test_amount_units_match_across_clients_with_reduced_decimal_precision():
    from dataclasses import replace
    from decimal import localcontext

    from console.app import to_base_units
    from console.capabilities import _parse_xlm
    from console.live import xlm_to_units
    from orbitguard_mcp.tools import _xlm_to_units
    from x402_demo.catalog import RESOURCE_SPECS
    from x402_demo.validation import amount_to_units

    with localcontext() as ctx:
        ctx.prec = 6
        for text, units in (("0.0000001", 1), ("12345.6789012", 123456789012), ("900719925.4740993", 9007199254740993)):
            assert to_base_units(text, 7) == xlm_to_units(text) == _parse_xlm(text, "price") == _xlm_to_units(text) == units
            assert replace(RESOURCE_SPECS[0], amount_xlm=text).amount == str(units)
    assert to_base_units("-0.0000001", 7) == -1
    assert amount_to_units("12.3400", decimals=2) == 1234
    assert amount_to_units("1.0", decimals=0) == 1
    with pytest.raises(ValidationError):
        amount_to_units("1.001", decimals=2)
    with pytest.raises(ValidationError):
        _ = replace(RESOURCE_SPECS[0], amount_xlm="1.00000009").amount


@pytest.mark.parametrize("header", ["PAYMENT-SIGNATURE", "X-PAYMENT", "X-Payment-Proof", "X-Payment-Tx"])
def test_an_empty_payment_header_is_not_a_new_order(header):
    from x402_demo.protocol import extract_payment_proof

    assert extract_payment_proof({}) is None
    with pytest.raises(ProtocolError):
        extract_payment_proof({header: ""})
