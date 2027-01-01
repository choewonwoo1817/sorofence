"""Reusable x402 middleware/dependency tests with a fake RPC (offline)."""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from console.tests.fakes import AGENT_ADDR, FakeRpc, make_evidence, tx_hash_for
from x402_demo.catalog import SPECS_BY_ID, X402Config
from x402_demo.example_paid_app import create_app as create_example_app
from x402_demo.merchant import build_x402_router
from x402_demo.middleware import OrbitGuardX402, PaymentRequiredError, X402ConfigurationError
from x402_demo.protocol import (
    HEADER_REQUIRED,
    HEADER_RESPONSE,
    HEADER_SIGNATURE,
    build_payment_payload,
    decode_header,
    encode_header,
)
from x402_demo.registry import X402State
from x402_demo.validation import ValidationError

CLOCK_NOW = 1_797_945_000.0


class Clock:
    def __call__(self) -> float:
        return CLOCK_NOW


def _guard() -> tuple[OrbitGuardX402, FakeRpc]:
    evidence = make_evidence()
    rpc = FakeRpc(evidence)
    config = X402Config.from_evidence(evidence, source="test")
    state = X402State(ttl_seconds=300, clock=Clock(), db_path=":memory:")
    return OrbitGuardX402.from_config(config, rpc=rpc, state=state), rpc


def _proof_headers(client: TestClient, path: str, spec_id: str, agent_id: str) -> dict[str, str]:
    first = client.get(path)
    assert first.status_code == 402, first.text
    challenge = decode_header(first.headers[HEADER_REQUIRED])
    assert challenge["resource"]["url"] == str(first.request.url)
    requirement = challenge["accepts"][0]
    payload = build_payment_payload(
        resource_url=challenge["resource"]["url"],
        description=SPECS_BY_ID[spec_id].description,
        requirement=requirement,
        tx_hash=tx_hash_for(SPECS_BY_ID[spec_id]),
        agent=AGENT_ADDR[agent_id],
    )
    return {HEADER_SIGNATURE: encode_header(payload)}


def test_example_app_settles_paid_endpoint_and_preserves_403_wire_response():
    guard, rpc = _guard()
    client = TestClient(create_example_app(guard))

    assert client.get("/health").json() == {"status": "ok"}
    assert client.app.state.orbitguard_x402 is guard

    # No payment header -> 402 challenge with the standard x402 headers.
    challenge = client.get("/premium")
    assert challenge.status_code == 402
    assert HEADER_REQUIRED in challenge.headers
    assert challenge.json()["x402Version"] == 2

    # Valid proof for a settled resource -> 200 with the verified receipt.
    ok = client.get("/premium", headers=_proof_headers(client, "/premium", "market-intel", "agent-research"))
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["paid"] is True and body["resource"] == "market-intel"
    assert body["payment"]["receipt"]["approved"] is True
    assert body["payment"]["receipt"]["merchant_id"] == "merchant-data-api"
    assert rpc.calls["get_transaction"] == 1

    # Replaying the same proof is blocked by the shared replay registry.
    replay = client.get("/premium", headers=_proof_headers(client, "/premium", "market-intel", "agent-research"))
    # The fresh challenge issued by _proof_headers gets a new nonce, so the old transaction is rejected.
    assert replay.status_code == 402
    assert replay.json()["error"] == "tx_already_redeemed"

    # A SpendDenied settlement maps to 403 with the contract's reason and PAYMENT-RESPONSE header.
    denied = client.get("/partner-feed", headers=_proof_headers(client, "/partner-feed", "partner-feed", "agent-research"))
    assert denied.status_code == 403
    denied_body = denied.json()
    assert denied_body["error"] == "policy_denied"
    assert denied_body["reason"] == "MerchantNotAllowed"
    settlement = decode_header(denied.headers[HEADER_RESPONSE])
    assert settlement["success"] is False
    assert settlement["errorReason"] == "policy_merchant_not_allowed"


def test_paid_dependency_returns_payload_and_raises_structured_error_on_denial():
    guard, _ = _guard()
    app = FastAPI()
    guard.install(app)
    payment_dependency = Depends(guard.paid("market-intel"))

    @app.get("/custom")
    def custom(payment: dict = payment_dependency):
        return {"ok": True, "transaction": payment["receipt"]["transaction"]}

    client = TestClient(app)
    missing = client.get("/custom")
    assert missing.status_code == 402
    assert missing.json()["error"] == "PAYMENT-SIGNATURE header is required"
    assert missing.json()["accepts"][0]["scheme"] == "exact"

    settled = client.get("/custom", headers=_proof_headers(client, "/custom", "market-intel", "agent-research"))
    assert settled.status_code == 200
    assert settled.json()["ok"] is True
    assert "PAYMENT-RESPONSE" in settled.headers

    # Calling the dependency directly surfaces PaymentRequiredError with the merchant response.
    request = Request({"type": "http", "method": "GET", "path": "/custom", "headers": [], "server": ("testserver", 80)})
    with pytest.raises(PaymentRequiredError) as exc:
        guard.paid("market-intel")(request)
    assert exc.value.response.status == 402


def test_guard_wiring_validates_resource_ids_and_evidence_path(tmp_path):
    guard, _ = _guard()
    with pytest.raises(ValidationError):
        guard.paid("../secret")
    with pytest.raises(X402ConfigurationError):
        guard.paid("no-such-resource")

    with pytest.raises(X402ConfigurationError):
        OrbitGuardX402.from_evidence(tmp_path / "missing.json")
    pending = tmp_path / "pending.json"
    pending.write_text('{"status": "PENDING_USER_DEPLOY", "contract_id": null}', encoding="utf-8")
    with pytest.raises(X402ConfigurationError):
        OrbitGuardX402.from_evidence(pending)


@pytest.mark.parametrize("path", [
    "/shop/premium",
    "/shop/partner-feed",
    "/shop/api/x402/market-intel",
    "/shop/items/winter%20sale",
    "/shop/items/%ED%95%9C%EA%B8%80",
])
def test_challenge_advertises_mounted_route_in_both_locations(path):
    guard, _ = _guard()
    example = create_example_app(guard)
    example.include_router(build_x402_router(guard.service), prefix="/api")
    paid = Depends(guard.paid("market-intel"))

    @example.get("/items/{name}")
    def item(name: str, payment: dict = paid):
        return {"name": name}

    root = FastAPI()
    root.mount("/shop", example)
    with TestClient(root, base_url="https://merchant.example:8443") as client:
        response = client.get(path, params={"view": "summary"})
        assert response.status_code == 402
        required = decode_header(response.headers[HEADER_REQUIRED])
        assert required["resource"] == response.json()["resource"]
        assert required["resource"]["url"] == "https://merchant.example:8443" + path


def test_non_http_service_keeps_the_catalog_path():
    guard, _ = _guard()
    challenge = guard.service.handle("market-intel", base_url="http://localhost:8787/")
    assert challenge.status == 402
    assert challenge.body["resource"]["url"] == "http://localhost:8787/x402/market-intel"


@pytest.mark.parametrize(("prefix", "path", "advertised"), [
    ("/gateway", "/premium", "/gateway/premium"),
    ("/gateway", "/gateway/premium", "/gateway/premium"),
    ("/gateway", "/g%61teway/premium", "/g%61teway/premium"),
    ("/shop name", "/premium", "/shop%20name/premium"),
    ("/한글", "/%ed%95%9c%ea%b8%80/premium", "/%ed%95%9c%ea%b8%80/premium"),
])
def test_challenge_includes_external_prefix_once(prefix, path, advertised):
    guard, _ = _guard()
    with TestClient(create_example_app(guard), root_path=prefix) as client:
        response = client.get(path, params={"view": "summary"})
        assert response.status_code == 402
        required = decode_header(response.headers[HEADER_REQUIRED])
        assert required["resource"] == response.json()["resource"]
        assert required["resource"]["url"] == "http://testserver" + advertised


def test_example_offline_check_uses_no_database_file(monkeypatch, tmp_path):
    import asyncio

    from x402_demo.example_paid_app import check_routes

    db = tmp_path / "unused.sqlite"
    monkeypatch.setenv("ORBITGUARD_DB_PATH", str(db))
    results = asyncio.run(check_routes())
    assert not db.exists()
    assert results == [
        {"path": "/premium", "status": 402, "amount_xlm": SPECS_BY_ID["market-intel"].amount_xlm},
        {"path": "/partner-feed", "status": 402, "amount_xlm": SPECS_BY_ID["partner-feed"].amount_xlm},
    ]
