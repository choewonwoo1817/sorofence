"""Offline consistency checks for deployment catalogs and example prices."""

import asyncio
import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from console.tests.fakes import make_evidence
from x402_demo import protocol
from x402_demo.agent import _catalog_config
from x402_demo.catalog import X402Config
from x402_demo.example_paid_app import check_routes
from x402_demo.merchant import build_x402_router
from x402_demo.middleware import OrbitGuardX402, X402ConfigurationError
from x402_demo.registry import X402State


@pytest.mark.parametrize("name", ["x402-session-evidence", "rehearsal-evidence", "testnet-evidence"])
def test_each_recorded_deployment_maps_eleven_prices(name):
    path = Path(__file__).resolve().parents[2] / "deploy" / f"{name}.json"
    config = X402Config.from_path(path, source=name)
    assert config is not None
    catalog = config.to_public_dict()
    remote = _catalog_config({**catalog, "available": True})
    assert len({r.proof_tx for r in config.resources if r.proof_tx}) == 11
    assert remote.resources == config.resources
    for bound in config.resources:
        tx = config.txs_by_hash[bound.proof_tx]
        assert tx["amount"] == bound.spec.amount
        assert tx["approved"] is bound.spec.approved
        assert tx["status"] == "SUCCESS"

    with X402State(db_path=":memory:") as state:
        app = FastAPI()
        guard = OrbitGuardX402.from_config(config, state=state)
        app.include_router(build_x402_router(guard.service))
        with TestClient(app) as client:
            for bound in config.resources:
                response = client.get(bound.spec.path)
                assert response.status_code == 402
                challenge = protocol.decode_header(response.headers[protocol.HEADER_REQUIRED])
                assert challenge["accepts"] == response.json()["accepts"]
                offer, = challenge["accepts"]
                assert offer["payTo"] == bound.merchant_address
                assert offer["amount"] == config.txs_by_hash[bound.proof_tx]["amount"]
                assert offer["asset"] == config.token
                assert offer["extra"]["contract_id"] == config.contract_id


@pytest.mark.parametrize("patch", [
    {"approved": "false"}, {"approved": 1}, {"reason": None}, {"amount_xlm": "1.5000001"},
    {"amount_xlm": "unknown"}, {"ledger": 0}, {"status": "FAILED"}, {"hash": "missing"},
])
def test_inconsistent_record_is_not_displayed_as_proof(patch):
    evidence = make_evidence()
    evidence["transactions"][0].update(patch)
    config = X402Config.from_evidence(evidence, source="test")
    resource = config.to_public_dict()["resources"][0]
    assert resource["proof_tx"] is None and resource["explorer_url"] is None
    assert config.resources[1].proof_tx is not None


@pytest.mark.parametrize("issue", ["encoding", "no_address", "duplicate", "token", "decimals", "transactions"])
def test_unusable_default_catalog_uses_labeled_rehearsal(tmp_path, issue):
    folder = tmp_path / "deploy"
    folder.mkdir()
    session = folder / "x402-session-evidence.json"
    evidence = make_evidence()
    (folder / "rehearsal-evidence.json").write_text(json.dumps(evidence), encoding="utf-8")
    if issue == "no_address":
        del evidence["accounts"]["merchant_data_api"]
    elif issue == "duplicate":
        evidence["transactions"].append(evidence["transactions"][0])
    elif issue == "token":
        evidence["contract"]["token"] = evidence["contract_id"]
    elif issue == "decimals":
        evidence["contract"]["token_decimals"] = 6
    elif issue == "transactions":
        evidence["transactions"] = [None]
    session.write_bytes(b"\xff" if issue == "encoding" else json.dumps(evidence).encode())
    assert X402Config.load_default(tmp_path).source == "rehearsal"


def test_custom_catalog_only_needs_the_selected_merchant(tmp_path):
    evidence = make_evidence()
    del evidence["accounts"]["merchant_email_api"]
    path = tmp_path / "custom.json"
    path.write_text(json.dumps(evidence), encoding="utf-8")
    with X402State(db_path=":memory:") as state:
        guard = OrbitGuardX402.from_evidence(path, state=state)
        assert callable(guard.paid("market-intel"))
        with pytest.raises(X402ConfigurationError, match="no configured merchant"):
            guard.paid("outreach-draft")


@pytest.mark.parametrize("field,value", [("ASSET_DECIMALS", 6), ("NETWORK", "other"), ("ASSET_SYMBOL", "USD")])
def test_example_detects_wrong_price_metadata_even_when_body_and_header_agree(monkeypatch, field, value):
    monkeypatch.setattr(protocol, field, value)
    with pytest.raises(RuntimeError, match="inconsistent payment details"):
        asyncio.run(check_routes())


def test_session_factory_uses_only_the_new_merchant_catalog(tmp_path, monkeypatch):
    from console.app import app, create_session_app

    path = tmp_path / "merchant-config.json"
    monkeypatch.setenv("ORBITGUARD_SESSION_CONFIG", str(path))
    existing = app.state.console.x402.config.contract_id
    evidence = dict(make_evidence(), kind="x402-session", partial=True, transactions=[])
    path.write_text(json.dumps(evidence), encoding="utf-8")
    with TestClient(create_session_app()) as client:
        health = client.get("/api/health").json()
        assert health["x402"]["contract_id"] == evidence["contract_id"] != existing
        assert health["x402"]["source"] == "live-testnet"
        assert client.app.state.console.db_path == ":memory:"
        for resource in client.app.state.console.x402.config.resources:
            response = client.get(resource.spec.path)
            assert response.status_code == 402
            offer, = response.json()["accepts"]
            assert offer["extra"]["contract_id"] == evidence["contract_id"]
            assert offer["payTo"] == resource.merchant_address
            assert offer["amount"] == resource.spec.amount
    assert app.state.console.x402.config.contract_id == existing
    assert json.loads(path.read_text(encoding="utf-8")) == evidence
    for invalid in [dict(evidence, partial=False), dict(evidence, kind="other")]:
        path.write_text(json.dumps(invalid), encoding="utf-8")
        with pytest.raises(ValueError, match="in-progress"):
            create_session_app()
    path.unlink()
    with pytest.raises(ValueError, match="in-progress"):
        create_session_app()
