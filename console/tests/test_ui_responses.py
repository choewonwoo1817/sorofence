"""Compile offline FastAPI response samples against the TypeScript client."""

import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from console.app import SimulationRuntime, create_app
from console.live import LiveRpcService
from console.tests.fakes import FakeRpc, make_evidence

UI = Path(__file__).resolve().parents[1] / "ui"
TSC = UI / "node_modules/typescript/bin/tsc"
ROUTES = {
    "state": "state",
    "health": "health",
    "catalog": "x402/catalog",
    "parity": "parity",
    "auditReceipts": "audit/receipts",
    "mcpInfo": "mcp/info",
    "capabilities": "capabilities",
    "verifyAuditChain": "audit-chain/verify",
    "capabilityBenchmark": "evidence/capability",
    "canaryProof": "evidence/canary",
    "passkeyProof": "evidence/passkey",
    "privateBudgetProof": "evidence/private-budget",
    "registryProof": "evidence/registry",
    "escalations": "escalations",
}


@pytest.mark.parametrize("local_missing", [False, True])
@pytest.mark.parametrize("invalid", [None, [], {"summary": {}, "scenarios": []}, "wrong_count"])
def test_recorded_panels_load_independently(tmp_path, local_missing, invalid):
    field = "REDTEAM_RESULTS_PATH" if local_missing else "REDTEAM_LIVE_RESULTS_PATH"
    path = tmp_path / "report.json"
    if invalid == "wrong_count":
        with TestClient(create_app(db_path=":memory:")) as client:
            raw = client.get("/api/redteam").json()
        invalid = raw if local_missing else raw["live_testnet"]
        invalid["summary"]["total"] += 1
    if invalid is not None:
        path.write_text(json.dumps(invalid), encoding="utf-8")
    with patch("console.app." + field, path), TestClient(create_app(db_path=":memory:")) as client:
        data = client.get("/api/redteam").raise_for_status().json()
    assert data["available"] is not local_missing
    assert data["live_testnet"]["available"] is local_missing
    assert (data["live_testnet"] if local_missing else data)["summary"]["total"] == (6 if local_missing else 28)


def _samples():
    with TestClient(create_app(db_path=":memory:")) as client:
        for name, path in ROUTES.items():
            yield name, client.get("/api/" + path).raise_for_status().json()

    rpc = FakeRpc(make_evidence())
    app = create_app(runtime=SimulationRuntime(), db_path=":memory:", live_service=LiveRpcService(rpc))
    with TestClient(app) as client:
        yield "state", client.get("/api/state").raise_for_status().json()
        app.state.console.x402 = None
        yield "catalog", client.get("/api/x402/catalog").raise_for_status().json()

        def live_reads():
            for name, path in (("liveStatus", "status"), ("liveEvents", "events")):
                yield name, client.get(f"/api/live/{path}?refresh=1").raise_for_status().json()

        yield from live_reads()
        rpc.fail = True
        yield from live_reads()
        with patch("console.live.default_live_contract", return_value=None):
            yield from live_reads()


@pytest.mark.skipif(not TSC.is_file() or not shutil.which("node"), reason="run npm run ui:install first")
def test_api_responses_match_ui_types(tmp_path):
    # Preserve literal fields such as "normal" without making arrays readonly.
    source = [
        f'import type {{ endpoints }} from {json.dumps((UI / "src/api").as_posix())};',
        "type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> };",
    ]
    for index, (name, body) in enumerate(_samples()):
        symbol = f"{name}_{index}"
        source.extend([
            f"const {symbol} = {json.dumps(body, allow_nan=False)} as const;",
            f"declare const sample_{symbol}: Mutable<typeof {symbol}>;",
            f"const check_{symbol}: Awaited<ReturnType<typeof endpoints.{name}>> = sample_{symbol};",
        ])
    file = tmp_path / "responses.ts"
    file.write_text("\n".join(source), encoding="utf-8")
    subprocess.run([
        "node", str(TSC), "--noEmit", "--strict", "--skipLibCheck", "--target", "ES2022",
        "--module", "esnext", "--moduleResolution", "bundler", str(file),
    ], check=True)


def test_recorded_report_only_accepts_https_explorer_links(tmp_path):
    from console.evidence import recorded_report

    path = tmp_path / "report.json"
    report = json.loads((UI.parents[1] / "redteam/results/testnet_live.json").read_bytes())
    for row, key in [(report, "contract_explorer_url"), (report["scenarios"][0], "explorer_url")]:
        original = row.get(key)
        row[key] = "http://example.org/receipt"
        path.write_text(json.dumps(report), encoding="utf8")
        assert recorded_report(path, testnet=True)["available"] is False
        row[key] = original
