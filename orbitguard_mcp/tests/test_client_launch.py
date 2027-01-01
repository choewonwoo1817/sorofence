"""Local client setup and UTF-8 stdio integration checks. No RPC required."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLI = [sys.executable, "-m", "orbitguard_mcp"]


def test_generated_config_selects_requested_snapshot_from_different_directory(tmp_path):
    owner = json.loads((ROOT / "deploy/testnet-evidence.json").read_text(encoding="utf-8"))
    contract = owner["contract_id"]
    result = subprocess.run(
        [*CLI, "--print-config", "--contract-id", contract, "--rpc-url", "https://example.invalid"],
        capture_output=True, text=True, check=True, cwd=ROOT, timeout=30,
    )
    assert "RPC URL omitted" in result.stderr
    config = json.loads(result.stdout)["mcpServers"]["sorofence"]
    assert set(config["env"]) == {"PYTHONPATH", "SOROFENCE_ROOT", "SOROFENCE_CONTRACT_ID"}
    assert "example.invalid" not in result.stdout
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": "조회", "method": "tools/call", "params": {
            "name": "orbitguard_check_policy",
            "arguments": {"agent": "agent-research", "merchant": "merchant-data-api",
                          "amount_xlm": "1", "mode": "snapshot"},
        }},
    ]
    raw = subprocess.check_output(
        [config["command"], *config["args"]], cwd=tmp_path, env={**os.environ, **config["env"]},
        input="".join(json.dumps(m, ensure_ascii=False) + "\n" for m in messages).encode(), timeout=30,
    )
    init, listing, check = map(json.loads, raw.splitlines())
    assert init["result"]["serverInfo"]["name"] == "sorofence"
    assert len(listing["result"]["tools"]) == 10
    assert check["id"] == "조회"
    snapshot = check["result"]["structuredContent"]
    assert snapshot["contract_id"] == contract
    assert snapshot["agent"] == owner["accounts"]["agent_research"]


def test_bad_utf8_line_does_not_interrupt_following_ping():
    raw = subprocess.check_output(
        CLI, cwd=ROOT, timeout=30,
        input=b'\xff\n{"jsonrpc":"2.0","method":"ping","id":42}\n',
    )
    error, ping = map(json.loads, raw.splitlines())
    assert error["error"]["code"] == -32700
    assert ping == {"jsonrpc": "2.0", "id": 42, "result": {}}


def test_invalid_config_contract_fails_without_partial_output():
    result = subprocess.run([*CLI, "--print-config", "--contract-id", "invalid"],
                            cwd=ROOT, capture_output=True, timeout=30)
    assert result.returncode == 2 and not result.stdout
    assert b"--contract-id" in result.stderr


def test_public_catalog_uses_documented_examples_without_host_paths(monkeypatch, tmp_path):
    from orbitguard_mcp import tools

    local = tmp_path / "operator-home"
    monkeypatch.setattr(tools, "DEFAULT_ROOT", local)
    monkeypatch.setattr(tools.sys, "executable", str(local / "python"))
    info = tools.mcp_catalog()
    assert "operator-home" not in json.dumps(info)
    assert info["server"]["module_path"] == "orbitguard_mcp/server.py"
    doc = (ROOT / "docs/MCP_INTEGRATION.md").read_text(encoding="utf-8")
    examples = doc.split("## Client configuration")[1].split("\n## ")[0].split("```json\n")[1:]
    assert len(examples) == 2
    for name, example in zip(("claude_desktop", "cursor"), examples, strict=True):
        assert info["configs"][name] == json.loads(example.split("```")[0])
    private = tools.client_config()["mcpServers"]["sorofence"]
    assert private["command"] == str(local / "python")
    assert private["cwd"] == str(local)
