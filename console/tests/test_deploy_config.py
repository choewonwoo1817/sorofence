"""Container / one-click deploy configuration invariants (offline)."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent


def test_dockerfile_copies_every_runtime_asset_without_secrets():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^FROM node:22-alpine@sha256:[a-f0-9]{64} AS ui$", dockerfile, re.M)
    assert re.search(r"^FROM python:3.12-slim@sha256:[a-f0-9]{64}$", dockerfile, re.M)
    assert "npm ci --ignore-scripts" in dockerfile
    assert "npm run build" in dockerfile
    assert "pip install --no-cache-dir -r console/runtime.txt" in dockerfile
    assert "USER sorofence" in dockerfile
    assert "HEALTHCHECK" in dockerfile and "/api/ready" in dockerfile
    # Server and health probe must agree even when PORT is present but empty.
    commands = [line.strip() for line in dockerfile.splitlines() if line.strip().startswith("CMD ")]
    assert len(commands) == 2
    assert all("${PORT:-${SOROFENCE_PORT:-${ORBITGUARD_PORT:-8787}}}" in line for line in commands)

    # Every COPY source that comes from the repository must exist locally.
    repo_sources = []
    for line in dockerfile.splitlines():
        stripped = line.strip()
        if not stripped.startswith("COPY ") or "--from=" in stripped:
            continue
        parts = stripped.split()
        sources = parts[1:-1]
        for source in sources:
            repo_sources.append(source)
            assert (ROOT / source).exists(), f"Dockerfile COPY source missing: {source}"
    assert "packages/sorofence-sdk/dist/" in repo_sources
    assert "console/runtime.txt" in repo_sources
    assert "sorofence_core" in repo_sources
    assert "redteam" in repo_sources
    assert "orbitguard_mcp" in repo_sources
    assert "contracts" in repo_sources
    assert "shared" in repo_sources
    assert "deploy" in repo_sources
    assert "guardlint/tests/fixtures" in repo_sources  # /api/scan?target=vulnerable
    assert "deploy/testnet-wallets.json" not in dockerfile


def test_dockerignore_excludes_secrets_and_build_artifacts():
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    patterns = {line.strip() for line in ignore if line.strip() and not line.startswith("#")}
    for required in (
        ".git",
        ".env",
        "**/.env",
        "**/.env.*",
        "**/.data",
        "**/*.db",
        "**/*.sqlite",
        "**/*.sqlite3",
        "**/*.pem",
        "**/*.p12",
        "**/*.pfx",
        "/output/",
        "/REVIEW_FILES.csv",
        "deploy/testnet-wallets.json",
        "deploy/*wallets*.json",
        "target",
        "**/node_modules",
        "**/__pycache__",
    ):
        assert required in patterns, required


def test_render_blueprint_parses_and_describes_a_free_docker_web_service():
    blueprint = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    services = blueprint["services"]
    assert len(services) == 1
    service = services[0]
    assert service["name"] == "sorofence-console"
    assert service["type"] == "web"
    assert service["runtime"] == "docker"
    assert service["plan"] == "free"
    assert service["dockerfilePath"] == "./Dockerfile"
    assert service["dockerContext"] == "."
    assert service["healthCheckPath"] == "/api/ready"
    assert service["autoDeployTrigger"] == "off"
    # No secret env vars are required for the public testnet demo.
    for env in service.get("envVars", []):
        assert "sync" not in env, env


def test_source_demo_check_works_outside_checkout(tmp_path):
    import json
    import os
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/run-demo.py"), "--check"],
        cwd=tmp_path,
        env={**os.environ, "ORBITGUARD_REBUILD_UI": "0", "ORBITGUARD_PORT": "8787",
             "ORBITGUARD_DB_PATH": str(tmp_path / "persistent.db")},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["status"] == "ready"
    assert not (tmp_path / "persistent.db").exists()
    assert not (tmp_path / ".data").exists()
