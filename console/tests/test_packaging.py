"""Packaging and developer-reuse invariants (offline, stdlib tomllib)."""

from __future__ import annotations

from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent.parent


def test_root_pyproject_declares_installable_package_and_entry_points():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    meta = project["project"]
    assert meta["name"] == "sorofence"
    assert meta["requires-python"].startswith(">=3.10")
    assert meta["readme"] == "README.md"
    assert meta["license-files"] == ["LICENSE"]

    deps = " ".join(meta["dependencies"])
    for package in ("fastapi", "uvicorn", "stellar-sdk", "httpx"):
        assert package in deps, package

    scripts = meta["scripts"]
    assert scripts["guardlint"] == "guardlint.cli:main"
    assert scripts["sorofence-console"] == "console.app:main"
    assert scripts["orbitguard-console"] == "console.app:main"
    assert scripts["orbitguard-x402-agent"] == "x402_demo.agent:main"
    assert scripts["orbitguard-mcp"] == "orbitguard_mcp.server:main"

    setuptools = project["tool"]["setuptools"]
    expected = {"sorofence_core", "console", "x402_demo", "guardlint", "orbitguard_mcp", "redteam"}
    resources = {"shared", "deploy", "docs", "contracts", "guardlint.tests.fixtures"}
    assert set(setuptools["packages"]) == expected | {f"sorofence_core.data.{name}" for name in resources}
    assert setuptools["include-package-data"] is False
    public_files = setuptools["package-data"]["sorofence_core.data.deploy"]
    assert {"testnet-evidence.json", "current-onchain-proof.json",
            "current-webauthn-proof.json", "x402-capability-proof.json"} <= set(public_files)
    assert {"x402-capability-xdr.json.gz", "testnet-history.json.gz"} <= set(
        setuptools["package-data"]["sorofence_core.data.docs"]
    )
    assert "owner-spend-events.json" in setuptools["package-data"]["console"]
    assert all("*" not in name and "wallet" not in name for name in public_files)
    assert setuptools["package-dir"]["guardlint"] == "guardlint/guardlint"
    assert (ROOT / "guardlint" / "guardlint" / "__init__.py").exists()


def test_guardlint_standalone_pyproject_has_readme_and_entry_point():
    project = tomllib.loads((ROOT / "guardlint" / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["name"] == "guardlint"
    assert project["project"]["license-files"] == ["LICENSE"]
    assert (ROOT / "guardlint/LICENSE").read_text(encoding="utf-8") == (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert project["project"]["readme"] == "README.md"
    assert (ROOT / "guardlint" / "README.md").exists()
    assert project["project"]["scripts"]["guardlint"] == "guardlint.cli:main"


def test_middleware_example_exposes_three_line_wiring():
    source = (ROOT / "x402_demo" / "middleware.py").read_text(encoding="utf-8")
    for token in ("class OrbitGuardX402", "def from_evidence", "def paid(", "def install("):
        assert token in source
    example = (ROOT / "x402_demo" / "example_paid_app.py").read_text(encoding="utf-8")
    assert "OrbitGuardX402.from_evidence()" in example
    assert 'guard.paid("market-intel")' in example
