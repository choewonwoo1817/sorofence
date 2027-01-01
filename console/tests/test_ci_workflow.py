"""CI workflow contract: YAML parses and every required job/step is present."""

from __future__ import annotations

import json
import re
import runpy
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def _load() -> dict[str, Any]:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    # PyYAML (YAML 1.1) parses the bare key `on` as boolean True.
    return workflow.get("on") or workflow.get(True) or {}


def _job_runs(job: dict[str, Any]) -> str:
    return "\n".join(str(step.get("run", "")) for step in job.get("steps", []))


def test_ci_yaml_parses_and_declares_expected_triggers_and_jobs():
    workflow = _load()
    assert workflow["name"] == "CI"
    triggers = _triggers(workflow)
    assert "push" in triggers and "pull_request" in triggers
    assert workflow["permissions"]["contents"] == "read"

    jobs = workflow["jobs"]
    assert {"guardlint", "contract", "python-tests", "ui", "js-tests", "parity"} <= set(jobs)
    for name, job in jobs.items():
        if name == "launcher":
            assert job["runs-on"] == "${{ matrix.os }}"
            assert set(job["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "windows-latest"}
        else:
            assert job["runs-on"] == "ubuntu-latest"
        assert job["steps"]
    launcher = _job_runs(jobs["launcher"]).splitlines()
    assert "npm run console -- --check" in launcher
    assert "npm run mcp -- --version" in launcher
    assert "npm run x402:live -- --help" in launcher
    assert "npm run budget -- --details" in launcher
    assert "python -m pytest -q tests/python/test_launchers.py" in launcher


def test_ui_build_preserves_and_compares_the_bundled_demo():
    steps = _load()["jobs"]["ui"]["steps"]
    build = next(i for i, step in enumerate(steps) if step.get("name") == "Production build")
    compare = next(i for i, step in enumerate(steps) if "diff -qr" in step.get("run", ""))
    upload = next(i for i, step in enumerate(steps) if "upload-artifact" in step.get("uses", ""))
    assert build < compare < upload
    assert steps[build]["working-directory"] == "console/ui"
    assert 'npm run build -- --outDir "$RUNNER_TEMP/console-ui-build"' in steps[build]["run"]
    assert 'diff -qr console/ui/dist "$RUNNER_TEMP/console-ui-build"' in steps[compare]["run"]
    assert "exit 1" in steps[compare]["run"]
    assert not steps[compare].get("continue-on-error")
    assert steps[upload]["with"]["path"] == "console/ui/dist"


def test_ci_builds_and_runs_the_final_image():
    runs = _job_runs(_load()["jobs"]["container"]).splitlines()
    build = runs.index("docker build --no-cache -t sorofence:ci .")
    check = runs.index("python3 scripts/verify-container.py sorofence:ci")
    assert build < check


def test_contract_job_runs_cargo_tests_and_wasm_build():
    job = _load()["jobs"]["contract"]
    runs = _job_runs(job)
    assert "cargo test --locked --workspace" in runs
    assert "stellar contract build" in runs
    assert "sha256sum --check" in runs
    assert "orbitguard_policy.wasm" in runs
    uses = [str(step.get("uses", "")) for step in job["steps"]]
    assert any("rust-toolchain" in use for use in uses)
    toolchain = next(step for step in job["steps"] if "rust-toolchain" in str(step.get("uses", "")))
    assert toolchain["with"]["targets"] == "wasm32v1-none"


def test_guardlint_job_runs_tests_scan_and_sarif_upload():
    job = _load()["jobs"]["guardlint"]
    runs = _job_runs(job)
    uses = " ".join(str(step.get("uses", "")) for step in job["steps"])
    assert "python3 -m pytest -q" in runs
    assert "--fail-on low" in runs
    assert "--format sarif" in runs
    assert "upload-sarif" not in uses
    publisher = _load()["jobs"]["publish-reports"]
    assert publisher["needs"] == "guardlint"
    assert publisher["if"] == "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    uploads = [step["with"]["sarif_file"] for step in publisher["steps"] if "upload-sarif" in step["uses"]]
    assert uploads == ["guardlint-contract.sarif"]
    artifacts = next(s["with"]["path"] for s in job["steps"] if "upload-artifact" in s.get("uses", ""))
    assert "guardlint-fixture.sarif" in artifacts
    assert "guardlint --version" in runs
    assert "ruff check" in runs


def test_console_js_and_parity_jobs_cover_tests_and_evidence_hygiene():
    jobs = _load()["jobs"]

    python_runs = _job_runs(jobs["python-tests"])
    assert "python3 -m pytest -q" in python_runs
    assert "npm run build" in python_runs
    assert "python -m x402_demo.example_paid_app --check" in python_runs
    assert "pip wheel" in python_runs and "recovery_timeline" in python_runs
    assert "python3 -m pytest -q orbitguard_mcp/tests" in python_runs
    assert "python3 -m pytest -q redteam/tests" in python_runs
    assert "python3 -m redteam --no-write --check" in python_runs

    guardlint_runs = _job_runs(jobs["guardlint"])
    assert "ruff check ." in guardlint_runs.splitlines()

    js_runs = _job_runs(jobs["js-tests"])
    assert "node --test tests/js/*.test.mjs" in js_runs
    assert "npm run typecheck" in js_runs
    assert "python3 scripts/verify-sdk.py" in js_runs
    assert "PENDING_USER_DEPLOY" in js_runs
    assert "owner-xdr-rehearsal.json" in js_runs
    assert "deploy" in js_runs

    parity_runs = _job_runs(jobs["parity"])
    assert "./scripts/run-demo.sh --check" in parity_runs
    assert "tests/test_preflight.py" in parity_runs
    assert "shared/parity_vectors.json" in parity_runs


# ---------------------------------------------------------------------------
# Root GitHub Action (action.yml) — ecosystem adoption path
# ---------------------------------------------------------------------------

ACTION = ROOT / "action.yml"


def _load_action() -> dict[str, Any]:
    data = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _action_steps(action: dict[str, Any]) -> list[dict[str, Any]]:
    steps = action["runs"]["steps"]
    assert isinstance(steps, list) and steps
    return steps


def test_action_yaml_is_a_valid_composite_action_with_required_inputs_and_outputs():
    action = _load_action()
    assert action["name"] and action["description"]
    assert action["runs"]["using"] == "composite"
    inputs = action["inputs"]
    for name in ("paths", "fail-on", "min-severity", "baseline", "sarif-file", "markdown-file", "upload-sarif", "pr-comment"):
        assert name in inputs, name
        assert "description" in inputs[name]
    assert inputs["fail-on"]["default"] == "high"
    for name in ("upload-sarif", "pr-comment"):
        assert inputs[name]["default"] == "false"
    outputs = action["outputs"]
    assert set(outputs) >= {"exit-code", "sarif-file", "markdown-file"}
    for name, spec in outputs.items():
        assert spec.get("value", "").startswith("${{ steps.scan.outputs."), name


def test_action_installs_guardlint_runs_sarif_markdown_and_gates_on_fail_on():
    action = _load_action()
    steps = _action_steps(action)
    uses = " ".join(str(step.get("uses", "")) for step in steps)
    assert "actions/setup-python" in uses
    assert "github/codeql-action/upload-sarif@" in uses

    install = next(step for step in steps if "pip install" in str(step.get("run", "")))
    assert "$GITHUB_ACTION_PATH" in install["run"]
    assert "--no-deps" in install["run"]

    scan = next(step for step in steps if step.get("id") == "scan")
    script = scan["run"]
    assert "guardlint scan" in script
    assert "--format sarif" in script
    assert "--format markdown" in script
    assert "--fail-on" in script
    assert "--baseline" in script
    assert "GITHUB_STEP_SUMMARY" in script
    assert "GITHUB_OUTPUT" in script
    assert "exit-code=" in script
    env = scan["env"]
    for name in ("GL_PATHS", "GL_FAIL_ON", "GL_MIN_SEVERITY", "GL_BASELINE", "GL_SARIF_FILE", "GL_MARKDOWN_FILE"):
        assert name in env, name
        assert "${{ inputs." in env[name], name

    upload = next(step for step in steps if "upload-sarif" in str(step.get("uses", "")))
    assert upload["with"]["sarif_file"] == "${{ steps.scan.outputs.sarif-file }}"
    assert upload["with"]["category"] == "guardlint"
    assert "always()" in upload["if"]


def test_action_comments_markdown_report_on_pull_requests_only():
    action = _load_action()
    comment = next(step for step in _action_steps(action) if "gh api" in str(step.get("run", "")))
    assert "pull_request" in comment["if"]
    assert comment["env"]["GH_TOKEN"] == "${{ inputs.github-token }}"
    assert "guardlint-report" in comment["run"]
    assert "PATCH" in comment["run"] and "POST" in comment["run"]
    # The token is passed through env, never interpolated into the shell script.
    assert "github.token" not in comment["run"]


def test_actions_are_pinned_and_only_main_report_upload_has_write_permission():
    workflow = _load()
    assert workflow["permissions"] == {"contents": "read"}
    steps = list(_action_steps(_load_action()))
    for name, job in workflow["jobs"].items():
        expected = {"contents": "read"}
        if name == "publish-reports":
            expected["security-events"] = "write"
            assert not _job_runs(job).strip()
        assert job.get("permissions", workflow["permissions"]) == expected
        steps.extend(job["steps"])
    for step in steps:
        if "uses" in step:
            assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", step["uses"]), step["uses"]
            if step["uses"].startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False
        for line in step.get("run", "").splitlines():
            if "npm ci" in line:
                assert "--ignore-scripts" in line


def test_locked_python_install_files_require_hashed_wheels():
    for name in ("runtime.txt", "requirements.txt", "build-tools.txt", "video-tools.txt"):
        content = (ROOT / "console" / name).read_text(encoding="utf-8")
        lines = content.splitlines()
        assert "--require-hashes" in lines
        assert "--only-binary=:all:" in lines
        records = content.replace(chr(92) + "\n", " ").splitlines()
        packages = [r for r in records if r and not r.startswith(("#", "--", "-r "))]
        assert packages
        for record in packages:
            assert re.match(r"[A-Za-z0-9_.-]+==[0-9]", record)
            assert re.search(r"--hash=sha256:[0-9a-f]{64}\b", record)


def test_npm_locks_use_registry_tarballs_with_integrity():
    for directory in (ROOT, ROOT / "console/ui", ROOT / "packages/sorofence-sdk"):
        lock = json.loads((directory / "package-lock.json").read_text(encoding="utf-8"))
        assert lock["lockfileVersion"] == 3
        for name, package in lock["packages"].items():
            if name:
                assert package["resolved"].startswith("https://registry.npmjs.org/"), name
                assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", package["integrity"]), name


def test_dependency_lock_check_precedes_all_install_jobs():
    jobs = _load()["jobs"]
    check = jobs["dependency-locks"]
    assert _job_runs(check).strip() == "python -I scripts/check-locks.py"
    assert not check.get("continue-on-error")
    for name, job in jobs.items():
        if name not in {"dependency-locks", "publish-reports"}:
            assert job["needs"] == "dependency-locks", name
            assert "always()" not in job.get("if", "")


@pytest.mark.skipif(sys.version_info < (3, 11), reason="CI lock check uses standard library tomllib")
def test_dependency_check_rejects_inconsistent_lock_records(tmp_path):
    checks = runpy.run_path(str(ROOT / "scripts/check-locks.py"))
    py = tmp_path / "runtime.txt"
    py.write_text("--require-hashes\n--only-binary=:all:\nexample==1.0 --hash=sha256:abc\n", encoding="utf-8")
    with pytest.raises(ValueError, match="package record"):
        checks["check_python"](py)

    manifest = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((ROOT / "package-lock.json").read_text(encoding="utf-8"))
    (tmp_path / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    name = next(iter(manifest["dependencies"]))
    dependency = lock["packages"]["node_modules/" + name]
    dependency["resolved"] = dependency["resolved"].replace(".tgz", "-old.tgz")
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    with pytest.raises(ValueError, match="expected https"):
        checks["check_npm"](tmp_path)

    (tmp_path / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(
        '[[package]]\nname = "example"\nversion = "1.0.0"\nsource = "' + checks["CRATES"] + '"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="missing SHA-256"):
        checks["check_cargo"](tmp_path)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="CI lock check uses standard library tomllib")
def test_archived_workspace_requires_checksums(tmp_path):
    checks = runpy.run_path(str(ROOT / "scripts/check-locks.py"))
    path = tmp_path / "registry-source.zip"
    with zipfile.ZipFile(ROOT / "docs" / path.name) as source, zipfile.ZipFile(path, "w") as edited:
        for name in source.namelist():
            content = source.read(name)
            if name == "Cargo.lock":
                content = content.replace(b"checksum =", b"omitted =", 1)
            edited.writestr(name, content)
    with pytest.raises(ValueError, match="missing SHA-256"):
        checks["check_snapshot"](path)
