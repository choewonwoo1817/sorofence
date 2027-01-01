"""Exercise subprocess boundaries without starting a server or running nested suites."""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required")
def test_npm_python_passes_arguments_and_returns_child_exit_code(tmp_path):
    result = subprocess.run(
        ["node", str(ROOT / "scripts/python.mjs"), "-c",
         "import sys; print(sys.argv[1]); sys.exit(17)", "two words & a literal $"],
        cwd=tmp_path, env={**os.environ, "VIRTUAL_ENV": sys.prefix}, capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 17, result.stderr
    assert result.stdout.strip() == "two words & a literal $"


def test_checkout_cli_explains_missing_node(tmp_path):
    command = [sys.executable, str(ROOT / "scripts/verify-checkout.py")]
    result = subprocess.run(command, env={**os.environ, "PATH": str(tmp_path)}, cwd=tmp_path,
                            text=True, capture_output=True, timeout=30)
    assert result.returncode != 0 and "requires Node.js" in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="POSIX shell runner")
def test_suite_status_distinguishes_skips_from_failures(tmp_path):
    # Only the copied orchestration script runs. PATH contains no real test tools.
    for directory in ("scripts", "bin", "console", "guardlint"):
        (tmp_path / directory).mkdir()
    runner = tmp_path / "scripts/test-all.sh"
    shutil.copyfile(ROOT / "scripts/test-all.sh", runner)
    tools = tmp_path / "bin"
    for name in ("bash", "dirname", "env"):
        (tools / name).symlink_to(shutil.which(name))
    python = tools / "python3"
    python.write_text(
        "#!/bin/bash\n"
        "echo \"$*\"\n"
        "case \"$*\" in\n"
        "  'run test:ui') exit \"$UI_STATUS\";;\n"
        "  *fixtures/*) exit 1;;\n"
        "  *tests/python*) exit \"$CORE_STATUS\";;\n"
        "  *) exit 0;;\n"
        "esac\n",
        encoding="utf-8",
    )
    python.chmod(0o755)

    def run(*args, status="0", ui_status="0"):
        return subprocess.run(
            [str(tools / "bash"), str(runner), *args], cwd=tmp_path,
            env={"PATH": str(tools), "CORE_STATUS": status, "UI_STATUS": ui_status}, text=True, capture_output=True, timeout=15,
        )

    partial = run()
    assert partial.returncode == 0 and "PARTIAL:" in partial.stdout, partial.stderr
    assert "scripts/verify-checkout.py" not in partial.stdout
    assert "-I -S scripts/order_audit.py --compare docs/baseline.csv docs/candidate.csv" in partial.stdout
    strict = run("--require-all")
    assert strict.returncode == 2 and "PARTIAL:" in strict.stdout
    failed = run("--require-all", status="5")
    assert failed.returncode == 1 and "SOME SUITES FAILED" in failed.stdout
    assert run("--typo").returncode == 64

    for name in ("node", "npm", "cargo"):
        (tools / name).symlink_to(python)
    (tmp_path / "node_modules/@stellar/stellar-sdk").mkdir(parents=True)
    for path in ("packages/sorofence-sdk/node_modules/.bin/tsc", "console/ui/node_modules/.bin/tsc",
                 "console/ui/node_modules/.bin/vite"):
        binary = tmp_path / path
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.symlink_to(python)
    ui_failure = run("--require-all", ui_status="1")
    assert ui_failure.returncode == 1 and "FAIL: console UI formatting" in ui_failure.stdout
    complete = run("--require-all")
    assert complete.stdout.count("scripts/verify-checkout.py") == 1
    assert "PASS: console UI formatting" in complete.stdout
    if "process data limit is" in complete.stdout:
        assert complete.returncode == 2 and "PARTIAL: 1 offline" in complete.stdout
    else:
        assert complete.returncode == 0 and "ALL OFFLINE SUITES PASSED" in complete.stdout, complete.stdout


@pytest.fixture
def demo_launcher(monkeypatch):
    # Loading the source launcher adds the checkout to sys.path.
    monkeypatch.setattr(sys, "path", sys.path.copy())
    spec = importlib.util.spec_from_file_location("demo_launcher", ROOT / "scripts/run-demo.py")
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    return launcher


def test_compatible_launcher_checks_in_process(demo_launcher, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["run-demo.py", "--check"])
    monkeypatch.setenv("ORBITGUARD_PORT", "8787")
    monkeypatch.setenv("ORBITGUARD_REBUILD_UI", "0")
    monkeypatch.setenv("ORBITGUARD_DB_PATH", "persistent.db")
    monkeypatch.setenv("SOROFENCE_DB_PATH", "workspace.db")
    monkeypatch.setattr(demo_launcher, "supports_runtime", lambda: True)

    async def check():
        assert Path.cwd() == ROOT
        assert os.environ["ORBITGUARD_DB_PATH"] == "persistent.db"
        assert os.environ["SOROFENCE_DB_PATH"] == ":memory:"
        calls.append("ready")

    calls = []
    monkeypatch.setattr(demo_launcher, "check_startup", check)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("unexpected subprocess"))
    assert demo_launcher.main() == 0
    assert calls == ["ready"]
    assert os.environ["SOROFENCE_DB_PATH"] == "workspace.db"


def test_missing_runtime_installs_once_and_preserves_check(demo_launcher, tmp_path, monkeypatch):
    monkeypatch.setattr(demo_launcher, "ROOT", tmp_path)
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: calls.append(cmd))

    def capture(cmd, **kwargs):
        calls.append(cmd)
        raise SystemExit(17)

    monkeypatch.setattr(subprocess, "call", capture)
    monkeypatch.setattr(os, "execv", lambda executable, cmd: capture(cmd))
    retry = demo_launcher.use_demo_environment
    with pytest.raises(SystemExit) as status:
        retry(check=True, stage=None)
    assert status.value.code == 17
    create, install, launch = calls
    assert create[1:] == ["-m", "venv", tmp_path / ".venv-demo"]
    assert install[1:5] == ["-m", "pip", "install", "-r"]
    assert Path(launch[0]) == install[0]
    assert launch[-3:] == ["--_runtime", "installed", "--check"]
    with pytest.raises(SystemExit, match="cannot import"):
        retry(check=True, stage="installed")
    assert len(calls) == 3


def test_readme_counts_match_the_owner_receipts_and_docker_checks():
    import ast
    import json

    owner = json.loads((ROOT / "deploy/testnet-evidence.json").read_bytes())
    ko = (ROOT / "README.ko.md").read_text(encoding="utf-8")
    en = (ROOT / "README.md").read_text(encoding="utf-8")
    row = next(line for line in ko.splitlines() if owner["contract_id"] in line and line.startswith("|"))
    count = len(owner["transactions"])
    assert f"거래 {count}건" in row
    assert f"[Owner deployment](deploy/testnet-evidence.json) | {count} |" in en
    module = ast.parse((ROOT / "scripts/verify-container.py").read_bytes())
    calls = [node for node in ast.walk(module) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name) and node.func.id == "check"]
    assert len(calls) == 4
    assert "four isolated containers" in en and "컨테이너 네 개" in ko
