"""Offline packaging checks with generated samples, independent of a Rust toolchain."""

import hashlib
import json
import runpy
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_current_rehearsal_binds_every_input_and_rejects_extra_paths(tmp_path, monkeypatch):
    script = runpy.run_path(str(ROOT / "scripts/verify-wasm.py"))
    names = {"Cargo.toml", "Cargo.lock", "contracts/orbitguard-policy/src/test.rs",
             "shared/parity_vectors.json", "shared/capability_parity_vectors.json"}
    for crate in ("orbitguard-policy", "sorofence-smart-account", "sorofence-zk-budget", "sorofence-immune-registry"):
        names.update({f"contracts/{crate}/Cargo.toml", f"contracts/{crate}/src/lib.rs"})
    hashes = {}
    for name in names:
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(name.encode())
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps({"source_inputs_sha256": hashes}), encoding="utf-8")
    call = script["current_inputs"]
    monkeypatch.setitem(call.__globals__, "ROOT", tmp_path)
    monkeypatch.setitem(call.__globals__, "CURRENT_PROOF", proof)
    assert set(call()) == names
    (tmp_path / "Cargo.lock").write_bytes(b"changed")
    with pytest.raises(ValueError, match="differs.*Cargo.lock"):
        call()
    (tmp_path / "Cargo.lock").write_bytes(b"Cargo.lock")
    proof.write_text(json.dumps({"source_inputs_sha256": {**hashes, "../outside": "0" * 64}}), encoding="utf-8")
    with pytest.raises(ValueError, match="exactly the 13"):
        call()
    (tmp_path / "Cargo.lock").unlink()
    proof.write_text(json.dumps({"source_inputs_sha256": hashes}), encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        call()


def test_wasm_comparison_distinguishes_match_missing_changed_and_conflicting(tmp_path):
    script = tmp_path / "scripts" / "verify-wasm.py"
    script.parent.mkdir()
    shutil.copyfile(ROOT / "scripts" / script.name, script)
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    names = {
        "orbitguard_policy": ["org_a_sentinel_policy", "org_d_policy"],
        "sorofence_immune_registry": ["immune_registry"],
        "sorofence_smart_account": ["org_c_smart_account"],
        "sorofence_zk_budget": ["org_b_zk_budget"],
    }
    records = {}
    for name, keys in names.items():
        data = name.encode()
        (tmp_path / f"{name}.wasm").write_bytes(data)
        for key in keys:
            records[key] = {"wasm_sha256": hashlib.sha256(data).hexdigest(), "wasm_bytes": len(data)}
    (deploy / "registry-immune-onchain-proof.json").write_text(json.dumps({"contracts": records}), encoding="utf-8")
    policy = records["org_d_policy"]
    owner = {"wasm": {"hash": policy["wasm_sha256"], "size": policy["wasm_bytes"]}}
    vault = deploy / "testnet-evidence.json"
    vault.write_text(json.dumps(owner), encoding="utf-8")

    def run(code, detail):
        result = subprocess.run(
            [sys.executable, str(script), "--dir", str(tmp_path)], capture_output=True, text=True, check=False
        )
        assert (result.returncode, detail in result.stdout) == (code, True), result.stdout + result.stderr

    run(0, "4/4")
    owner["wasm"]["hash"] = policy["wasm_sha256"].upper()
    vault.write_text(json.dumps(owner), encoding="utf-8")
    run(0, "4/4")
    for field, value in [("hash", "missing"), ("size", float(policy["wasm_bytes"])), ("size", True), ("size", 0)]:
        invalid = {"wasm": {**owner["wasm"], field: value}}
        vault.write_text(json.dumps(invalid), encoding="utf-8")
        run(2, "Cannot read")
    vault.write_text(json.dumps(owner), encoding="utf-8")
    path = tmp_path / "sorofence_zk_budget.wasm"
    path.unlink()
    run(1, "UNREADABLE")
    path.write_bytes(b"changed")
    run(1, "DIFFERENT")
    owner["wasm"]["size"] += 1
    vault.write_text(json.dumps(owner), encoding="utf-8")
    run(1, "CONFLICT")
    vault.write_text("{}", encoding="utf-8")
    run(2, "Cannot read")


def test_rebuild_stops_before_build_when_rust_override_is_ignored(monkeypatch, capsys):
    script = ROOT / "scripts" / "verify-wasm.py"
    module = runpy.run_path(str(script))

    def version(args, **kwargs):
        assert args == ["rustc", "--version"]
        assert kwargs["env"]["RUSTUP_TOOLCHAIN"] == module["BUILD_RUST"]
        return "rustc 1.99.1 (test)"

    monkeypatch.setattr(sys, "argv", [str(script), "--rebuild"])
    monkeypatch.setattr(subprocess, "check_output", version)
    assert module["main"]() == 2
    assert "Expected Rust 1.101.0" in capsys.readouterr().out


def test_source_snapshot_is_self_contained_and_rebuild_checks_it_first(tmp_path, monkeypatch, capsys):
    script = tmp_path / "scripts" / "verify-wasm.py"
    script.parent.mkdir()
    shutil.copyfile(ROOT / "scripts" / script.name, script)
    archive = tmp_path / "docs" / "registry-source.zip"
    archive.parent.mkdir()
    shutil.copyfile(ROOT / "docs" / archive.name, archive)
    module = runpy.run_path(str(script))
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == module["REGISTRY_DIGEST"]
    with zipfile.ZipFile(archive) as z:
        expected = {"Cargo.toml", "Cargo.lock", "contracts/orbitguard-policy/src/test.rs",
                    "shared/parity_vectors.json", "shared/capability_parity_vectors.json"}
        for name in module["ARTIFACTS"]:
            crate = Path(name).stem.replace("_", "-")
            expected.update({f"contracts/{crate}/Cargo.toml", f"contracts/{crate}/src/lib.rs"})
        assert sorted(z.namelist()) == sorted(expected)
        assert z.testzip() is None
    monkeypatch.setattr(sys, "argv", [str(script), "--rebuild"])
    archive.write_bytes(b"changed")
    assert module["main"]() == 2
    assert "differs" in capsys.readouterr().out


def test_compare_source_without_git_rust_or_network(tmp_path, monkeypatch, capsys):
    script = tmp_path / "scripts" / "verify-wasm.py"
    script.parent.mkdir()
    shutil.copyfile(ROOT / "scripts" / script.name, script)
    archive = tmp_path / "docs" / "registry-source.zip"
    archive.parent.mkdir()
    shutil.copyfile(ROOT / "docs" / archive.name, archive)
    with zipfile.ZipFile(archive) as snapshot:
        snapshot.extractall(tmp_path)
    monkeypatch.setattr(sys, "argv", [str(script), "--compare-source"])
    monkeypatch.setenv("PATH", "")
    main = runpy.run_path(str(script))["main"]
    assert main() == 0
    assert "13 recorded, 0 changed, 0 unreadable" in capsys.readouterr().out
    manifest = tmp_path / "Cargo.toml"
    manifest.write_bytes(b"edited")
    assert main() == 0
    report = capsys.readouterr().out
    assert "CHANGED  Cargo.toml" in report
    assert "MATCH  Cargo.lock" in report
    assert "13 recorded, 1 changed, 0 unreadable" in report
    assert manifest.read_bytes() == b"edited"
    manifest.unlink()
    assert main() == 2
    assert "UNREADABLE  Cargo.toml" in capsys.readouterr().out
    archive.write_bytes(b"changed")
    assert main() == 2
    assert "differs" in capsys.readouterr().out
