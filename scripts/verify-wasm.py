#!/usr/bin/env python3
"""Compare local WASM artifacts with the recorded registry Testnet files, without RPC."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_SOURCE = ROOT / "docs" / "registry-source.zip"
REGISTRY_DIGEST = "2dd5dc94d74de22be4d0fab1b497415b2864ee6194475e2efb14f82fa5b24528"
BUILD_RUST = "1.101.0"
DEFAULT_DIR = ROOT / "target" / "wasm32v1-none" / "release"
ARTIFACTS = {
    "orbitguard_policy.wasm": ("org_a_sentinel_policy", "org_d_policy"),
    "sorofence_immune_registry.wasm": ("immune_registry",),
    "sorofence_smart_account.wasm": ("org_c_smart_account",),
    "sorofence_zk_budget.wasm": ("org_b_zk_budget",),
}
CURRENT_PROOF = ROOT / "deploy/release.json"
TRIAL_PROOF = ROOT / "deploy/contract-build.json"
TRIAL_ARCHIVE = ROOT / "docs/contract-trial-source.zip"
TRIAL_DIGEST = "27a89dbf680120ab8189f185b3a16c83767fda9fca4caf65761d1f83dffcd672"
PURCHASE_PROOF = ROOT / "deploy/purchase-build.json"
PURCHASE_ARCHIVE = ROOT / "docs/verification-records.zip"
PURCHASE_DIGEST = "be22e767094b0b6bdd12fe1b203f5910d24d69672c8948e94646e7b6a8a06c73"
PAYMENT_PROOF = ROOT / "deploy/current-onchain-proof.json"
PAYMENT_ARCHIVE = ROOT / "docs/payment-source.zip"
PAYMENT_DIGEST = "bdd71eb6013c2ddfd3b99c5222f9c22677f6f398bfb1cf5c3f8a74cc7b1d4c6c"


def current_inputs(*, payment: bool = False, purchase: bool = False, trial: bool = False) -> dict[str, bytes]:
    """Require the submitted source to match the selected build manifest."""
    manifest = PAYMENT_PROOF if payment else PURCHASE_PROOF if purchase else TRIAL_PROOF if trial else CURRENT_PROOF
    proof = json.loads(manifest.read_bytes())
    expected = proof["source_inputs_sha256"]
    names = {"Cargo.toml", "Cargo.lock", "contracts/orbitguard-policy/src/test.rs",
             "shared/parity_vectors.json", "shared/capability_parity_vectors.json"}
    for filename in ARTIFACTS:
        crate = Path(filename).stem.replace("_", "-")
        names.update({f"contracts/{crate}/Cargo.toml", f"contracts/{crate}/src/lib.rs"})
    if trial:
        modules = "administration audit capability delegation evaluation settlement storage views"
        names.update(f"contracts/orbitguard-policy/src/{mod}.rs" for mod in modules.split())
    elif not (payment or purchase):
        for filename in ARTIFACTS:
            crate = Path(filename).stem.replace("_", "-")
            src = ROOT / "contracts" / crate / "src"
            names.update(p.relative_to(ROOT).as_posix() for p in src.rglob("*.rs"))
    if not isinstance(expected, dict) or set(expected) != names:
        raise ValueError(f"Build must identify exactly the {len(names)} contract inputs")
    inputs = {}
    if payment or purchase or trial:
        raw = (PAYMENT_ARCHIVE if payment else TRIAL_ARCHIVE if trial else PURCHASE_ARCHIVE).read_bytes()
        digest = PAYMENT_DIGEST if payment else TRIAL_DIGEST if trial else PURCHASE_DIGEST
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Archived source ZIP checksum mismatch")
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            if not purchase and sorted(archive.namelist()) != sorted(names):
                raise ValueError("Unexpected payment build inputs")
            inputs = {name: archive.read(name) for name in sorted(names)}
    for name in sorted(names):
        data = inputs[name] if payment or purchase or trial else (ROOT / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected[name]:
            raise ValueError(f"Current source differs from its rehearsal: {name}")
        inputs[name] = data
    return inputs


def verified_snapshot() -> zipfile.ZipFile:
    raw = REGISTRY_SOURCE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REGISTRY_DIGEST:
        raise ValueError("The registry source archive differs from the published snapshot.")
    return zipfile.ZipFile(io.BytesIO(raw))


def compare_source() -> int:
    """Report only paths in the historical snapshot. Later edits are expected."""
    changed = unreadable = 0
    try:
        with verified_snapshot() as snapshot:
            names = sorted(snapshot.namelist())
            for name in names:
                historical = snapshot.read(name)
                try:
                    current = (ROOT / name).read_bytes()
                except OSError as exc:
                    print(f"UNREADABLE  {name} ({type(exc).__name__})")
                    unreadable += 1
                    continue
                if current == historical:
                    print(f"MATCH  {name}")
                else:
                    print(f"CHANGED  {name}")
                    changed += 1
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"Cannot compare the registry source snapshot ({exc})")
        return 2
    print(f"Historical inputs: {len(names)} recorded, {changed} changed, {unreadable} unreadable.")
    print("Only archived paths were compared. Use --rebuild to verify registry WASM binaries.")
    return 2 if unreadable else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="directory containing the four .wasm files")
    source.add_argument("--rebuild", action="store_true", help="build the registry sources in a temporary directory")
    source.add_argument("--compare-source", action="store_true", help="compare archived inputs with current files offline")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--current", action="store_true", help="verify the modular policy and ZK build")
    mode.add_argument("--trial", action="store_true", help="verify the two-term MSM trial archive")
    mode.add_argument("--purchase", action="store_true", help="verify the archived cost comparison build")
    mode.add_argument("--payment", action="store_true", help="verify the archived control and session build")
    args = parser.parse_args()
    inputs = None
    if args.current or args.payment or args.purchase or args.trial:
        try:
            inputs = current_inputs(payment=args.payment, purchase=args.purchase, trial=args.trial)
        except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
            print(f"Cannot verify selected build inputs ({exc})")
            return 2
        print(f"{len(inputs)}/{len(inputs)} contract inputs match the selected build.")
    if args.compare_source:
        return 0 if args.current or args.payment or args.purchase or args.trial else compare_source()
    if not args.rebuild:
        return compare(args.dir, current=args.current, payment=args.payment, purchase=args.purchase, trial=args.trial)

    # Use the exact historical workspace. Do not replace the checkout or its target directory.
    label = "checkout" if args.current else TRIAL_ARCHIVE.name if args.trial else PURCHASE_ARCHIVE.name if args.purchase else PAYMENT_ARCHIVE.name if args.payment else REGISTRY_SOURCE.name
    print(f"Building {label} with Rust {BUILD_RUST} and Stellar CLI 30.1.0", flush=True)
    with tempfile.TemporaryDirectory(prefix="sorofence-registry-") as temp:
        workspace = Path(temp)
        env = {**os.environ, "RUSTUP_TOOLCHAIN": BUILD_RUST, "CARGO_TARGET_DIR": str(workspace / "target")}
        try:
            if inputs is None:
                with verified_snapshot() as snapshot:
                    snapshot.extractall(workspace)
            else:
                for name, data in inputs.items():
                    target = workspace / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            compiler = subprocess.check_output(["rustc", "--version"], cwd=workspace, env=env, text=True)
            if compiler.split()[:2] != ["rustc", BUILD_RUST]:
                print(f"Expected Rust {BUILD_RUST}, got {compiler.strip()}. Check rustup and PATH.")
                return 2
            version = subprocess.check_output(["stellar", "--version"], cwd=workspace, env=env, text=True)
            if version.split()[:2] != ["stellar", "30.1.0"]:
                print("Expected Stellar CLI 30.1.0. Check stellar --version.")
                return 2
            subprocess.run(["stellar", "contract", "build"], cwd=workspace, env=env, check=True)
        except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
            print(f"Rebuild failed ({exc}). Check docs/registry-source.zip, Stellar CLI and the Rust wasm32v1-none target.")
            return 2
        return compare(workspace / "target" / "wasm32v1-none" / "release", current=args.current, payment=args.payment, purchase=args.purchase, trial=args.trial)


def fingerprint(digest: object, size: object) -> tuple[str, int]:
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        raise ValueError("Expected a 64-digit SHA-256 digest")
    if type(size) is not int or size <= 0:
        raise ValueError("Expected a positive integer byte count")
    return digest.lower(), size


def compare(directory: Path, *, current: bool = False, payment: bool = False, purchase: bool = False, trial: bool = False) -> int:
    try:
        proof_path = PAYMENT_PROOF if current or payment or purchase or trial else ROOT / "deploy/registry-immune-onchain-proof.json"
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
        contracts = proof["contracts"]
        expected = {
            filename: {fingerprint(contracts[key]["wasm_sha256"], contracts[key]["wasm_bytes"]) for key in keys}
            for filename, keys in ARTIFACTS.items()
        }
        if current or purchase or trial:
            build = json.loads((CURRENT_PROOF if current else TRIAL_PROOF if trial else PURCHASE_PROOF).read_bytes())
            policy = build["policy"]
            expected["orbitguard_policy.wasm"] = {fingerprint(policy["wasm_sha256"], policy["wasm_bytes"])}
            if current:
                for name in ("smart_account", "immune_registry"):
                    contract = build[name]
                    expected[f"sorofence_{name}.wasm"] = {fingerprint(contract["wasm_sha256"], contract["wasm_bytes"])}
            if current or trial:
                zk = build["zk_budget"]
                expected["sorofence_zk_budget.wasm"] = {fingerprint(zk["wasm_sha256"], zk["wasm_bytes"])}
        elif not payment:
            vault = json.loads((ROOT / "deploy/testnet-evidence.json").read_text(encoding="utf-8"))["wasm"]
            expected["orbitguard_policy.wasm"].add(fingerprint(vault["hash"], vault["size"]))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Cannot read registry deployment records ({type(exc).__name__})")
        return 2

    matched = 0
    for filename, fingerprints in expected.items():
        if len(fingerprints) != 1:
            print(f"CONFLICT  {filename} has inconsistent deployment records")
            continue
        path = directory / filename
        try:
            data = path.read_bytes()
        except OSError as exc:
            print(f"UNREADABLE  {filename} ({type(exc).__name__})")
            continue
        actual = (hashlib.sha256(data).hexdigest(), len(data))
        equal = actual in fingerprints
        matched += int(equal)
        print(f"{'MATCH' if equal else 'DIFFERENT'}  {filename}  {actual[1]} bytes  {actual[0]}")
        if not equal:
            digest, size = next(iter(fingerprints))
            print(f"  recorded  {size} bytes  {digest}")
    label = "checkout" if current else "two-term MSM" if trial else "cost comparison" if purchase else "payment" if payment else "registry"
    print(f"{matched}/{len(expected)} local artifacts match recorded {label} bytes. No chain state was queried.")
    return int(matched != len(expected))


if __name__ == "__main__":
    raise SystemExit(main())
