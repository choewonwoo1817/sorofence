"""Validate the submission's dependency sources before installing project packages.

Run with -I. Python 3.10 needs the pinned tomli package from console/requirements.txt.
"""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[1]
SHA256 = r"[0-9a-f]{64}"
CRATES = "registry+https://github.com/rust-lang/crates.io-index"


def require(ok: bool, context: str) -> None:
    if not ok:
        raise ValueError(context)


def check_python(path: Path) -> int:
    lines = path.read_text(encoding="utf-8").replace("\\\n", " ").splitlines()
    records = [line for line in lines if line and not line.startswith("#")]
    options = ["--require-hashes", "--only-binary=:all:"]
    if path.name in {"requirements.txt", "video-tools.txt"}:
        options.append("-r runtime.txt")
    require(records[:len(options)] == options, f"{path.name}: expected locked wheel options")
    packages = records[len(options):]
    require(bool(packages), f"{path.name}: empty lock")
    for index, line in enumerate(packages, 1):
        context = f"{path.name}: package record {index}"
        spec, *hashes = line.split("--hash=sha256:")
        # Allow version and platform markers used by the cross-platform locks.
        require(bool(re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9][A-Za-z0-9_.+]*(?: ; [A-Za-z0-9_. <>=!']+)?",
                                  spec.strip())), context)
        values = [value.strip() for value in hashes]
        require(bool(values) and all(re.fullmatch(SHA256, value) for value in values), context)
        require(len(set(values)) == len(values), f"{context}: duplicate digest")
    return len(packages)


def check_npm(directory: Path) -> int:
    manifest = json.loads((directory / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((directory / "package-lock.json").read_text(encoding="utf-8"))
    require(lock["lockfileVersion"] == 3, f"{directory.name}: expected lockfile v3")
    packages = lock["packages"]
    for field in ("name", "version", "engines", "dependencies", "devDependencies"):
        require(manifest.get(field) == packages[""].get(field), f"{directory.name}: {field} changed")
    for field in ("dependencies", "devDependencies"):
        for name, version in manifest.get(field, {}).items():
            require(packages["node_modules/" + name]["version"] == version, f"{name}: pin the direct version")
    for path, package in packages.items():
        if not path:
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        require(bool(re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+", name)), f"{path}: unexpected package name")
        version = package["version"]
        require(bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", version)), f"{name}: invalid version")
        filename = f"{name.split('/')[-1]}-{version}.tgz"
        url = f"https://registry.npmjs.org/{name}/-/{filename}"
        require(package.get("resolved") == url, f"{name}: expected {url}")
        require(bool(re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", package.get("integrity", ""))),
                f"{name}: missing SHA-512 integrity")
    return len(packages) - 1


def check_cargo(root: Path | zipfile.Path) -> int:
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    local = set()
    for member in workspace["members"]:
        package = tomllib.loads((root / member / "Cargo.toml").read_text(encoding="utf-8"))["package"]
        local.add((package["name"], package["version"]))
    lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
    count = 0
    for package in lock["package"]:
        key = package["name"], package["version"]
        if "source" not in package:
            require(key in local, f"Unexpected local crate {key}")
            local.remove(key)
        else:
            require(package["source"] == CRATES, f"{key}: expected crates.io")
            require(bool(re.fullmatch(SHA256, package.get("checksum", ""))), f"{key}: missing SHA-256")
            count += 1
    require(not local and count > 0, "Incomplete Cargo lock")
    return count


def check_snapshot(path: Path) -> int:
    """Read the historical workspace in place, independently of the current checkout."""
    with zipfile.ZipFile(path) as source:
        return check_cargo(zipfile.Path(source))


def main() -> None:
    locks = ("runtime.txt", "requirements.txt", "build-tools.txt", "video-tools.txt")
    python = sum(check_python(ROOT / "console" / name) for name in locks)
    npm = sum(check_npm(path) for path in (ROOT, ROOT / "console/ui", ROOT / "packages/sorofence-sdk"))
    current = check_cargo(ROOT)
    historical = check_snapshot(ROOT / "docs" / "registry-source.zip")
    print(f"Lock records checked: Python {python}, npm {npm}, crates.io {current}, registry snapshot {historical}")


if __name__ == "__main__":
    main()
