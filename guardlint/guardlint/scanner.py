"""File discovery and rule execution for GuardLint."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from .callgraph import CrateIndex
from .models import Finding, ScanResult
from .parsing import ParsedFile, parse_rust
from .rules import RULES, RULES_BY_ID, Rule

SKIP_DIRS = {
    "target",
    ".git",
    "node_modules",
    ".cargo",
    "test_snapshots",
    "test",
    "tests",
    "fixtures",
    "__pycache__",
}
SKIP_FILE_SUFFIXES = ("_test.rs", ".test.rs")
SKIP_FILE_NAMES = {"test.rs", "tests.rs"}


def discover_rust_files(paths: Iterable[str | os.PathLike[str]]) -> list[Path]:
    """Expand files and directories into a sorted list of .rs files."""
    found: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            raise FileNotFoundError(f"path does not exist: {path}")
        if path.is_file():
            if path.suffix == ".rs":
                found.append(path)
            continue
        def on_error(error: OSError) -> None:
            raise error
        for root, dirs, files in os.walk(path, onerror=on_error):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            for name in sorted(files):
                if not name.endswith(".rs"):
                    continue
                if name in SKIP_FILE_NAMES or name.endswith(SKIP_FILE_SUFFIXES):
                    continue
                found.append(Path(root) / name)
    # Stable, de-duplicated order.
    return sorted(dict.fromkeys(found))


def scan_source(
    source: str,
    path: str = "<memory>",
    rules: list[Rule] | None = None,
    *,
    backend: str = "auto",
) -> list[Finding]:
    """Scan one Rust source string and return its findings (single-file analysis).

    ``backend`` selects the parser: ``"auto"`` (tree-sitter when installed),
    ``"tree-sitter"``, or ``"regex"``.
    """
    parsed = parse_rust(path, source, backend=backend)
    findings: list[Finding] = []
    for rule in rules if rules is not None else RULES:
        findings.extend(rule.detector(parsed))
    return findings


def scan_parsed(parsed_files: list[ParsedFile], rules: list[Rule] | None = None) -> list[Finding]:
    """Run every rule over already parsed files, attaching a crate-wide call index."""
    active_rules = rules if rules is not None else RULES
    index = CrateIndex(parsed_files)
    all_findings: list[Finding] = []
    for parsed in parsed_files:
        parsed.crate_index = index
    try:
        for parsed in parsed_files:
            for rule in active_rules:
                all_findings.extend(rule.detector(parsed))
    finally:
        for parsed in parsed_files:
            parsed.crate_index = None
    return all_findings


def scan_paths(paths: Iterable[str | os.PathLike[str]], rules: list[Rule] | None = None) -> ScanResult:
    """Scan every Rust file under `paths` (cross-file call graph within a crate)."""
    active_rules = rules if rules is not None else RULES
    files = discover_rust_files(paths)
    if not files:
        raise ValueError("no Rust source files found in the scan targets")
    parsed_files: list[ParsedFile] = []
    for file in files:
        source = file.read_text(encoding="utf-8")
        parsed_files.append(parse_rust(str(file), source))
    all_findings = scan_parsed(parsed_files, active_rules) if parsed_files else []
    return ScanResult(files=[p.path for p in parsed_files], findings=all_findings, rule_count=len(active_rules))


def contract_target(entry: Path, root: Path) -> Path:
    """Read a production module in the context of its own bundled crate."""
    parts = entry.relative_to(root).parts
    if len(parts) >= 4 and parts[0] == "contracts" and parts[2] == "src":
        src = root.joinpath(*parts[:3])
        if (src / "lib.rs").is_file() and entry.name not in SKIP_FILE_NAMES and not entry.name.endswith(SKIP_FILE_SUFFIXES):
            return src
    return entry


def scan_contract(entry: Path, root: Path) -> ScanResult:
    """Include sibling production modules for a bundled contract, with relative paths."""
    if not entry.is_file():
        raise FileNotFoundError(entry)
    target = contract_target(entry, root)
    parsed = []
    for file in discover_rust_files([target]):
        relative = file.resolve().relative_to(root.resolve()).as_posix()
        parsed.append(parse_rust(relative, file.read_text(encoding="utf-8")))
    if not parsed:
        raise ValueError("no Rust sources for contract")
    return ScanResult(files=[p.path for p in parsed], findings=scan_parsed(parsed), rule_count=len(RULES))


def explain_rules() -> list[dict]:
    return [rule.to_dict() for rule in RULES]


def get_rule(rule_id: str) -> Rule | None:
    return RULES_BY_ID.get(rule_id.upper())


def parsed_file(source: str, path: str = "<memory>", *, backend: str = "auto") -> ParsedFile:
    """Exposed for tests and tooling that needs the parsed view."""
    return parse_rust(path, source, backend=backend)
