#!/usr/bin/env python3
"""Benchmark GuardLint on real open-source Soroban contracts.

Two upstream repositories are shallow-cloned into a temporary directory (never
copied into this repository) and scanned with the same ``scan_paths`` entry
point the CLI and CI use:

  * ``stellar/soroban-examples``          — official Stellar examples (Apache-2.0)
  * ``OpenZeppelin/stellar-contracts``     — production-oriented contract library (MIT)

Results are written as JSON (default ``redteam/results/corpus_bench.json``).

Usage:
    python3 scripts/guardlint-corpus-benchmark.py
    python3 scripts/guardlint-corpus-benchmark.py --repo /path/to/soroban-examples \
        --oz-repo /path/to/stellar-contracts --no-clone
"""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
GUARDLINT_ROOT = ROOT / "guardlint"
if str(GUARDLINT_ROOT) not in sys.path:
    sys.path.insert(0, str(GUARDLINT_ROOT))

from guardlint import __version__ as GUARDLINT_VERSION  # noqa: E402
from guardlint.ast_backend import available as ast_available  # noqa: E402
from guardlint.models import ScanResult  # noqa: E402
from guardlint.rules import RULES  # noqa: E402
from guardlint.scanner import scan_paths  # noqa: E402

UPSTREAM_REPO = "https://github.com/stellar/soroban-examples.git"
OZ_REPO = "https://github.com/OpenZeppelin/stellar-contracts.git"
DEFAULT_OUT = ROOT / "redteam" / "results" / "corpus_bench.json"

# (contract path, short description) — 14 official examples + 7 OpenZeppelin modules = 21 contracts.
EXAMPLES_CORPUS: tuple[tuple[str, str], ...] = (
    ("hello_world", "Hello world (minimal contract)"),
    ("increment", "Increment counter (instance storage)"),
    ("token", "SEP-41 token example (7 files)"),
    ("atomic_swap", "Atomic swap"),
    ("timelock", "Timelock"),
    ("single_offer", "Single offer marketplace"),
    ("liquidity_pool", "Liquidity pool (AMM math)"),
    ("upgradeable_contract/new_contract", "Upgradeable contract"),
    ("auth", "Address auth example"),
    ("cross_contract", "Cross-contract calls (2 crates)"),
    ("deep_contract_auth", "Deep contract auth"),
    ("increment_with_pause", "Increment with pause hook (3 files)"),
    ("merkle_distribution", "Merkle distribution claim"),
    ("mint-lock", "Mint lock / limited minter"),
)
OZ_CORPUS: tuple[tuple[str, str], ...] = (
    ("packages/tokens/src/fungible", "OpenZeppelin fungible token + extensions (23 files)"),
    ("packages/tokens/src/vault", "OpenZeppelin token vault"),
    ("packages/finance/src/vesting", "OpenZeppelin vesting wallet"),
    ("packages/access/src/access_control", "OpenZeppelin access control"),
    ("packages/governance/src/timelock", "OpenZeppelin governance timelock"),
    ("packages/governance/src/governor", "OpenZeppelin governor (8 files)"),
    ("packages/accounts/src/smart_account", "OpenZeppelin smart account (2 files)"),
)
RUNS = 5


def _git(args: list[str], cwd: Path | None = None) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _license_name(repo_dir: Path) -> str:
    candidates = [repo_dir / "LICENSE", repo_dir / "LICENSE.md", repo_dir / "LICENSE.txt"]
    for path in candidates:
        if path.exists():
            text = path.read_text(encoding="utf-8", errors="replace")
            if "Apache License" in text:
                return "Apache-2.0"
            if "MIT License" in text or "Permission is hereby granted, free of charge" in text:
                return "MIT"
    return "see upstream LICENSE"


def _scan_once(path: Path) -> tuple[ScanResult, float]:
    start = time.perf_counter()
    result = scan_paths([path])
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return result, elapsed_ms


def _clone(url: str, destination: Path) -> None:
    print(f"cloning {url} into {destination} …", file=sys.stderr)
    _git(["clone", "--depth", "1", url, str(destination)])


def benchmark_corpus(
    *,
    repo_name: str,
    upstream: str,
    repo_dir: Path,
    corpus: tuple[tuple[str, str], ...],
) -> tuple[dict[str, Any], dict[str, Any]]:
    commit = _git(["rev-parse", "HEAD"], cwd=repo_dir)
    commit_date = _git(["show", "-s", "--format=%cI", "HEAD"], cwd=repo_dir)
    contracts: list[dict[str, Any]] = []
    totals = {"files": 0, "lines": 0, "findings": 0, "time_ms": 0.0}
    by_rule: dict[str, int] = {}
    by_severity: dict[str, int] = {}

    for relative, description in corpus:
        path = repo_dir / relative
        if not path.exists():
            raise SystemExit(f"missing corpus contract: {path}")
        timings: list[float] = []
        result: ScanResult | None = None
        for _ in range(RUNS):
            result, elapsed_ms = _scan_once(path)
            timings.append(elapsed_ms)
        assert result is not None
        lines = 0
        for file_name in result.files:
            lines += len(Path(file_name).read_text(encoding="utf-8", errors="replace").splitlines())
        files_rel = [str(Path(f).relative_to(repo_dir)) for f in result.files]
        rule_counts: dict[str, int] = {}
        for finding in result.findings:
            rule_counts[finding.rule_id] = rule_counts.get(finding.rule_id, 0) + 1
            by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
            by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
        median_ms = statistics.median(timings)
        contracts.append(
            {
                "repo": repo_name,
                "id": f"{repo_name}:{relative}",
                "path": relative,
                "description": description,
                "files": len(result.files),
                "file_list": files_rel,
                "lines": lines,
                "findings": len(result.findings),
                "findings_by_rule": dict(sorted(rule_counts.items())),
                "risk_score": result.risk_score(),
                "grade": result.grade(),
                "time_ms_median": round(median_ms, 3),
                "time_ms_runs": [round(t, 3) for t in timings],
                "lines_per_second_median": round(lines / (median_ms / 1000.0), 1) if median_ms > 0 else None,
            }
        )
        totals["files"] += len(result.files)
        totals["lines"] += lines
        totals["findings"] += len(result.findings)
        totals["time_ms"] += median_ms
        print(
            f"  {repo_name + ':' + relative:58} files={len(result.files):2} lines={lines:5} "
            f"findings={len(result.findings):2} grade={result.grade()} median={median_ms:.2f}ms",
            file=sys.stderr,
        )

    meta = {
        "name": repo_name,
        "repository": upstream,
        "commit": commit,
        "commit_date": commit_date,
        "license": _license_name(repo_dir),
    }
    summary = {
        "contracts": len(contracts),
        "files": totals["files"],
        "lines": totals["lines"],
        "findings": totals["findings"],
        "time_ms_median_sum": round(totals["time_ms"], 3),
        "lines_per_second": round(totals["lines"] / (totals["time_ms"] / 1000.0), 1) if totals["time_ms"] > 0 else None,
        "findings_by_rule": dict(sorted(by_rule.items())),
        "findings_by_severity": dict(sorted(by_severity.items())),
    }
    return meta, {"summary": summary, "contracts": contracts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", help="existing soroban-examples checkout (skips cloning)")
    parser.add_argument("--oz-repo", help="existing OpenZeppelin/stellar-contracts checkout")
    parser.add_argument("--no-clone", action="store_true", help="use --repo/--oz-repo as-is and do not delete them")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="output JSON path")
    args = parser.parse_args(argv)

    if args.no_clone and (not args.repo or not args.oz_repo):
        parser.error("--no-clone requires both --repo and --oz-repo")
    cleanup: Path | None = None
    try:
        if args.repo and args.oz_repo:
            examples_dir = Path(args.repo).resolve()
            oz_dir = Path(args.oz_repo).resolve()
        else:
            cleanup = Path(tempfile.mkdtemp(prefix="guardlint-corpus-bench-"))
            examples_dir = Path(args.repo).resolve() if args.repo else cleanup / "soroban-examples"
            oz_dir = Path(args.oz_repo).resolve() if args.oz_repo else cleanup / "stellar-contracts"
            if not args.repo:
                _clone(UPSTREAM_REPO, examples_dir)
            if not args.oz_repo:
                _clone(OZ_REPO, oz_dir)

        examples_meta, examples_data = benchmark_corpus(
            repo_name="soroban-examples",
            upstream=UPSTREAM_REPO,
            repo_dir=examples_dir,
            corpus=EXAMPLES_CORPUS,
        )
        oz_meta, oz_data = benchmark_corpus(
            repo_name="openzeppelin-stellar-contracts",
            upstream=OZ_REPO,
            repo_dir=oz_dir,
            corpus=OZ_CORPUS,
        )

        contracts = examples_data["contracts"] + oz_data["contracts"]

        def _merge_summary(parts: list[dict[str, Any]]) -> dict[str, Any]:
            merged_rule: dict[str, int] = {}
            merged_sev: dict[str, int] = {}
            for part in parts:
                for rule_id, count in part["findings_by_rule"].items():
                    merged_rule[rule_id] = merged_rule.get(rule_id, 0) + count
                for severity, count in part["findings_by_severity"].items():
                    merged_sev[severity] = merged_sev.get(severity, 0) + count
            files = sum(p["files"] for p in parts)
            lines = sum(p["lines"] for p in parts)
            findings = sum(p["findings"] for p in parts)
            time_ms = sum(p["time_ms_median_sum"] for p in parts)
            return {
                "contracts": sum(p["contracts"] for p in parts),
                "files": files,
                "lines": lines,
                "findings": findings,
                "time_ms_median_sum": round(time_ms, 3),
                "lines_per_second": round(lines / (time_ms / 1000.0), 1) if time_ms > 0 else None,
                "findings_by_rule": dict(sorted(merged_rule.items())),
                "findings_by_severity": dict(sorted(merged_sev.items())),
            }

        combined = _merge_summary([examples_data["summary"], oz_data["summary"]])
        combined["clear_false_positives"] = None
        combined["false_positive_note"] = (
            "This run has not been manually triaged. Findings are rule matches, "
            "not confirmed vulnerabilities. Historical analysis in guardlint/BENCHMARK.md "
            "applies only to its recorded revisions."
        )

        report = {
            "schema": "sorofence.guardlint-corpus-bench.v2",
            "tool": {"name": "GuardLint", "version": GUARDLINT_VERSION, "rules": len(RULES)},
            "corpora": [examples_meta, oz_meta],
            "note": "Cloned to a temporary directory and scanned there; no upstream source is copied into this repository.",
            "method": {
                "entry_point": "guardlint.scanner.scan_paths (same as guardlint scan)",
                "parser_backend": "tree-sitter" if ast_available() else "regex",
                "rules": [rule.id for rule in RULES],
                "runs_per_contract": RUNS,
                "timing": "wall-clock around scan_paths (read + parse + all rules), median of runs; single Python process",
            },
            "summary": combined,
            "summary_by_repo": {
                "soroban-examples": examples_data["summary"],
                "openzeppelin-stellar-contracts": oz_data["summary"],
            },
            "contracts": contracts,
        }

        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {out_path}", file=sys.stderr)
        print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
        return 0
    finally:
        if cleanup is not None and not args.no_clone:
            shutil.rmtree(cleanup, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
