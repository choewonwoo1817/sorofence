"""Command-line interface for GuardLint."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .baseline import apply_baseline, load_baseline, write_baseline
from .models import ScanResult, Severity
from .report import format_json, format_markdown, format_rule, format_rules_table, format_sarif, format_text
from .rules import RULES, RULES_BY_ID
from .scanner import scan_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardlint",
        description="GuardLint — static security analyzer for Stellar Soroban smart contracts.",
    )
    parser.add_argument("--version", action="version", version=f"guardlint {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan Rust contract sources")
    scan.add_argument("paths", nargs="+", help="files or directories to scan")
    scan.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    scan.add_argument(
        "--min-severity",
        choices=[s.value for s in Severity],
        default="low",
        help="only report findings at or above this severity (default: low)",
    )
    scan.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default="high",
        help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    scan.add_argument(
        "--rules",
        default="",
        help="comma-separated rule IDs to run (default: all rules)",
    )
    scan.add_argument("--exit-zero", action="store_true", help="always exit 0 if scanning succeeded")
    scan.add_argument("--no-color", action="store_true", help="disable ANSI colors in text output")
    scan.add_argument(
        "--baseline",
        default=None,
        metavar="FILE",
        help="GuardLint baseline JSON; findings already in the baseline are ignored and only new regressions fail",
    )
    scan.add_argument(
        "--write-baseline",
        default=None,
        metavar="FILE",
        help="write all current findings to this baseline JSON file (exits 0 after writing)",
    )

    rules_cmd = sub.add_parser("rules", help="list all rules")
    rules_cmd.add_argument("--json", action="store_true", help="emit the rule catalog as JSON")

    explain = sub.add_parser("explain", help="explain one rule")
    explain.add_argument("rule_id")

    sub.add_parser("version", help="print version")
    return parser


def _selected_rules(spec: str) -> list:
    if not spec.strip():
        return list(RULES)
    selected = []
    seen: set[str] = set()
    for raw in spec.split(","):
        rule_id = raw.strip().upper()
        if not rule_id or rule_id in seen:
            continue
        rule = RULES_BY_ID.get(rule_id)
        if rule is None:
            raise ValueError(f"unknown rule id: {rule_id}")
        seen.add(rule_id)
        selected.append(rule)
    if not selected:
        raise ValueError(f"no valid rule ids in --rules={spec!r}")
    return selected


def main(argv: Sequence[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"guardlint {__version__}")
        return 0

    if args.command == "rules":
        if args.json:
            import json

            print(json.dumps([rule.to_dict() for rule in RULES], ensure_ascii=False, indent=2))
        else:
            print(format_rules_table(), end="")
        return 0

    if args.command == "explain":
        if RULES_BY_ID.get(args.rule_id.upper()) is None:
            print(f"Unknown rule: {args.rule_id}", file=sys.stderr)
            return 2
        print(format_rule(args.rule_id), end="")
        return 0

    if args.command == "scan":
        try:
            rules = _selected_rules(args.rules)
            for path in args.paths:
                from pathlib import Path

                if not Path(path).exists():
                    print(f"error: path does not exist: {path}", file=sys.stderr)
                    return 2
            result = scan_paths(args.paths, rules=rules)
        except (ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if args.write_baseline:
            try:
                written = write_baseline(result, args.write_baseline)
            except OSError as exc:
                print(f"error: could not write baseline: {exc}", file=sys.stderr)
                return 2
            print(f"guardlint: wrote baseline with {written} finding(s) to {args.write_baseline}", file=sys.stderr)
            return 0

        if args.baseline is not None:
            try:
                fingerprints = load_baseline(args.baseline)
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            result = apply_baseline(result, fingerprints, baseline_path=args.baseline)

        min_severity = Severity.parse(args.min_severity)
        gate = Severity.parse(args.fail_on)
        if not args.exit_zero and min_severity.rank > gate.rank:
            print("Including findings at the failure threshold.", file=sys.stderr)
            min_severity = gate
        displayed = result.filtered(min_severity)

        if args.format == "json":
            print(format_json(displayed), end="")
        elif args.format == "sarif":
            print(format_sarif(displayed), end="")
        elif args.format == "markdown":
            print(format_markdown(displayed), end="")
        else:
            use_color = sys.stdout.isatty() and not args.no_color
            print(format_text(displayed, color=use_color), end="")

        if args.exit_zero:
            return 0
        return _exit_code(result, Severity.parse(args.fail_on))

    return 2  # pragma: no cover - argparse enforces subcommands


def _exit_code(result: ScanResult, fail_on: Severity) -> int:
    for finding in result.findings:
        if finding.severity.rank >= fail_on.rank:
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
