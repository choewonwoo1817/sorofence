"""Output formatters for GuardLint: human text, JSON and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from . import __version__
from .models import SARIF_LEVEL, ScanResult, Severity
from .rules import RULES, RULES_BY_ID

TOOL_INFO = {
    "name": "GuardLint",
    "version": __version__,
    "informationUri": "https://github.com/choewonwoo1817/sorofence/tree/main/guardlint",
}

_ANSI = {
    Severity.CRITICAL: "\033[1;35m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
_RESET = "\033[0m"
_DIM = "\033[2m"
_BOLD = "\033[1m"


def _color(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_RESET}" if enabled else text


def format_text(result: ScanResult, *, color: bool = False) -> str:
    lines: list[str] = []
    summary = result.summary()
    score = result.risk_score()
    grade = result.grade()
    lines.append(f"guardlint {__version__}")
    lines.append(
        f"Scanned {len(result.files)} file(s) with {result.rule_count} rule(s): "
        f"{summary['critical']} critical, {summary['high']} high, {summary['medium']} medium, "
        f"{summary['low']} low"
    )
    grade_color = {
        "A": "\033[1;32m",
        "B": "\033[32m",
        "C": "\033[33m",
        "D": "\033[31m",
        "F": "\033[1;31m",
    }.get(grade, "\033[1m")
    lines.append(f"Risk score: {_color(f'{score}/100 (grade {grade})', grade_color, color)}")
    if result.baseline_path is not None or result.baselined_count:
        lines.append(
            f"Baseline: {result.baseline_path or 'baseline'} suppressed {result.baselined_count} existing finding(s); "
            f"showing {len(result.findings)} new finding(s)."
        )
    lines.append("")

    findings = result.sorted_findings()
    if not findings:
        lines.append(_color("No findings.", "\033[1;32m", color))
        return "\n".join(lines) + "\n"

    for finding in findings:
        sev = finding.severity.value
        location = f"{finding.file}:{finding.line}:{finding.column}"
        lines.append(
            _color(f"{location}: {sev} {finding.rule_id}", _BOLD, color) + f"  {finding.title}"
        )
        if finding.function:
            lines.append(f"  fn: {finding.function}")
        if finding.snippet:
            lines.append(f"  {_color('>', _DIM, color)} {finding.snippet}")
        lines.append(f"  {finding.message}")
        if finding.remediation:
            lines.append(f"  {_color('fix:', _BOLD, color)} {finding.remediation}")
        if finding.reference:
            lines.append(f"  {_color('ref:', _DIM, color)} {finding.reference}")
        lines.append("")

    lines.append(f"{len(findings)} finding(s). Rule catalog: `guardlint rules` or `guardlint explain OG0xx`.")
    return "\n".join(lines) + "\n"


def format_json(result: ScanResult) -> str:
    payload: dict[str, Any] = {
        "tool": TOOL_INFO,
        "files": result.files,
        "rule_count": result.rule_count,
        "summary": result.summary(),
        "risk": {"score": result.risk_score(), "grade": result.grade()},
        "findings": [finding.to_dict() for finding in result.sorted_findings()],
    }
    if result.baseline_path is not None or result.baselined_count:
        payload["baseline"] = {
            "path": result.baseline_path,
            "suppressed": result.baselined_count,
            "new": len(result.findings),
        }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def _md_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip() or "—"


def format_markdown(result: ScanResult, *, max_findings: int = 200) -> str:
    """Dry GitHub-flavoured Markdown report for PR comments and Step Summaries."""
    summary = result.summary()
    findings = result.sorted_findings()
    lines: list[str] = ["## GuardLint scan", ""]
    lines.append("| Metric | Value |")
    lines.append("| --- | ---: |")
    lines.append(f"| Files scanned | {len(result.files)} |")
    lines.append(f"| Rules evaluated | {result.rule_count} |")
    lines.append(f"| Critical | {summary['critical']} |")
    lines.append(f"| High | {summary['high']} |")
    lines.append(f"| Medium | {summary['medium']} |")
    lines.append(f"| Low | {summary['low']} |")
    lines.append(f"| Risk score | {result.risk_score()}/100 (grade {result.grade()}) |")
    if result.baseline_path is not None or result.baselined_count:
        label = f"`{_md_cell(result.baseline_path)}`" if result.baseline_path else "baseline"
        lines.append(f"| Baseline | {label} — {result.baselined_count} existing finding(s) suppressed |")
        lines.append(f"| New findings | {len(findings)} |")
    lines.append("")

    if not findings:
        lines.append("**No new findings.**" if result.baselined_count else "**No findings.**")
        return "\n".join(lines) + "\n"

    lines.append(f"### Findings ({len(findings)})")
    lines.append("")
    lines.append("| Severity | Rule | Location | Function | Finding | Fix |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for finding in findings[:max_findings]:
        location = f"`{_md_cell(finding.file)}:{finding.line}`"
        function = f"`{_md_cell(finding.function)}`" if finding.function else "—"
        title = f"**{_md_cell(finding.title)}** — {_md_cell(finding.message)}"
        lines.append(
            f"| {finding.severity.value} | {finding.rule_id} | {location} | {function} | {title} | "
            f"{_md_cell(finding.remediation)} |"
        )
    if len(findings) > max_findings:
        lines.append("")
        lines.append(f"_{len(findings) - max_findings} more finding(s) omitted (see the SARIF artifact)._")
    lines.append("")
    lines.append("Rule catalog: `guardlint rules`, `guardlint explain OG0xx`.")
    return "\n".join(lines) + "\n"


def format_sarif(result: ScanResult) -> str:
    rules_meta = []
    for rule in RULES:
        rules_meta.append(
            {
                "id": rule.id,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": f"{rule.description}\n\nRemediation: {rule.remediation}", "markdown": f"{rule.description}\n\n**Fix:** {rule.remediation}"},
                "helpUri": rule.reference,
                "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
                "properties": {"severity": rule.severity.value, "tags": ["security", "soroban", "stellar"]},
            }
        )

    rule_index_by_id = {r.id: idx for idx, r in enumerate(RULES)}
    results = []
    for finding in result.sorted_findings():
        uri = str(finding.file).replace("\\", "/")
        while uri.startswith("./"):
            uri = uri[2:]
        entry: dict[str, object] = {
            "ruleId": finding.rule_id,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": f"{finding.message} {finding.remediation}".strip()},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": quote(uri, safe="/:")},
                        "region": {
                            "startLine": max(1, finding.line),
                            "startColumn": max(1, finding.column),
                            "snippet": {"text": finding.snippet},
                        },
                    }
                }
            ],
            "properties": {"severity": finding.severity.value, "function": finding.function},
        }
        if finding.rule_id in rule_index_by_id:
            entry["ruleIndex"] = rule_index_by_id[finding.rule_id]
        results.append(entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_INFO["name"],
                        "version": TOOL_INFO["version"],
                        "informationUri": TOOL_INFO["informationUri"],
                        "rules": rules_meta,
                    }
                },
                "results": results,
                "properties": {
                    "summary": result.summary(),
                    "risk": {"score": result.risk_score(), "grade": result.grade()},
                },
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2) + "\n"


def format_rule(rule_id: str) -> str:
    rule = RULES_BY_ID.get(rule_id.upper())
    if rule is None:
        return f"Unknown rule: {rule_id}"
    lines = [
        f"{rule.id}  [{rule.severity.value.upper()}]  {rule.title}",
        "",
        f"  {rule.description}",
        f"  Fix: {rule.remediation}",
        f"  Ref: {rule.reference}",
    ]
    return "\n".join(lines) + "\n"


def format_rules_table() -> str:
    lines = [f"{'ID':<6} {'Severity':<9} Title", "-" * 78]
    for rule in RULES:
        lines.append(f"{rule.id:<6} {rule.severity.value:<9} {rule.title}")
    lines.append("")
    lines.append("Run `guardlint explain <ID>` for details and remediation.")
    return "\n".join(lines) + "\n"
