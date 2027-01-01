"""Data model for GuardLint findings, rules and scan results."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - annotation-only import
    from .parsing import ParsedFile


class Severity(str, Enum):
    """Finding severity, ordered from least to most severe."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError as exc:  # pragma: no cover - argparse validates
            raise ValueError(f"unknown severity: {value!r}") from exc


_SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}

# Risk score weights per finding, capped at 100.
SEVERITY_WEIGHT = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
}

# SARIF result level mapping.
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


@dataclass(frozen=True)
class Finding:
    """One rule violation at a specific source location."""

    rule_id: str
    severity: Severity
    title: str
    message: str
    file: str
    line: int
    column: int = 1
    snippet: str = ""
    remediation: str = ""
    reference: str = ""
    function: str | None = None
    fingerprint_key: str = field(default="", repr=False)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("fingerprint_key", None)
        data["severity"] = self.severity.value
        return data


@dataclass(frozen=True)
class Rule:
    """Static rule definition. A rule may emit zero or more findings per file."""

    id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    reference: str
    detector: Callable[[ParsedFile], list[Finding]] = field(repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "remediation": self.remediation,
            "reference": self.reference,
        }


@dataclass
class ScanResult:
    """Aggregated result of scanning one or more paths."""

    files: list[str]
    findings: list[Finding]
    rule_count: int
    # Baseline (diff) mode metadata: findings suppressed by the baseline do not
    # appear in `findings`, so risk/exit code reflect only new regressions.
    baselined_count: int = 0
    baseline_path: str | None = None

    def summary(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def risk_score(self) -> int:
        return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in self.findings))

    def grade(self) -> str:
        score = self.risk_score()
        if score == 0:
            return "A"
        if score <= 15:
            return "B"
        if score <= 35:
            return "C"
        if score <= 60:
            return "D"
        return "F"

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def filtered(self, minimum: Severity) -> ScanResult:
        return ScanResult(
            files=list(self.files),
            findings=[f for f in self.findings if f.severity.rank >= minimum.rank],
            rule_count=self.rule_count,
            baselined_count=self.baselined_count,
            baseline_path=self.baseline_path,
        )

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (f.file, f.line, -f.severity.rank, f.rule_id),
        )
