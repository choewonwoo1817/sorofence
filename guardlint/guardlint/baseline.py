"""Baseline (diff) support for GuardLint.

A baseline records the findings that already exist in a repository so CI can
block only on **new** regressions. Fingerprints deliberately exclude line
numbers: they hash the rule id, the normalised file path, the function name and
the normalised source snippet, so moving code around (or adding unrelated lines
above a finding) does not create a false "new" finding, while a new violation
or an edited line does.

Baseline file format (JSON)::

    {
      "schema": "guardlint-baseline.v1",
      "tool": "guardlint",
      "version": "1.0.0",
      "entries": [
        {"fingerprint": "…", "rule_id": "OG002", "file": "src/lib.rs",
         "function": "foo", "snippet": "let x = …"}
      ]
    }
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from . import __version__
from .models import Finding, ScanResult

BASELINE_SCHEMA = "guardlint-baseline.v1"


def normalize_file(file: str) -> str:
    """Portable path stored in / compared against a baseline (POSIX, no leading ./)."""
    text = str(file).replace("\\", "/")
    try:
        text = Path(text).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except (OSError, ValueError):
        while text.startswith("./"):
            text = text[2:]
    return text


def _normalize_snippet(snippet: str) -> str:
    return re.sub(r"\s+", " ", snippet).strip()


def fingerprint(finding: Finding) -> str:
    """Stable identifier of one finding independent of its line number."""
    parts = [
        finding.rule_id,
        normalize_file(finding.file),
        finding.function or "",
        _normalize_snippet(finding.snippet),
    ]
    if finding.fingerprint_key:
        parts.append(finding.fingerprint_key)
    payload = json.dumps(
        parts,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def build_baseline(result: ScanResult) -> dict[str, Any]:
    entries = []
    seen: set[str] = set()
    for finding in result.sorted_findings():
        key = fingerprint(finding)
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            {
                "fingerprint": key,
                "rule_id": finding.rule_id,
                "file": normalize_file(finding.file),
                "function": finding.function,
                "snippet": _normalize_snippet(finding.snippet)[:200],
            }
        )
    return {
        "schema": BASELINE_SCHEMA,
        "tool": "guardlint",
        "version": __version__,
        "entries": entries,
    }


def write_baseline(result: ScanResult, path: str | Path) -> int:
    """Write `result`'s findings to `path`; return the number of entries written."""
    payload = build_baseline(result)
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return len(payload["entries"])


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline fingerprints and validate the schema. Raises ValueError if malformed."""
    target = Path(path)
    if not target.exists():
        raise ValueError(f"baseline file does not exist: {path}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"baseline file is not valid JSON: {path} ({exc})") from exc
    if not isinstance(data, dict) or data.get("schema") != BASELINE_SCHEMA:
        raise ValueError(f"baseline file has an unsupported schema (expected {BASELINE_SCHEMA}): {path}")
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise ValueError(f"baseline file has no entries list: {path}")
    fingerprints: set[str] = set()
    for entry in entries:
        if (not isinstance(entry, dict) or not isinstance(entry.get("fingerprint"), str)
                or not re.fullmatch("[a-f0-9]{32}", entry["fingerprint"])):
            raise ValueError(f"baseline file has a malformed entry: {path}")
        fingerprints.add(entry["fingerprint"])
    return fingerprints


def apply_baseline(result: ScanResult, fingerprints: set[str], baseline_path: str | None = None) -> ScanResult:
    """Return a copy of `result` holding only findings not present in the baseline."""
    new_findings: list[Finding] = []
    suppressed = 0
    for finding in result.findings:
        if fingerprint(finding) in fingerprints:
            suppressed += 1
        else:
            new_findings.append(finding)
    return ScanResult(
        files=list(result.files),
        findings=new_findings,
        rule_count=result.rule_count,
        baselined_count=suppressed,
        baseline_path=baseline_path,
    )
