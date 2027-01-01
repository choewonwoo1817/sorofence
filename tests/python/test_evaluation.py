"""Reproducibility test for scripts/evaluate-baselines.py (comparative A/B/C evaluation)."""

from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_evaluate_baselines_reproduces_headline_results(tmp_path):
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "evaluate-baselines.py"),
            "--out-dir",
            str(tmp_path),
            "--iterations",
            "150",
            "--repeats",
            "2",
        ],
        cwd=str(ROOT),
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert report["schema"] == "sorofence.comparative-evaluation.v1"
    assert report["command"] == "python3 scripts/evaluate-baselines.py"

    # Same adversarial suite for all three models: 10 attack classes, 12 benign tasks.
    assert len(report["attacks"]) == 10
    assert len(report["benign"]) == 12
    assert [a["class"] for a in report["attacks"]] == [
        "same_merchant_intent_swap",
        "double_spend_replay",
        "expired_capability",
        "cross_agent_hijack",
        "cap_overflow",
        "allowlist_bypass",
        "rpc_equivocation",
        "a2a_budget_inflation",
        "canary_trap_and_quarantine",
        "audit_log_censorship",
    ]

    summary = report["summary"]
    a = summary["A_static_cap_vault"]
    b = summary["B_offchain_check_only"]
    c = summary["C_sorofence_v5_onchain"]
    assert a["attacks_blocked"] == 1 and a["attack_block_rate"] == round(1 / 10, 4)
    assert b["attacks_blocked"] == 1 and b["offchain_wrapper_would_block"] == 6
    assert c["attacks_blocked"] == 10 and c["attack_block_rate"] == 1.0
    for model in (a, b, c):
        assert model["benign_total"] == 12
        assert model["benign_approved"] == 12 and model["false_positive_rate"] == 0.0

    # Per-class defence attribution for model C.
    c_reasons = {attack["class"]: attack["models"]["C_sorofence_v5_onchain"]["reason"] for attack in report["attacks"]}
    assert c_reasons["same_merchant_intent_swap"] == "IntentMismatch"
    assert c_reasons["double_spend_replay"] == "CapabilityReplayed"
    assert c_reasons["expired_capability"] == "CapabilityExpired"
    assert c_reasons["cross_agent_hijack"] == "CapabilityAgentMismatch"
    assert c_reasons["cap_overflow"] == "CapabilityAmountExceeds"
    assert c_reasons["allowlist_bypass"] == "CapabilityMerchantMismatch"
    assert c_reasons["rpc_equivocation"] == "mismatch"
    assert c_reasons["a2a_budget_inflation"] == "CapabilityAmountExceeds"
    assert c_reasons["canary_trap_and_quarantine"] == "AgentQuarantined"
    assert c_reasons["audit_log_censorship"] == "sequence_gap"

    # Measured latency + modeled storage (explicitly labeled).
    lat = report["latency"]["microseconds"]
    assert lat["A_static_cap_vault"]["median_us"] > 0
    assert lat["C_sorofence_v5_onchain"]["overhead_vs_A"] is not None
    storage = report["storage_model"]
    assert "NOT measured" in storage["disclaimer"]
    assert storage["per_model"]["C_sorofence_v5_onchain"]["extra_storage_per_authorization_bytes"] == 261
    assert storage["per_model"]["C_sorofence_v5_onchain"]["extra_storage_per_redemption_bytes"] == 112
    assert storage["per_model"]["A_static_cap_vault"]["extra_storage_per_authorization_bytes"] == 0

    # CSV: header + (10 attacks + 12 benign) × 3 models rows.
    with (tmp_path / "results.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == (10 + 12) * 3
    assert {row["model"] for row in rows} == {"A_static_cap_vault", "B_offchain_check_only", "C_sorofence_v5_onchain"}

    markdown = (tmp_path / "REPORT.md").read_text(encoding="utf-8")
    assert "| ATK-01 ·" in markdown and "| ATK-10 ·" in markdown
    assert "Estimated storage per payment" in markdown
    assert "261" in markdown and "112" in markdown


def test_committed_evaluation_matches_a_fresh_run_summary(tmp_path):
    committed = json.loads((ROOT / "evaluation" / "results.json").read_text(encoding="utf-8"))
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "evaluate-baselines.py"),
            "--out-dir",
            str(tmp_path),
            "--iterations",
            "20",
            "--repeats",
            "1",
        ],
        cwd=str(ROOT),
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    fresh = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert committed["summary"].keys() == fresh["summary"].keys()
    for model, expected in committed["summary"].items():
        actual = fresh["summary"][model]
        for key in (
            "attacks_total", "attacks_blocked", "attack_block_rate", "benign_total",
            "benign_approved", "benign_blocked", "false_positive_rate", "offchain_wrapper_would_block",
        ):
            assert expected[key] == actual[key], (model, key)
    assert [(a["class"], a["models"]["C_sorofence_v5_onchain"]["reason"]) for a in committed["attacks"]] == [
        (a["class"], a["models"]["C_sorofence_v5_onchain"]["reason"]) for a in fresh["attacks"]
    ]
