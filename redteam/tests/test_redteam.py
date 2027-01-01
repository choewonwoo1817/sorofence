"""Red-team harness tests: deterministic results, honest outcomes, report files."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from redteam.harness import RESULTS_DIR, SCENARIOS, report_markdown, run_all, write_results

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_IDS = [f"RT-{i:02d}" for i in range(1, 29)]


def test_harness_runs_all_scenarios_with_honest_summary():
    report = run_all(generated_at="2026-12-23T00:00:00Z")
    assert report["schema"] == "sorofence.redteam.v1"
    assert [s["id"] for s in report["scenarios"]] == EXPECTED_IDS
    assert len(SCENARIOS) == 28
    summary = report["summary"]
    assert summary["total"] == 28
    assert summary["blocked"] + summary["partial"] + summary["bypassed"] + summary["record_verified"] == 28
    assert summary["record_verified"] == 1
    assert summary["bypassed"] == 0
    assert summary["partial"] == 0
    assert summary["blocked"] == 27
    assert summary["regression"] is False
    assert summary["block_rate"] == 1.0
    for scenario in report["scenarios"]:
        assert scenario["blocked"] is (scenario["outcome"] == "blocked")
        assert scenario["attack"] and scenario["defense_layer"] and scenario["expected"]
        assert scenario["payload"] and scenario["evidence"]


def test_each_attack_is_answered_by_the_expected_defence():
    report = {s["id"]: s for s in run_all()["scenarios"]}
    assert "AmountExceedsPerTx" in report["RT-01"]["observed"]
    assert "requirement_mismatch" in report["RT-02"]["observed"] and "merchant_mismatch" in report["RT-02"]["observed"]
    assert "2/5 approved" in report["RT-03"]["observed"] and "8.0 XLM" in report["RT-03"]["observed"]
    assert "MerchantNotAllowed" in report["RT-04"]["observed"] and "invalid_lookup_key" in report["RT-04"]["observed"]
    assert "nonce_already_used" in report["RT-05"]["observed"] and "tx_already_redeemed" in report["RT-05"]["observed"]
    assert "amount_mismatch" in report["RT-06"]["observed"] and "requirement_mismatch" in report["RT-06"]["observed"]
    assert "nonce_expired" in report["RT-07"]["observed"] and "PolicyExpired" in report["RT-07"]["observed"]
    assert "tx_time_mismatch" in report["RT-07"]["observed"]
    assert report["RT-08"]["outcome"] == "blocked"
    probes = {p["probe"]: p for p in report["RT-08"]["evidence"]["probes"]}
    assert probes["baseline-vulnerable-vault"]["detected"] is True
    assert probes["comment-claims-require-auth"]["detected"] is True
    assert probes["try_invoke_contract-alias"]["detected"] is True
    assert probes["helper-indirected-mutation"]["detected"] is True
    assert probes["helper-two-hop-mutation"]["detected"] is True
    assert probes["split-secret-literal"]["detected"] is True
    assert probes["split-secret-concat-macro"]["detected"] is True
    assert probes["split-secret-engine-push-str"]["detected"] is True
    assert probes["split-secret-format-macro"]["detected"] is True
    # Authorized code through a module-path helper is no longer a false positive.
    assert probes["module-path-auth-helper"]["kind"] == "clean"
    assert probes["module-path-auth-helper"]["detected"] is False
    assert "nonce_resource_mismatch" in report["RT-09"]["observed"]
    assert "agent_mismatch" in report["RT-10"]["observed"] and "invalid_payment_payload" in report["RT-10"]["observed"]
    assert "14 approved (9.8 XLM)" in report["RT-11"]["observed"] and "26 denied" in report["RT-11"]["observed"]
    # capability / nullifier / intent-binding scenarios
    assert "IntentMismatch" in report["RT-12"]["observed"]
    assert "resource: market-intel→threat-feed" in report["RT-12"]["observed"]
    assert report["RT-12"]["evidence"]["intent_diff"]["matches"] is False
    assert "CapabilityReplayed" in report["RT-13"]["observed"] and "moved 1.5 XLM once" in report["RT-13"]["observed"]
    assert "CapabilityExpired" in report["RT-14"]["observed"] and "ledger 6385235 > expiry 6385234" in report["RT-14"]["observed"]
    assert "CapabilityAgentMismatch" in report["RT-15"]["observed"] and "CapabilityMerchantMismatch" in report["RT-15"]["observed"]
    assert "CapabilityAmountExceeds" in report["RT-16"]["observed"] and "exact 1.5 XLM → approved once" in report["RT-16"]["observed"]
    # A2A delegation conservation, cascading revocation & autonomous circuit breaker
    assert "DelegationExceedsParent" in report["RT-17"]["observed"] and "CapabilityAmountExceeds" in report["RT-17"]["observed"]
    assert "OG018=True" in report["RT-18"]["observed"] and "SelfDelegationNotAllowed" in report["RT-18"]["observed"]
    assert "CapabilityParentRevoked" in report["RT-19"]["observed"]
    assert "AgentAutoQuarantined" in report["RT-20"]["observed"] and "AgentQuarantined" in report["RT-20"]["observed"]
    # canary trap, O(1) cryptographic audit hash-chain & smart-account OG019
    assert "CanaryTriggered" in report["RT-21"]["observed"] and "AgentQuarantined" in report["RT-21"]["observed"]
    assert "sequence_gap" in report["RT-22"]["observed"] and "hash_mismatch" in report["RT-22"]["observed"]
    assert "OG019=True" in report["RT-23"]["observed"] and "GuardianNotAuthorized" in report["RT-23"]["observed"]


def test_markdown_matrix_lists_every_scenario_and_evidence():
    report = run_all(generated_at="2026-12-23T00:00:00Z")
    markdown = report_markdown(report)
    assert markdown.startswith("# SoroFence red-team results")
    for scenario_id in EXPECTED_IDS:
        assert f"| {scenario_id} |" in markdown
    assert "27/27 offline checks blocked · recorded checks: 1" in markdown
    assert "0 partial" in markdown
    assert "## Payloads and evidence" in markdown
    for row in report["scenarios"]:
        if row["id"] in {"RT-26", "RT-28"}:
            assert f"[{row['id']} contract records](latest.json)" in markdown
        else:
            assert json.dumps(row["payload"], ensure_ascii=False, indent=2) in markdown
    assert any(row["residual_limits"] for row in report["scenarios"])
    assert "helper-indirected-mutation" in markdown and "split-secret-literal" in markdown


def test_write_results_writes_parseable_json_and_markdown(tmp_path):
    report = run_all(generated_at="2026-12-23T00:00:00Z")
    json_path, md_path = write_results(report, tmp_path)
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded["scenarios"] == json.loads(json.dumps(report["scenarios"]))
    assert loaded["summary"] == report["summary"]
    assert loaded["generated_at"] == "2026-12-23T00:00:00Z"
    assert md_path.read_text(encoding="utf-8") == report_markdown(report)


def test_committed_results_match_a_fresh_run():
    committed = json.loads((RESULTS_DIR / "latest.json").read_text(encoding="utf-8"))
    fresh = run_all()
    assert committed["summary"] == fresh["summary"]
    assert [(s["attack"], s["defense_layer"]) for s in committed["scenarios"]] == [
        (s["attack"], s["defense_layer"]) for s in fresh["scenarios"]
    ]
    assert [(s["id"], s["outcome"], s["observed"]) for s in committed["scenarios"]] == [
        (s["id"], s["outcome"], s["observed"]) for s in fresh["scenarios"]
    ]
    markdown = (RESULTS_DIR / "latest.md").read_text(encoding="utf-8")
    for scenario_id in EXPECTED_IDS:
        assert f"### {scenario_id}" in markdown
    assert "27/27 offline checks blocked · recorded checks: 1" in markdown
    assert "tx_time_mismatch" in markdown


def test_cli_check_exits_zero_and_does_not_write_when_disabled(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "redteam", "--no-write", "--check", "--markdown"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "# SoroFence red-team results" in result.stdout
    assert "wrote" not in result.stderr
