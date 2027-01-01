import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]


def module(name):
    spec = importlib.util.spec_from_file_location("review_" + name.replace("-", "_"), ROOT / "scripts" / (name + ".py"))
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def test_no_clone_rejects_missing_repositories_without_git(monkeypatch):
    benchmark = module("guardlint-corpus-benchmark")
    monkeypatch.setattr(benchmark, "_clone", lambda *a: pytest.fail("must not clone"))
    with pytest.raises(SystemExit) as exc:
        benchmark.main(["--no-clone"])
    assert exc.value.code == 2


def test_benchmark_cleans_up_when_clone_fails(monkeypatch, tmp_path):
    benchmark = module("guardlint-corpus-benchmark")
    clone_dir = tmp_path / "clone"
    clone_dir.mkdir()
    monkeypatch.setattr(benchmark.tempfile, "mkdtemp", lambda **k: str(clone_dir))
    def fail(*args):
        raise RuntimeError("clone unavailable")
    monkeypatch.setattr(benchmark, "_clone", fail)
    with pytest.raises(RuntimeError):
        benchmark.main([])
    assert not clone_dir.exists()


def test_demo_reports_failed_defense(monkeypatch):
    demo = module("demo-real-llm-attack")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert demo.run_demo()["ok"]
    original = demo.InMemoryCapabilityLedger.spend_with_capability
    def incorrectly_approve(self, **kwargs):
        original(self, **kwargs)
        return SimpleNamespace(approved=True, reason="None")
    monkeypatch.setattr(demo.InMemoryCapabilityLedger, "spend_with_capability", incorrectly_approve)
    assert demo.run_demo()["ok"] is False

def test_static_baseline_keeps_daily_spend_per_agent():
    evaluation = module("evaluate-baselines")
    vault = evaluation.StaticVaultModel()
    for agent in (evaluation.AGENT_RESEARCH, evaluation.AGENT_OUTREACH):
        for _ in range(2):
            assert vault.spend(agent=agent, merchant=evaluation.MERCHANT_DATA_API,
                               amount=5 * evaluation.ROOT_XLM)[0]
        assert not vault.spend(agent=agent, merchant=evaluation.MERCHANT_DATA_API, amount=1)[0]


@pytest.mark.parametrize("iterations,repeats", [(0, 1), (1, 0), (-1, 2)])
def test_evaluation_rejects_empty_timing_samples(iterations, repeats):
    with pytest.raises(ValueError):
        module("evaluate-baselines").run_evaluation(iterations=iterations, repeats=repeats)


def test_live_receipt_requires_successful_final_event():
    from redteam.live_testnet import _spend_result_fields
    simulated = {"approved": True, "reason": "None"}
    failed = {"ok": False, "status": "FAILED", "sim_return": simulated, "events": []}
    assert _spend_result_fields(failed)["approved"] is False
    denied = {"ok": True, "status": "SUCCESS", "sim_return": simulated,
              "events": [{"name": "SpendDenied", "data": {"reason": "AmountExceedsDailyLimit"}}]}
    assert _spend_result_fields(denied)["reason"] == "AmountExceedsDailyLimit"
    assert _spend_result_fields(denied)["approved"] is False


def test_failed_rehearsal_is_not_written_as_verified(tmp_path):
    import json

    from redteam.live_testnet import write_outputs
    report = json.loads((ROOT / "redteam/results/testnet_live.json").read_text(encoding="utf8"))
    report["scenarios"][0]["blocked"] = False
    _, _, path = write_outputs(report, results_dir=tmp_path, rehearsal_path=tmp_path / "rehearsal.json")
    assert json.loads(path.read_text(encoding="utf8"))["status"] == "FAILED"


def test_fixture_policy_mutation_does_not_leak_to_next_scenario():
    from redteam.fixtures import RedteamRpc
    a, b = RedteamRpc(), RedteamRpc()
    a.policy["allowed_merchants"].clear()
    assert b.policy["allowed_merchants"]


def test_partial_result_fails_regression_gate(monkeypatch):
    from redteam import harness
    monkeypatch.setattr(harness, "SCENARIOS", [lambda: {"outcome": "partial"}])
    assert harness.run_all()["summary"]["regression"]
    monkeypatch.setattr(harness, "SCENARIOS", [lambda: {"outcome": "invalid"}])
    with pytest.raises(ValueError):
        harness.run_all()
