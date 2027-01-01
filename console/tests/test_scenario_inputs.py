"""Compare the local scenario and recorded-policy preflight paths."""

import pytest

from console.app import TestnetRuntime as Snapshot
from console.demo import ScenarioState, initial_state, load_scenario
from console.evidence import load_submission_evidence


def test_address_and_id_share_a_daily_bucket_and_revocation():
    doc = load_scenario()
    agent = doc["agents"][0]
    merchant = doc["merchants"][0]
    merchant["address"] = "demo-data-address"
    agent["policy"]["allowed_merchants"][0] = merchant["address"]
    state = ScenarioState.from_scenario(doc)
    assert state.preflight(agent["id"], merchant["id"], 1) == state.preflight(agent["address"], merchant["address"], 1)
    assert state.spend(agent["address"], merchant["id"], 1).approved
    assert state.spend(agent["id"], merchant["address"], 2).spent_today == 3
    state.revoke(agent["address"])
    assert state.preflight(agent["id"], merchant["id"], 1).reason == "AgentRevoked"


def test_spends_by_address_keep_the_canonical_feed_labels():
    doc = load_scenario()
    doc["steps"] = [dict(doc["steps"][0], agent=doc["agents"][0]["address"])]
    row, = ScenarioState.from_scenario(doc).replay()
    assert row["agent_id"] == "agent-research" and row["approved"]
    assert row["agent_label_ko"] == doc["agents"][0]["label_ko"]


@pytest.mark.parametrize("step", [
    {"type": "pause", "paused": "false"},
    {"type": "advance", "seconds": -1},
    {"type": "advance", "seconds": 2**64},
    {"type": "revoke", "agent": "missing"},
    {"type": "spend", "agent": "agent-research", "merchant": "merchant-data-api", "amount": 1.5},
    {"type": "spend", "agent": "agent-research", "merchant": "merchant-data-api", "amount": True},
])
def test_invalid_later_step_does_not_leave_an_incomplete_replay(step):
    state = initial_state()
    before = state.state_view()
    state.scenario["steps"] = [state.scenario["steps"][0], step]
    with pytest.raises(ValueError, match="step 2"):
        state.replay()
    assert state.state_view() == before and not state.decisions


def test_expired_policy_is_still_a_valid_starting_snapshot():
    doc = load_scenario()
    doc["agents"][0]["policy"]["expires_at"] = doc["start_timestamp"] - 1
    state = ScenarioState.from_scenario(doc)
    assert state.preflight("agent-research", "merchant-compute", 1).reason == "PolicyExpired"


@pytest.mark.parametrize("use_address", [False, True])
def test_recorded_agent_day_and_merchant_aliases(use_address):
    evidence = load_submission_evidence()
    snapshot = evidence["snapshot"]
    agent = next(row for row in snapshot["agents"] if row["id"] == "agent-research")
    agent["day"] = snapshot["day"] - 1
    agent["spent_today"] = agent["policy"]["daily_limit"]
    address = evidence["accounts"]["merchant_data_api"]
    agent["policy"]["allowed_merchants"] = [address if use_address else "merchant-data-api"]
    runtime = Snapshot(evidence)
    expected = runtime.preflight("agent-research", "merchant-data-api", 1)
    assert expected.approved and expected.spent_today == 1
    assert runtime.preflight(agent["address"], address, 1) == expected
    assert runtime.preflight(agent["address"], "merchant-unlisted", 1).reason == "MerchantNotAllowed"
