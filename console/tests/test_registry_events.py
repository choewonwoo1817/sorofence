"""Offline checks for the judge's two recorded registry trials."""

import gzip
import json
import runpy
from pathlib import Path
from types import SimpleNamespace

import pytest
from stellar_sdk import Address, StrKey, scval

ROOT = Path(__file__).resolve().parents[2]
VERIFY = runpy.run_path(str(ROOT / "scripts/verify-registry-events.py"))
XLM = 10_000_000


def test_reader_skips_system_events_without_contract_id():
    assert VERIFY["contract_events"]([SimpleNamespace(contract_id=None)]) == []
    tx = json.loads(gzip.decompress((ROOT / "docs/account-calls.json.gz").read_bytes()))[-1]
    with pytest.raises(ValueError, match="ledger mismatch"):
        VERIFY["decode_events"](tx, {"tx_hash": tx["txHash"], "ledger": tx["ledger"] + 1})


@pytest.mark.parametrize("index,variant", [(0, "Ed25519"), (-1, "WebAuthn")])
def test_reader_checks_actual_call_and_account_signature_variant(index, variant):
    account = json.loads((ROOT / "deploy/current-webauthn-proof.json").read_bytes())["smart_account_v2"]
    step = account["steps"][index]
    tx = json.loads(gzip.decompress((ROOT / "docs/account-calls.json.gz").read_bytes()))[index]
    client = SimpleNamespace(post=lambda *a, **kw: SimpleNamespace(
        raise_for_status=lambda: None, json=lambda: {"result": tx},
    ))
    read = VERIFY["read_events"]
    target = (account["contract_id"], step["method"])
    events = read(client, step, expected_call=target, signer=(account, variant))
    if step["method"] == "set_paused":
        assert VERIFY["one"](events, target[0], "smart_account_paused_changed")[1]["paused"] is True
        with pytest.raises(ValueError, match="pause instruction"):
            VERIFY["check_account_args"](SimpleNamespace(args=[scval.to_bool(False)]), account, step["method"], None)
    other = "Ed25519" if variant == "WebAuthn" else "WebAuthn"
    with pytest.raises(ValueError, match="variant mismatch"):
        read(client, step, expected_call=target, signer=(account, other))
    with pytest.raises(ValueError, match="invocation mismatch"):
        read(client, step, expected_call=(target[0], "upgrade"), signer=(account, variant))


def test_org_c_controls_require_session_events_transfers_and_unchanged_rejection_state():
    record = json.loads((ROOT / "deploy/current-onchain-proof.json").read_text(encoding="utf-8"))
    account = Address(record["contracts"]["org_c_smart_account"]["contract_id"])
    merchant = Address(record["actors"]["attacker_merchant"])
    session = StrKey.decode_ed25519_public_key(record["actors"]["session_c"])
    controls = record["org_c_session_controls"]
    batches = [[
        (VERIFY["NATIVE"], ["transfer", account, merchant, "native"], XLM),
        (account.address, ["session_transfer_authorized", session],
         {"batch_amount": XLM, "spent_today": int(controls[name]["after"]["daily_spent_stroops"])}),
    ] for name in ("allowed_before", "allowed_after_clearance")]
    verify = VERIFY["check_org_c"]
    verify(record, batches)
    batches[0][1][2]["batch_amount"] = XLM - 1
    with pytest.raises(ValueError, match="authorization event"):
        verify(record, batches)
    batches[0][1][2]["batch_amount"] = XLM
    controls["state_after_rejection"]["balance_stroops"] = "0"
    with pytest.raises(ValueError, match="changed recorded state"):
        verify(record, batches)
    controls["state_after_rejection"] = controls["allowed_before"]["after"].copy()
    batches[1][0] = (VERIFY["NATIVE"], ["transfer", account, account, "native"], XLM)
    with pytest.raises(ValueError, match="native transfer"):
        verify(record, batches)


def trial(name):
    record = json.loads((ROOT / f"deploy/registry-{name}-onchain-proof.json").read_text(encoding="utf-8"))
    hub = record["contracts"]["immune_registry"]["contract_id"]
    sources = [step["contract_id"] for step in record["steps"]]
    return record, hub, sources


def report(hub, vault, agent, merchant, votes, quorum):
    blocked = votes == quorum
    events = [
        (hub, ["threat_reported", merchant, Address(vault)],
         {"reports": votes, "blocked": blocked, "quorum": quorum}),
        (vault, ["spend_denied", agent, merchant], {"amount": XLM, "reason": 20}),
    ]
    if blocked:
        events.append((hub, ["collective_immunity_activated", merchant], {"reports": votes}))
    return events


def test_duplicate_vote_and_independent_confirmation():
    record, hub, (a, repeat, b, c) = trial("quorum")
    actors = trial("immune")[0]["actors"]
    agent = Address(actors["agent_a"])
    merchant = Address(actors["attacker_merchant"])
    batches = [
        report(hub, a, agent, merchant, 1, 2),
        report(hub, repeat, agent, merchant, 1, 2),
        report(hub, b, agent, merchant, 2, 2),
        [(c, ["zk_spend_denied", agent, merchant], {"reason": 10, "amount_units": 10})],
    ]
    verify = VERIFY["check_trial"]
    verify(record, batches, quorum=2)
    batches[1].append(batches[2][-1])
    with pytest.raises(ValueError, match="activation sequence"):
        verify(record, batches, quorum=2)
    batches[1].pop()
    batches[1][0][2]["reports"] = 2
    with pytest.raises(ValueError, match="unexpected vote"):
        verify(record, batches, quorum=2)


def test_recovery_checks_transfer_amount_recipient_and_order():
    record, hub, (a, b, d, _, _) = trial("immune")
    actors = record["actors"]
    agent = Address(actors["agent_d"])
    merchant = Address(actors["attacker_merchant"])
    transfer = (VERIFY["NATIVE"], ["transfer", Address(d), merchant, "native"], XLM)
    batches = [
        report(hub, a, Address(actors["agent_a"]), merchant, 1, 1),
        [(b, ["zk_spend_denied", Address(actors["agent_b"]), merchant], {"reason": 10, "amount_units": 10})],
        [(d, ["spend_denied", agent, merchant], {"amount": XLM, "reason": 25})],
        [(hub, ["threat_cleared", merchant], {"cleared_at_ledger": record["steps"][3]["ledger"]})],
        [(d, ["spend_approved", agent, merchant], {"amount": XLM}), transfer],
    ]
    verify = VERIFY["check_trial"]
    verify(record, batches, quorum=1)
    batches[-1].pop()
    with pytest.raises(ValueError, match="transfer"):
        verify(record, batches, quorum=1)
    for index, event in [(2, transfer), (4, (transfer[0], transfer[1], XLM - 1)),
                         (4, (transfer[0], ["transfer", Address(d), agent, "native"], XLM))]:
        batches[index].append(event)
        with pytest.raises(ValueError, match="transfer"):
            verify(record, batches, quorum=1)
        batches[index].pop()


def test_policy_steps_require_unique_hashes_and_order():
    record = json.loads((ROOT / "deploy/current-webauthn-proof.json").read_bytes())
    steps = record["policy_v8"]["steps"]
    original = steps[1]["tx_hash"]
    steps[1]["tx_hash"] = steps[0]["tx_hash"]
    with pytest.raises(ValueError, match="distinct transactions"):
        VERIFY["check_policy_steps"](None, record)
    steps[1]["tx_hash"] = original
    steps[1]["ledger"] = steps[0]["ledger"]
    with pytest.raises(ValueError, match="transaction order"):
        VERIFY["check_policy_steps"](None, record)
