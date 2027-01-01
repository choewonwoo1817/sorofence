"""Offline SDK pagination and spend-event comparison fixtures."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from stellar_sdk import scval
from stellar_sdk.soroban_rpc import EventInfo

from console.evidence import load_x402_session_evidence
from console.spend_events import compare_spends
from console.tests.fakes import AGENT_ADDR, CONTRACT, MERCHANT_ADDR
from x402_demo import rpc


def event(ledger, tx_index, op, amount):
    return EventInfo(
        type="contract", ledger=ledger, ledgerClosedAt="2026-12-23T00:00:00Z",
        contractId=CONTRACT, id=str(amount), transactionIndex=tx_index, operationIndex=op,
        txHash=f"{amount:064x}", topic=[
            scval.to_symbol("spend_approved").to_xdr(),
            scval.to_address(AGENT_ADDR["agent-research"]).to_xdr(),
            scval.to_address(MERCHANT_ADDR["merchant-data-api"]).to_xdr(),
        ], value=scval.to_struct({"amount": scval.to_int128(amount)}).to_xdr(),
    )


def client_for(monkeypatch, pages):
    calls = []

    def get_events(**kwargs):
        calls.append(kwargs)
        events, cursor = next(pages)
        return SimpleNamespace(events=events, cursor=cursor)

    client = rpc.SorobanRpcClient()
    server = SimpleNamespace(get_events=get_events, get_latest_ledger=lambda: SimpleNamespace(sequence=30, close_time=1))
    monkeypatch.setattr(client, "_s", lambda: server)
    monkeypatch.setattr(rpc, "EVENT_PAGE_SIZE", 2)
    return client, calls


def test_recent_decisions_use_the_last_page_and_transaction_order(monkeypatch):
    client, calls = client_for(monkeypatch, iter([
        ([event(22, 1, 0, 1), event(23, 1, 5, 2)], "a"),
        ([event(23, 2, 0, 3), event(23, 2, 0, 4)], "b"),
        ([event(24, 1, 0, 5)], "c"),
    ]))
    result = client.get_contract_events(CONTRACT, start_ledger=22, end_ledger=24, limit=3, spend_only=True)
    assert [item["data"]["amount"] for item in result] == [4, 3, 2]
    assert result[0]["ledger_close_at"] == 1797984000
    assert calls[0]["start_ledger"] == 22 and calls[0]["end_ledger"] == 24
    assert [c["cursor"] for c in calls[1:]] == ["a", "b"]
    assert all("start_ledger" not in c and "end_ledger" not in c for c in calls[1:])
    for call in calls:
        topics = call["filters"][0].topics
        assert topics == [[scval.to_symbol(s).to_xdr(), "*", "*"] for s in ("spend_approved", "spend_denied")]


def test_agent_filter_is_in_both_spend_topics_before_pagination(monkeypatch):
    client, calls = client_for(monkeypatch, iter([([event(27, 0, 0, 1)], "a")]))
    address = AGENT_ADDR["agent-research"]
    result = client.get_contract_events(CONTRACT, limit=1, spend_agent=address)
    assert result[0]["agent"] == address
    assert calls[0]["filters"][0].topics == [
        [scval.to_symbol(name).to_xdr(), scval.to_address(address).to_xdr(), "*"]
        for name in ("spend_approved", "spend_denied")
    ]


def test_older_windows_stop_at_requested_count(monkeypatch):
    monkeypatch.setattr(rpc, "EVENT_WINDOW_LEDGERS", 5)
    client, calls = client_for(monkeypatch, iter([([], "a"), ([event(25, 1, 0, 9)], "b")]))
    assert client.get_contract_events(CONTRACT, limit=0) == []
    result = client.get_contract_events(CONTRACT, start_ledger=1, limit=1)
    assert [e["ledger"] for e in result] == [25]
    assert [(c["start_ledger"], c["end_ledger"]) for c in calls] == [(26, 31), (21, 26)]


def test_partial_page_history_is_not_presented_as_latest(monkeypatch):
    page = [event(22, 1, 0, 1), event(23, 2, 0, 2)]
    client, _ = client_for(monkeypatch, iter([(page, "a"), (page, "a")]))
    with pytest.raises(rpc.RpcError, match="cursor"):
        client.get_contract_events(CONTRACT, limit=1)


@pytest.fixture
def sample():
    evidence = {
        "kind": "submission", "network": "testnet", "status": "DEPLOYED", "contract_id": CONTRACT,
        "accounts": {"agent_a": "A", "merchant_b": "B"}, "transactions": [
            {"kind": "spend", "agent_id": "agent-a", "merchant_id": "merchant-b", "ledger": 12,
             "hash": "a", "amount": "1", "approved": True, "reason": "None",
             "spent_today": "1", "daily_remaining": "3", "day": 0},
            {"kind": "spend", "agent_id": "agent-a", "merchant_id": "merchant-b", "ledger": 13,
             "hash": "b", "amount": "5", "approved": False, "reason": "AmountExceedsPerTx", "day": 1},
        ],
    }
    fields = {"agent": "A", "merchant": "B", "contract_id": CONTRACT}
    events = [
        dict(fields, tx_hash="b", ledger=13, name="SpendDenied", ledger_close_at=86400,
             data={"amount": 5, "reason": "AmountExceedsPerTx"}),
        dict(fields, tx_hash="a", ledger=12, name="SpendApproved", ledger_close_at=86399,
             data={"amount": 1, "spent_today": 1, "daily_remaining": 3}),
    ]
    return evidence, events


def test_owner_events_match_by_hash_across_utc_midnight(sample):
    evidence, events = sample

    def get_events(contract_id, **kwargs):
        assert contract_id == CONTRACT
        assert kwargs == {"start_ledger": 12, "end_ledger": 14, "spend_only": True, "limit": 3}
        return events

    report = compare_spends(evidence, SimpleNamespace(get_contract_events=get_events))
    assert report["approved"] == report["denied"] == 1
    assert [r["timestamp"] for r in report["receipts"]] == [86399, 86400]


@pytest.mark.parametrize("encoding", ["cp949", "cp437"])
def test_missing_event_error_is_printable_on_windows(sample, encoding):
    evidence, _ = sample
    with pytest.raises(ValueError, match="in ledgers 12-13") as exc:
        compare_spends(evidence, SimpleNamespace(get_contract_events=lambda *a, **kw: []))
    assert str(exc.value).encode(encoding).decode(encoding) == str(exc.value)


@pytest.mark.parametrize("field", ["merchant", "agent", "amount", "daily_remaining", "reason", "day", "ledger"])
def test_owner_event_differences_identify_the_field(sample, field):
    evidence, events = sample
    if field == "reason":
        events[0]["data"][field] = "VaultPaused"
    elif field in ("amount", "daily_remaining"):
        events[1]["data"][field] += 1
    elif field == "day":
        events[0]["ledger_close_at"] -= 1
    else:
        events[0][field] = None
    with pytest.raises(ValueError, match=field):
        compare_spends(evidence, SimpleNamespace(get_contract_events=lambda *a, **kw: events))


@pytest.fixture
def session_events():
    evidence = load_x402_session_evidence()
    assert evidence is not None
    rows = {r["tx_hash"]: r for r in evidence["x402"]["scenarios"]}
    events = []
    for tx in evidence["transactions"]:
        if tx["kind"] != "spend":
            continue
        data = {"amount": int(tx["amount"])}
        if tx["approved"]:
            data.update(spent_today=int(tx["spent_today"]), daily_remaining=int(tx["daily_remaining"]))
        else:
            data["reason"] = tx["reason"]
        events.append({
            "contract_id": evidence["contract_id"], "tx_hash": tx["hash"], "ledger": tx["ledger"],
            "ledger_close_at": rows[tx["hash"]]["receipt"]["created_at"],
            "agent": evidence["accounts"][tx["agent_id"].replace("-", "_")],
            "merchant": evidence["accounts"][tx["merchant_id"].replace("-", "_")],
            "name": "SpendApproved" if tx["approved"] else "SpendDenied", "data": data,
        })
    return evidence, SimpleNamespace(get_contract_events=lambda *a, **kw: events[::-1])


def test_session_matches_by_hash_and_counts_only_approved_value(session_events):
    evidence, client = session_events
    evidence["x402"]["scenarios"].reverse()
    report = compare_spends(evidence, client, x402=True)
    assert (report["matched"], report["approved"], report["denied"]) == (11, 5, 6)
    assert report["approved_xlm"] == "11.5"
    assert report["receipts"][0]["resource_id"] == "market-intel"
    with pytest.raises(ValueError, match="submission"):
        compare_spends(evidence, client)


@pytest.mark.parametrize(("field", "value"), [
    ("amount_xlm", "15"), ("approved", False), ("reason", "VaultPaused"),
    ("created_at", 1797949803), ("ledger", 0), ("daily_remaining", "0"),
])
def test_session_identifies_receipt_differences(session_events, field, value):
    evidence, client = session_events
    evidence["x402"]["scenarios"][0]["receipt"][field] = value
    with pytest.raises(ValueError, match=f"receipt[.]{field}"):
        compare_spends(evidence, client, x402=True)


def test_session_requires_one_scenario_per_spend(session_events):
    evidence, client = session_events
    rows = evidence["x402"]["scenarios"]
    rows[-1] = rows[0]
    with pytest.raises(ValueError, match="one x402 scenario"):
        compare_spends(evidence, client, x402=True)


def test_rehearsal_has_to_be_selected_explicitly(sample):
    evidence, events = sample
    client = SimpleNamespace(get_contract_events=lambda *a, **kw: events)
    with pytest.raises(ValueError, match="rehearsal"):
        compare_spends(evidence, client, rehearsal=True)
    evidence["kind"] = "rehearsal"
    with pytest.raises(ValueError, match="submission"):
        compare_spends(evidence, client)
    with pytest.raises(ValueError, match="one vault"):
        compare_spends(evidence, client, rehearsal=True, x402=True)
    report = compare_spends(evidence, client, rehearsal=True)
    assert report["kind"] == "rehearsal"
    assert (report["matched"], report["approved"], report["denied"]) == (2, 1, 1)
