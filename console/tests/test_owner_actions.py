"""Owner-control transaction preparation tests (no network; signing stays in the wallet)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from stellar_sdk import Account, Keypair, Network, TransactionBuilder, TransactionEnvelope, scval
from stellar_sdk.soroban_rpc import GetTransactionStatus, SendTransactionStatus

from console.app import SimulationRuntime, create_app
from console.live import LiveRpcService
from console.owner_actions import OwnerActionError, build_call_args, prepare_owner_tx, submit_signed_tx
from console.tests.fakes import AGENT_ADDR, CONTRACT, OWNER, FakeRpc, make_evidence

# Real StrKey addresses from the rehearsal deployment (SCVal address encoding validates them).
RESEARCH = "GCNS5UU524LMN7GFNZIPFHYG47FD7LFBKVS7NZFEFCIDKK6WAP7L3W73"
OUTREACH = "GAV333ZQRM7ND6XK6MPU7UGF6PUUUYJYQL64VHIR6LJSFTCEE6TDVXKV"
VALID_MERCHANT = "GALSFSQ5SG42XXXWIM6A77GIIQ43KDTS2TATZKMVU5SPGVJC5677BM3E"


def test_build_call_args_for_each_owner_action():
    method, args, summary = build_call_args("set_paused", {"paused": True})
    assert method == "set_paused" and len(args) == 1 and summary == {"paused": True}

    method, args, summary = build_call_args("revoke_agent", {"agent": OUTREACH})
    assert method == "revoke_agent" and summary["agent"] == OUTREACH

    method, args, summary = build_call_args(
        "update_policy",
        {
            "agent": RESEARCH,
            "policy": {
                "active": True,
                "per_tx_limit": "50000000",
                "daily_limit": "100000000",
                "allowed_merchants": [VALID_MERCHANT],
                "expires_at": 0,
            },
        },
    )
    assert method == "update_policy" and len(args) == 2
    assert summary["policy"]["per_tx_limit"] == 50_000_000
    assert summary["policy"]["allowed_merchants"] == [VALID_MERCHANT]


@pytest.mark.parametrize(
    "params,code",
    [
        ({}, "invalid_agent"),
        ({"agent": "not-an-address"}, "invalid_agent"),
    ],
)
def test_revoke_validates_agent(params, code):
    with pytest.raises(OwnerActionError) as exc:
        build_call_args("revoke_agent", params)
    assert exc.value.code == code


@pytest.mark.parametrize(
    "policy",
    [
        {"per_tx_limit": 0, "daily_limit": 1, "allowed_merchants": []},
        {"per_tx_limit": 10, "daily_limit": 5, "allowed_merchants": []},
        {"per_tx_limit": 1, "daily_limit": 2, "allowed_merchants": ["bad"]},
        {"per_tx_limit": 1, "daily_limit": 2, "allowed_merchants": [VALID_MERCHANT] * 33},
        {"per_tx_limit": "x", "daily_limit": 2, "allowed_merchants": []},
    ],
)
def test_update_policy_rejects_invalid_policies(policy):
    with pytest.raises(OwnerActionError) as exc:
        build_call_args("update_policy", {"agent": RESEARCH, "policy": policy})
    assert exc.value.code == "invalid_policy"
    with pytest.raises(OwnerActionError):
        build_call_args("update_policy", {"agent": RESEARCH, "policy": {
            "per_tx_limit": "\u0661", "daily_limit": 2, "allowed_merchants": [VALID_MERCHANT],
        }})


def test_unknown_action_is_rejected():
    with pytest.raises(OwnerActionError) as exc:
        build_call_args("mint_tokens", {})
    assert exc.value.code == "unknown_action"


def test_prepare_refuses_non_owner_before_building_a_transaction(monkeypatch):
    monkeypatch.setattr("console.owner_actions.evidence_for_contract", lambda cid: {"accounts": {"owner": OWNER}})
    evidence = make_evidence()
    rpc = FakeRpc(evidence)
    with pytest.raises(OwnerActionError) as exc:
        prepare_owner_tx(
            contract_id=CONTRACT,
            owner=AGENT_ADDR["agent-research"],
            action="set_paused",
            params={"paused": True},
            rpc=rpc,
        )
    assert exc.value.code == "not_vault_owner" and exc.value.status == 403
    monkeypatch.setattr("console.owner_actions.evidence_for_contract", lambda cid: None)
    monkeypatch.setattr("console.owner_actions.SorobanRpcClient", lambda url: pytest.fail("unexpected RPC"))
    with pytest.raises(OwnerActionError) as rejected:
        prepare_owner_tx(contract_id=CONTRACT, owner=OWNER, action="set_paused", params={"paused": True})
    assert rejected.value.code == "unknown_vault" and OWNER not in str(rejected.value)


def test_prepare_surfaces_rpc_error_as_502(monkeypatch):
    monkeypatch.setattr("console.owner_actions.evidence_for_contract", lambda cid: {"accounts": {"owner": OWNER}})
    evidence = make_evidence()
    rpc = FakeRpc(evidence, fail=True)
    with pytest.raises(OwnerActionError) as exc:
        prepare_owner_tx(
            contract_id=CONTRACT,
            owner=OWNER,
            action="set_paused",
            params={"paused": True},
            rpc=rpc,
        )
    assert exc.value.code == "rpc_error" and exc.value.status == 502


def test_owner_prepare_endpoint_maps_errors_and_requires_owner(monkeypatch):
    monkeypatch.setattr("console.owner_actions.evidence_for_contract", lambda cid: {"accounts": {"owner": OWNER}})
    evidence = make_evidence()
    rpc = FakeRpc(evidence)
    live = LiveRpcService(rpc, ttl_seconds=60, clock=lambda: 0.0)
    app = create_app(runtime=SimulationRuntime(), live_service=live)
    client = TestClient(app)

    res = client.post(
        "/api/owner/prepare",
        json={"contract_id": CONTRACT, "owner": AGENT_ADDR["agent-research"], "action": "set_paused", "params": {"paused": True}},
    )
    assert res.status_code == 403
    assert res.json()["detail"]["code"] == "not_vault_owner"

    res = client.post(
        "/api/owner/prepare",
        json={"contract_id": CONTRACT, "owner": OWNER, "action": "revoke_agent", "params": {"agent": "bad"}},
    )
    # The owner matches the fake vault config; argument validation rejects the agent address before any network call.
    assert res.status_code == 400
    assert res.json()["detail"]["code"] == "invalid_agent"

    bad_owner = client.post(
        "/api/owner/prepare",
        json={"contract_id": CONTRACT, "owner": "nope", "action": "set_paused", "params": {"paused": True}},
    )
    assert bad_owner.status_code == 400
    assert bad_owner.json()["detail"]["code"] == "invalid_owner"


@pytest.mark.parametrize("paused", ["false", "true", 1, 0, None, []] )
def test_set_paused_requires_a_real_boolean(paused):
    with pytest.raises(OwnerActionError) as exc:
        build_call_args("set_paused", {"paused": paused})
    assert exc.value.code == "invalid_params"


def test_update_policy_rejects_boolean_or_non_list_fields():
    with pytest.raises(OwnerActionError) as exc:
        build_call_args(
            "update_policy",
            {
                "agent": RESEARCH,
                "policy": {"active": "false", "per_tx_limit": 1, "daily_limit": 2, "allowed_merchants": [VALID_MERCHANT]},
            },
        )
    assert exc.value.code == "invalid_policy"
    with pytest.raises(OwnerActionError):
        build_call_args(
            "update_policy",
            {
                "agent": RESEARCH,
                "policy": {"active": True, "per_tx_limit": True, "daily_limit": 2, "allowed_merchants": [VALID_MERCHANT]},
            },
        )
    with pytest.raises(OwnerActionError):
        build_call_args(
            "update_policy",
            {
                "agent": RESEARCH,
                "policy": {"active": True, "per_tx_limit": 1, "daily_limit": 2, "allowed_merchants": VALID_MERCHANT},
            },
        )


@pytest.mark.parametrize(
    "policy",
    [
        {"active": True, "per_tx_limit": 1.9, "daily_limit": 2, "allowed_merchants": [VALID_MERCHANT]},
        {"active": True, "per_tx_limit": 1, "daily_limit": "1e3", "allowed_merchants": [VALID_MERCHANT]},
        {"active": True, "per_tx_limit": 1, "daily_limit": 2, "allowed_merchants": [VALID_MERCHANT], "expires_at": 12.5},
        {"active": True, "per_tx_limit": 1, "daily_limit": 2, "allowed_merchants": [VALID_MERCHANT], "expires_at": True},
    ],
)
def test_f17_update_policy_rejects_floats_and_scientific_notation(policy):
    with pytest.raises(OwnerActionError) as exc:
        build_call_args("update_policy", {"agent": RESEARCH, "policy": policy})
    assert exc.value.code == "invalid_policy"
    with pytest.raises(OwnerActionError):
        build_call_args("update_policy", {"agent": RESEARCH, "policy": {
            "per_tx_limit": "\u0661", "daily_limit": 2, "allowed_merchants": [VALID_MERCHANT],
        }})


@pytest.mark.parametrize(
    "initial,final,expected",
    [
        (SendTransactionStatus.PENDING, GetTransactionStatus.SUCCESS, "SUCCESS"),
        (SendTransactionStatus.DUPLICATE, GetTransactionStatus.FAILED, "FAILED"),
        (SendTransactionStatus.PENDING, GetTransactionStatus.NOT_FOUND, "UNCONFIRMED"),
        (SendTransactionStatus.DUPLICATE, TimeoutError(), "UNCONFIRMED"),
        (SendTransactionStatus.ERROR, None, "ERROR"),
        (ConnectionError(), TimeoutError(), "UNCONFIRMED"),
        (TimeoutError(), GetTransactionStatus.SUCCESS, "SUCCESS"),
        ("different_hash", GetTransactionStatus.SUCCESS, "SUCCESS"),
        (SendTransactionStatus.PENDING, "different_hash", "UNCONFIRMED"),
        (SendTransactionStatus.PENDING, "missing_ledger", "UNCONFIRMED"),
    ],
)
def test_owner_rpc_lifetime_and_receipt(monkeypatch, initial, final, expected):
    events = []

    class Server:
        def send_transaction(self, text):
            events.append("send")
            if isinstance(initial, Exception):
                raise initial
            if initial == "different_hash":
                return SimpleNamespace(status=SendTransactionStatus.ERROR, hash="00" * 32)
            return SimpleNamespace(status=initial, hash=tx_hash)

        def poll_transaction(self, lookup):
            assert lookup == tx_hash
            events.append("poll")
            if isinstance(final, Exception):
                raise final
            if final in ("different_hash", "missing_ledger"):
                return SimpleNamespace(status=GetTransactionStatus.SUCCESS,
                                       transaction_hash="00" * 32 if final == "different_hash" else tx_hash,
                                       ledger=None if final == "missing_ledger" else 123)
            return SimpleNamespace(status=final, ledger=123, transaction_hash=lookup)

        def close(self):
            events.append("close")

    # Ephemeral test keys and an in-memory server.
    monkeypatch.setattr("console.owner_actions.SorobanServer", lambda url: Server())
    owner = Keypair.random()
    monkeypatch.setattr("console.owner_actions.evidence_for_contract",
                        lambda cid: {"accounts": {"owner": owner.public_key}} if cid == CONTRACT else None)
    envelope = (TransactionBuilder(Account(owner.public_key, 1), Network.TESTNET_NETWORK_PASSPHRASE, 100)
                .append_invoke_contract_function_op(CONTRACT, "set_paused", [scval.to_bool(True)])
                .set_timeout(60).build())
    envelope.sign(Keypair.random())
    with pytest.raises(OwnerActionError, match="signature"):
        submit_signed_tx(envelope.to_xdr())
    assert not events
    envelope.signatures.clear()
    envelope.sign(owner)
    tx_hash = envelope.hash_hex()
    with pytest.raises(OwnerActionError, match="differs from the prepared action"):
        submit_signed_tx(envelope.to_xdr(), expected_hash="0" * 64)
    assert not events
    result = submit_signed_tx(envelope.to_xdr(), expected_hash=tx_hash)
    assert result["status"] == expected
    assert result["hash"] == tx_hash
    assert result["ok"] == (expected == "SUCCESS")
    assert result["explorer_url"].endswith("/" + tx_hash)
    if expected == "UNCONFIRMED":
        assert "ledger" not in result
    if expected in {"SUCCESS", "FAILED"}:
        assert result["ledger"] == 123
    assert events == (["send", "poll", "close"] if final is not None else ["send", "close"])


def test_owner_preview_preserves_large_stroop_values_in_unsigned_call(monkeypatch):
    limit = (1 << 53) + 1
    maximum = (1 << 127) - 1
    expiry = (1 << 64) - 1
    captured = []

    class Server:
        def load_account(self, owner):
            return Account(owner, 1)

        def prepare_transaction(self, tx):
            invocation = tx.transaction.operations[0].host_function.invoke_contract
            captured.append(scval.to_native(invocation.args[1]))
            return tx

        def close(self):
            pass

    monkeypatch.setattr("console.owner_actions.SorobanServer", lambda url: Server())
    monkeypatch.setattr("console.owner_actions.evidence_for_contract", lambda cid: {"accounts": {"owner": OWNER}})
    result = prepare_owner_tx(
        contract_id=CONTRACT, owner=OWNER, action="update_policy", rpc=FakeRpc(make_evidence()),
        params={"agent": RESEARCH, "policy": {"per_tx_limit": str(limit), "daily_limit": str(maximum),
                                              "expires_at": str(expiry), "allowed_merchants": [VALID_MERCHANT]}},
    )
    assert result["hash"] == TransactionEnvelope.from_xdr(result["xdr"], Network.TESTNET_NETWORK_PASSPHRASE).hash_hex()
    for field, amount in (("per_tx_limit", limit), ("daily_limit", maximum), ("expires_at", expiry)):
        assert captured[0][field] == amount
        assert result["summary"]["policy"][field] == str(amount)


def test_isolated_owner_rehearsal_round_trip(monkeypatch):
    owner = Keypair.random()
    rpc = FakeRpc(make_evidence())
    rpc.get_config = lambda cid: {"owner": owner.public_key}
    live = LiveRpcService(rpc, ttl_seconds=60, clock=lambda: 0.0)
    monkeypatch.setattr("console.owner_actions.evidence_for_contract", lambda cid: None)

    class Server:
        def load_account(self, address):
            return Account(address, 1)

        def prepare_transaction(self, envelope):
            return envelope

        def send_transaction(self, text):
            tx = TransactionEnvelope.from_xdr(text, Network.TESTNET_NETWORK_PASSPHRASE)
            return SimpleNamespace(hash=tx.hash_hex(), status=SendTransactionStatus.PENDING)

        def poll_transaction(self, lookup):
            return SimpleNamespace(status=GetTransactionStatus.SUCCESS, ledger=123, transaction_hash=lookup)

        def close(self):
            pass

    monkeypatch.setattr("console.owner_actions.SorobanServer", lambda url: Server())
    request = {"contract_id": CONTRACT, "owner": owner.public_key, "action": "set_paused", "params": {"paused": True}}
    app = create_app(live_service=live, db_path=":memory:", rehearsal_vault=(CONTRACT, owner.public_key))
    with TestClient(app) as rehearsal, TestClient(create_app(live_service=live, db_path=":memory:")) as normal:
        assert normal.post("/api/owner/prepare", json=request).json()["detail"]["code"] == "unknown_vault"
        other = rehearsal.post("/api/owner/prepare", json={**request, "owner": RESEARCH})
        assert other.json()["detail"]["code"] == "not_vault_owner"
        preview = rehearsal.post("/api/owner/prepare", json=request).json()
        envelope = TransactionEnvelope.from_xdr(preview["xdr"], Network.TESTNET_NETWORK_PASSPHRASE)
        envelope.sign(owner)
        body = {"signed_xdr": envelope.to_xdr(), "expected_hash": preview["hash"]}
        assert normal.post("/api/owner/submit", json=body).status_code == 400
        assert rehearsal.post("/api/owner/submit", json=body).json()["status"] == "SUCCESS"
