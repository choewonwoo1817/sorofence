"""No network. Replay an archived envelope against a scripted Horizon and RPC."""
import gzip
import json
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from stellar_sdk import Account, Address, Keypair, Network, TransactionBuilder, TransactionEnvelope, scval

from x402_demo import handoff
from x402_demo.handoff import Ticket

ROOT = Path(__file__).resolve().parents[2]
NETWORK = Network.TESTNET_NETWORK_PASSPHRASE


@pytest.fixture
def case(monkeypatch):
    proof = json.loads((ROOT / "deploy/x402-capability-proof.json").read_bytes())
    row = json.loads(gzip.decompress((ROOT / "docs/x402-capability-xdr.json.gz").read_bytes()))[-1]
    resource, terms = proof["resource"], proof["requirement"]["extra"]
    ticket = Ticket(row["envelopeXdr"], proof["contract_id"], resource["agent_address"],
                    resource["merchant_address"], 15_000_000, terms["cap_id"], terms["intent_hash"])
    tx = {"hash": row["txHash"], "ledger": row["ledger"], "successful": True,
          "envelope_xdr": row["envelopeXdr"], "result_xdr": row["resultXdr"], "fee_charged": "1104594"}
    change = {"type": "transfer", "asset_type": "native", "from": ticket.vault,
              "to": ticket.merchant, "amount": "1.5000000"}
    op = {"transaction_hash": row["txHash"], "transaction_successful": True,
          "type": "invoke_host_function", "asset_balance_changes": [change]}
    operations = {"_embedded": {"records": [op]}}
    rpc = {"jsonrpc": "2.0", "id": 1, "result": {"status": "PENDING", "hash": row["txHash"]}}
    receipt = {"hash": row["txHash"], "ledger": row["ledger"], "fee_stroops": 1104594, "seller_stroops": 15_000_000}
    replies, calls = [], []
    url = f"https://horizon-testnet.stellar.org/transactions/{row['txHash']}"

    def request(method, url, *, timeout, follow_redirects, json=None):
        assert timeout > 0 and follow_redirects is False
        calls.append((method, url, json))
        response = replies.pop(0)
        if isinstance(response, Exception):
            raise response
        status = response if isinstance(response, int) else 200
        return httpx.Response(status, json=response, request=httpx.Request(method, url))

    monkeypatch.setattr(httpx, "get", lambda url, **kw: request("GET", url, **kw))
    monkeypatch.setattr(httpx, "post", lambda url, **kw: request("POST", url, **kw))
    clock = SimpleNamespace(now=0, time=lambda: int(row["createdAt"]))
    clock.monotonic = lambda: clock.now
    clock.sleep = lambda seconds: setattr(clock, "now", clock.now + seconds)
    monkeypatch.setattr(handoff, "time", clock)
    return SimpleNamespace(ticket=ticket, tx=tx, change=change, op=op, operations=operations, rpc=rpc,
                           receipt=receipt, replies=replies, calls=calls, url=url, clock=clock)


def test_plain_spend_checks_testnet_signature_and_one_typed_invocation(case):
    key = Keypair.random()
    ticket = replace(case.ticket, agent=key.public_key, cap_id=None, intent_hash=None)
    args = [scval.to_address(ticket.agent), scval.to_address(ticket.merchant), scval.to_int128(ticket.amount)]

    def sign(*, network=NETWORK, method="spend", amounts=args, source=None, count=1):
        builder = TransactionBuilder(Account(ticket.agent, 7), network, base_fee=100)
        for _ in range(count):
            builder.append_invoke_contract_function_op(ticket.vault, method, amounts, source=source)
        env = builder.set_timeout(60).build()
        env.sign(key)
        return env

    env = sign()
    assert replace(ticket, envelope=env.to_xdr()).txid == env.hash_hex()
    legacy = sign()
    legacy.transaction.v1 = False
    legacy.signatures.clear()
    legacy.sign(key)
    with pytest.raises(ValueError, match="v1"):
        replace(ticket, envelope=legacy.to_xdr()).lookup()
    for other in (sign(network="Another network"), sign(method="withdraw"), sign(source=ticket.merchant),
                  sign(amounts=[*args[:2], scval.to_int64(ticket.amount)]), sign(count=2)):
        with pytest.raises(ValueError):
            replace(ticket, envelope=other.to_xdr()).send()
    assert not case.calls


@pytest.mark.parametrize("bad", ["", "AAAAAg==", "!", None, []])
def test_invalid_envelope_and_receipt_xdr_stop_before_any_broadcast(case, bad):
    with pytest.raises(ValueError):
        replace(case.ticket, envelope=bad).settle()
    assert not case.calls
    case.tx["result_xdr"] = bad
    case.replies.append(case.tx)
    with pytest.raises(ValueError):
        case.ticket.settle()
    assert case.calls == [("GET", case.url, None)]


@pytest.mark.parametrize("value", [True, False, 0, -1, float("nan"), float("inf"), "10", None])
def test_bad_durations_rejected_before_io(case, value):
    for method in (case.ticket.send, case.ticket.lookup, case.ticket.settle):
        with pytest.raises(ValueError):
            method(timeout=value)
    with pytest.raises(ValueError):
        case.ticket.settle(poll_interval=value)
    assert not case.calls


def test_unknown_read_mode_cannot_trigger_submission(case):
    with pytest.raises(ValueError):
        case.ticket.settle(read_only=None)
    assert not case.calls


@pytest.mark.parametrize("field,value", [
    ("agent", "other"), ("merchant", "other"), ("vault", Address.from_raw_contract(bytes(32)).address),
    ("amount", 15_000_001), ("amount", True), ("amount", 0), ("amount", 15_000_000.0),
    ("cap_id", None), ("intent_hash", "00" * 32), ("cap_id", "ff" * 32), ("intent_hash", "abc"),
])
def test_terms_must_match_before_io(case, field, value):
    if value == "other":
        value = Keypair.random().public_key
    with pytest.raises(ValueError):
        replace(case.ticket, **{field: value}).settle()
    assert not case.calls


@pytest.mark.parametrize("tamper", ["missing", "extra", "hint", "signature"])
def test_reject_bad_agent_signature_before_io(case, tamper):
    env = TransactionEnvelope.from_xdr(case.ticket.envelope, NETWORK)
    if tamper == "missing":
        env.signatures.clear()
    elif tamper == "extra":
        env.signatures.append(env.signatures[0])
    elif tamper == "hint":
        env.signatures[0].signature_hint = bytes(4)
    else:
        env.signatures[0].signature = bytes(64)
    with pytest.raises(ValueError):
        replace(case.ticket, envelope=env.to_xdr()).lookup()
    assert not case.calls


def test_recovery_in_fresh_worker_needs_only_ticket_and_matching_history(case):
    assert case.ticket.txid == case.tx["hash"]
    case.replies.extend([case.rpc, case.tx, case.operations])
    assert case.ticket.send() == "PENDING"
    recovered = Ticket(**json.loads(json.dumps(asdict(case.ticket))))
    assert recovered.settle() == case.receipt
    assert case.calls == [
        ("POST", "https://soroban-testnet.stellar.org", {"jsonrpc": "2.0", "id": 1, "method": "sendTransaction",
                                                        "params": {"transaction": case.ticket.envelope}}),
        ("GET", case.url, None), ("GET", case.url + "/operations", None),
    ]


@pytest.mark.parametrize("status", ["PENDING", "DUPLICATE", "TRY_AGAIN_LATER", "ERROR", "lost"])
def test_receipt_required_even_after_dispatch(case, status):
    case.rpc["result"]["status"] = status
    reply = httpx.ReadTimeout("lost response") if status == "lost" else case.rpc
    case.replies.extend([404, reply, 404, 503, case.tx, case.operations])
    assert case.ticket.settle() == case.receipt
    assert [method for method, _, _ in case.calls] == ["GET", "POST", "GET", "GET", "GET", "GET"]
    assert case.calls[1][2]["params"] == {"transaction": case.ticket.envelope}


@pytest.mark.parametrize("read_only,first", [(True, 404), (False, 429), (False, httpx.ConnectError("offline"))])
def test_read_only_or_uncertain_history_only_polls(case, read_only, first):
    case.replies.extend([first, 404, case.tx, case.operations])
    assert case.ticket.settle(read_only=read_only) == case.receipt
    assert all(method == "GET" for method, _, _ in case.calls)


def test_pending_is_unresolved_at_deadline(case):
    case.replies.extend([404, case.rpc, 404, 404])
    with pytest.raises(TimeoutError, match="Unconfirmed"):
        case.ticket.settle(timeout=5)
    assert case.clock.now == 5
    assert len(case.calls) == 4


@pytest.mark.parametrize("payload", [{"hash": "00" * 32}, {"status": "SUCCESS"}])
def test_unexpected_submission_reply_is_never_accepted(case, payload):
    case.rpc["result"].update(payload)
    case.replies.extend([404, case.rpc])
    with pytest.raises(ValueError):
        case.ticket.settle()


def test_only_missing_transaction_returns_none(case):
    case.replies.extend([404, case.tx, 404, 403])
    assert case.ticket.lookup() is None
    for _ in range(2):
        with pytest.raises(httpx.HTTPStatusError):
            case.ticket.settle()
    assert all(method == "GET" for method, _, _ in case.calls)


@pytest.mark.parametrize("target,patch", [
    ("tx", {"hash": "00" * 32}), ("tx", {"successful": False}), ("tx", {"ledger": 0}),
    ("tx", {"fee_charged": "9"}), ("tx", {"envelope_xdr": "other"}),
    ("op", {"transaction_successful": False}), ("op", {"transaction_hash": "ff" * 32}),
    ("op", {"asset_balance_changes": None}), ("op", {"asset_balance_changes": [{}, {}]}),
    ("change", {"type": "mint"}), ("change", {"asset_type": "credit_alphanum4"}),
    ("change", {"asset_issuer": "other"}), ("change", {"from": "other"}), ("change", {"to": "other"}),
    ("change", {"amount": "1.5000001"}), ("change", {"amount": "1.50000001"}),
])
def test_failed_or_inconsistent_receipt_stops_without_payment(case, target, patch):
    getattr(case, target).update(patch)
    case.replies.extend([case.tx, case.operations])
    with pytest.raises(ValueError):
        case.ticket.settle()
    assert all(method == "GET" for method, _, _ in case.calls)


def test_expired_packet_can_still_confirm_but_never_broadcast(case):
    case.clock.time = lambda: 2**32
    case.replies.extend([404, case.tx, case.operations])
    with pytest.raises(ValueError, match="Outside payment window"):
        case.ticket.settle(read_only=False)
    assert case.ticket.settle(read_only=True) == case.receipt
    assert [method for method, _, _ in case.calls] == ["GET", "GET", "GET"]
