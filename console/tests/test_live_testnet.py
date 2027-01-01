"""Offline tests for the live Testnet x402 demo core (no network calls)."""

from __future__ import annotations

import json
import runpy
from pathlib import Path

import pytest
from stellar_sdk import Account, TransactionBuilder, scval

from x402_demo.live_testnet import (
    NATIVE_SAC_TESTNET,
    NETWORK_PASSPHRASE,
    LiveDemoError,
    contract_id_from_create_tx,
    find_secret_like,
    render_markdown,
    run_live_testnet_demo,
)


def test_contract_id_derivation_matches_the_recorded_x402_session_deployment():
    # Vector from deploy/x402-session-evidence.json: the real testnet create
    # transaction's owner + salt + wasm hash produced contract CCRSJHGZ…
    owner = "GCKUZEYCHYYL4N5HSHSZF4CB6YZVC7ZFZ6DF7BW62W3OB3DFXLZUVV5W"
    salt = bytes.fromhex("ee58f0a8ad28655a2ef751b9053beff3a8cc5866fd52dfdfd3b6917b5fd30f29")
    wasm_hash = "c7c195fa26c061cc75122be2d093b35639d3b7f5ef10a482922edb72e17a6312"
    tx = (
        TransactionBuilder(Account(owner, 1), NETWORK_PASSPHRASE, base_fee=100_000)
        .append_create_contract_op(
            wasm_hash,
            owner,
            [scval.to_address(owner), scval.to_address(NATIVE_SAC_TESTNET)],
            salt=salt,
        )
        .set_timeout(30)
        .build()
    )
    assert contract_id_from_create_tx(tx) == "CCRSJHGZ3YNBBS7MNUHZ4EJ3SZROOB3CIWE4WRGFWBA2THFGJKLMTKAS"


def test_secret_scanner_detects_seed_and_pem_shapes_and_public_data_is_clean():
    # A synthetic seed shape (not a real key): S + 55 base32 chars.
    fake_seed = "S" + "A" * 55
    assert find_secret_like(f"leaked {fake_seed} here") == ["Stellar secret seed (S...)"]
    assert find_secret_like("-----BEGIN PRIVATE KEY-----\n...") == ["PEM private key"]
    assert find_secret_like("contract CCRSJHGZ… tx 2c7e89fa… public G… keys only") == []


def test_run_live_refuses_unknown_and_deny_resources_before_network():
    with pytest.raises(LiveDemoError) as unknown:
        run_live_testnet_demo("does-not-exist")
    assert unknown.value.code == "unknown_resource"

    with pytest.raises(LiveDemoError) as deny:
        run_live_testnet_demo("partner-feed")
    assert deny.value.code == "unsupported_resource"
    assert "MerchantNotAllowed" in deny.value.detail


def test_run_live_refuses_when_wasm_is_missing(tmp_path):
    with pytest.raises(LiveDemoError) as missing:
        run_live_testnet_demo("market-intel", wasm_path=tmp_path / "nope.wasm")
    assert missing.value.code == "wasm_missing"
    assert str(tmp_path) not in missing.value.detail
    assert "stellar contract build" in missing.value.detail


def test_render_markdown_includes_real_run_fields_and_no_secret():
    result = {
        "ok": True,
        "network": "testnet",
        "rpc_url": "https://soroban-testnet.stellar.org",
        "generated_at": "2026-12-23T00:00:00Z",
        "elapsed_ms": 12345.6,
        "secret_scan": {"hits": 0},
        "resource": {
            "id": "market-intel",
            "path": "/x402/market-intel",
            "amount_xlm": "1.5",
            "agent_address": "G" * 56,
            "merchant_address": "G" * 56,
        },
        "contract_id": "C" * 56,
        "owner_address": "G" * 56,
        "wasm": {"sha256": "ab" * 32, "size": 18310},
        "http": [
            {"step": "GET resource (no payment)", "status": 402, "code": "PAYMENT-SIGNATURE header is required"},
            {"step": "GET resource (PAYMENT-SIGNATURE)", "status": 200, "code": "settled"},
            {"step": "replay same PAYMENT-SIGNATURE", "status": 402, "code": "nonce_already_used"},
            {"step": "fresh 402 nonce + same tx hash", "status": 402, "code": "tx_already_redeemed"},
        ],
        "transactions": [{"kind": "spend", "ledger": 6386776, "hash": "cd" * 32, "explorer": "https://x/tx/" + "cd" * 32}],
        "steps": [{"title": "HTTP 402 PAYMENT-REQUIRED", "ok": True, "detail": "402"}],
        "verification_checks": [{"id": "tx_status", "ok": True, "detail": "SUCCESS in ledger 6386776"}],
    }
    md = render_markdown(result)
    assert "python3 scripts/demo-live-x402.py --write-doc .data/live-x402.md" in md
    assert "| GET resource (PAYMENT-SIGNATURE) | 200 | `settled` |" in md
    assert "| 1 | spend | 6386776 |" in md
    assert "`tx_status` | yes | SUCCESS" in md
    assert "402" in md and "HTTP status" in md
    assert "PENDING_USER_DEPLOY" not in md and "unchanged" in md
    assert find_secret_like(md) == []
    assert "| Overall result | **PASS** |" in md
    assert "| Overall result | **FAIL** |" in render_markdown({**result, "ok": False})


@pytest.fixture
def demo_cli(monkeypatch, tmp_path):
    script = Path(__file__).resolve().parents[2] / "scripts" / "demo-live-x402.py"
    main = runpy.run_path(str(script))["main"]
    monkeypatch.setitem(main.__globals__, "ROOT", tmp_path)
    monkeypatch.setitem(main.__globals__, "run_live_testnet_demo",
                        lambda *a, **kw: pytest.fail("Unexpected live call"))
    return main


@pytest.mark.parametrize("doc,output", [
    ("report.md", "./report.md"), ("contract.wasm", "result.json"),
    ("existing.txt/report.md", "result.json"), ("a", "a/result.json"), ("report.md", "."), ("report.md", "contract.wasm"),
])
def test_demo_cli_rejects_conflicting_outputs_before_run(demo_cli, tmp_path, doc, output):
    wasm = tmp_path / "contract.wasm"
    wasm.write_bytes(b"fixture")
    (tmp_path / "existing.txt").touch()
    with pytest.raises(SystemExit) as error:
        demo_cli(["--wasm", str(wasm), "--write-doc", doc, "--json-out", output])
    assert error.value.code == 2
    assert wasm.read_bytes() == b"fixture"


def test_demo_cli_writes_separate_files(demo_cli, tmp_path, monkeypatch):
    result = {
        "ok": True, "contract_id": "example", "resource": {"id": "market-intel", "amount_xlm": "1.5"},
        "settlement_tx": {"hash": "cd" * 32, "ledger": 123}, "http": [], "elapsed_ms": 25,
        "secret_scan": {"hits": 0},
    }
    monkeypatch.setitem(demo_cli.__globals__, "run_live_testnet_demo", lambda *a, **kw: result)
    monkeypatch.setitem(demo_cli.__globals__, "render_markdown", lambda data: "# Local report")
    output = tmp_path / "run.json"
    assert demo_cli(["--write-doc", ".data/live-x402.md", "--json-out", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8")) == result
    assert (tmp_path / ".data/live-x402.md").read_text(encoding="utf-8") == "# Local report"


@pytest.mark.parametrize("option", ["--json-out", "--write-doc"])
def test_demo_cli_preserves_existing_reports_before_deployment(demo_cli, tmp_path, option):
    report = tmp_path / "report.txt"
    report.write_bytes(b"original report")
    with pytest.raises(SystemExit) as error:
        demo_cli([option, report.name])
    assert error.value.code == 2
    assert report.read_bytes() == b"original report"


def test_live_confirmation_agrees_with_five_recorded_purchases():
    from x402_demo.catalog import AGENT_ROLE_BY_ID, MERCHANT_ROLE_BY_ID
    from x402_demo.live_testnet import _confirmed_payment
    from x402_demo.protocol import encode_header

    path = Path(__file__).resolve().parents[2] / "deploy" / "x402-session-evidence.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    txs = {tx["hash"]: tx for tx in doc["transactions"]}
    paid = [row for row in doc["x402"]["scenarios"] if row["http_status"] == 200]
    assert len(paid) == 5
    for row in paid:
        tx = txs[row["tx_hash"]]
        body = {**row, "tx": {"hash": tx["hash"], "ledger": tx["ledger"]}}
        header = encode_header(row["settlement"])
        expected = {
            "contract_id": doc["contract_id"],
            "payer": doc["accounts"][AGENT_ROLE_BY_ID[tx["agent_id"]]],
            "merchant": doc["accounts"][MERCHANT_ROLE_BY_ID[tx["merchant_id"]]],
            "amount": int(tx["amount"]),
            "nonce": row["nonce"],
        }
        assert _confirmed_payment(body, header, tx, **expected)
        for field in ("transaction", "ledger", "merchant", "amount", "contract_id", "approved", "nonce"):
            partial = {**row["receipt"], field: None}
            assert not _confirmed_payment({**body, "receipt": partial}, header, tx, **expected)
        assert not _confirmed_payment(body, "", tx, **expected)
        assert not _confirmed_payment({**body, "checks": []}, header, tx, **expected)
        assert not _confirmed_payment({**body, "checks": [{"ok": False}]}, header, tx, **expected)


@pytest.mark.parametrize("outcome", ["confirmed", "different", "no_ledger", "unavailable", "failed"])
def test_lost_send_acknowledgement_polls_the_journaled_hash_once(outcome):
    from types import SimpleNamespace

    from x402_demo.live_testnet import _Chain

    tx_hash = "ab" * 32
    events = []

    class OfflineServer:
        def prepare_transaction(self, tx):
            return SimpleNamespace(sign=lambda signer: None, hash_hex=lambda: tx_hash)

        def send_transaction(self, tx):
            events.append("send")
            raise TimeoutError("timed out after acceptance")

        def poll_transaction(self, digest, max_attempts):
            events.append(("poll", digest))
            if outcome == "unavailable":
                raise ConnectionError("offline")
            return SimpleNamespace(transaction_hash="00" * 32 if outcome == "different" else digest,
                                   status="FAILED" if outcome == "failed" else "SUCCESS",
                                   ledger=None if outcome == "no_ledger" else 123)

    chain = _Chain.__new__(_Chain)
    chain.server = OfflineServer()
    chain.transactions = []
    params = dict(kind="spend", label="sample", before_send=events.append)
    if outcome == "confirmed":
        assert chain.submit_tx(None, None, **params)["hash"] == tx_hash
    else:
        with pytest.raises(LiveDemoError, match=tx_hash) as error:
            chain.submit_tx(None, None, **params)
        assert error.value.code == ("tx_failed" if outcome == "failed" else "tx_unconfirmed")
        assert not chain.transactions
    assert events == [tx_hash, "send", ("poll", tx_hash)]
