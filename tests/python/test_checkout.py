import json
import runpy
import shutil
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from scripts.receipts import checkout, orders, shop

ROOT = Path(__file__).resolve().parents[2]
MARKET = runpy.run_path(str(ROOT / "scripts/retry-evidence.py"))
COST = runpy.run_path(str(ROOT / "scripts/order-economics.py"))


def test_checkout_proves_disposable_payer_and_only_one_funding():
    doc, records = checkout.load()
    checkout.verify(doc, records)
    doc["shop"]["payer"] = doc["agent"]
    with pytest.raises(ValueError, match="Order link"):
        checkout.verify(doc, records)
    checkout.browser()


def test_checkout_trial_totals_and_rate():
    totals = COST["measure"]()
    assert totals["three_normal_orders"]["basic"] == 77684
    assert totals["three_normal_orders"]["optimized"] == 466791
    assert totals["work_per_three_orders"] == {
        "basic": {"owner_grants": 0, "agent_payments": 3, "runner_ms": 14242},
        "optimized": {"owner_grants": 3, "agent_payments": 3, "runner_ms": 38172},
    }
    assert totals == json.loads((ROOT / "docs/economics.json").read_bytes())
    assert [r["total"] for r in totals["three_requests"].values()] == [45078755, 30065023, 15204501]
    calc = COST["threshold"]
    rate = calc(15_000_000, 77684, 466791)
    assert round(rate * 100, 4) == Decimal("0.8647")
    assert round(calc(15_000_000, 77684, 466791, extra=1_000_000) * 100, 4) == Decimal("7.5313")
    assert calc(15_000_000, 77684, 466791, blocked=Decimal(".5")) == rate * 2
    assert calc(15_000_000, 77684, 466791, blocked=0) is None
    assert calc(15_000_000, 77684, 466791, extra=100) > rate
    with pytest.raises(ValueError):
        calc(0, 0, 1)


def test_external_incident_matches_both_receipts(tmp_path, monkeypatch):
    data = MARKET["load_base"]()
    data["receipts"][1]["transfer"]["data"] = "0x0"
    with pytest.raises(ValueError, match="USDC"):
        MARKET["verify"](data)
    changed = tmp_path / "receipts.json"
    changed.write_bytes(MARKET["FILE"].read_bytes() + b" ")
    monkeypatch.setitem(MARKET["load_base"].__globals__, "FILE", changed)
    with pytest.raises(ValueError, match="Base debit snapshot changed"):
        MARKET["load_base"]()


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required for WebAuthn verification")
def test_account_authorizations_follow_the_recorded_keys():
    import gzip

    verify = runpy.run_path(str(ROOT / "scripts/verify-registry-events.py"))["check_account"]
    records = json.loads(gzip.decompress((ROOT / "docs/account-calls.json.gz").read_bytes()))
    account = json.loads((ROOT / "deploy/current-webauthn-proof.json").read_bytes())["smart_account_v2"]
    verify(account, records=records)
    with pytest.raises(ValueError, match="authorization key"):
        verify(dict(account, owner_ed25519_pubkey_hex="00" * 32), records=records)
    with pytest.raises(ValueError, match="registered session"):
        verify(dict(account, session_ed25519_pubkey_hex="00" * 32), records=records)


def test_stellar_receipt_resume_cannot_start_a_purchase(tmp_path, monkeypatch):
    from scripts.receipts import runner

    calls = []
    def recover(order, out, *, buy):
        calls.append((order, out, buy))
        return {"transaction": "saved"}

    path = ROOT / "scripts/stellar-shop.py"
    output = tmp_path / "receipt.json"
    monkeypatch.setattr(runner, "run", recover)
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setattr(sys, "argv", [str(path), "--resume", "--out", str(output)])
    runpy.run_path(str(path), run_name="__main__")
    assert calls == [(shop.STELLAR, tmp_path / "receipt.json.vault", False)]
    assert json.loads(output.read_bytes()) == {"transaction": "saved"}
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--buy-testnet"])
    with pytest.raises(SystemExit) as conflict:
        runpy.run_path(str(path), run_name="__main__")
    assert conflict.value.code == 2 and len(calls) == 1


def test_shop_binds_the_result_to_the_signed_inner_payment():
    from stellar_sdk import xdr

    doc = checkout.load()[0]["shop"]
    result = xdr.TransactionResult.from_xdr(doc["result_xdr"])
    result.result.inner_result_pair.transaction_hash = xdr.Hash(bytes(32))
    doc["result_xdr"] = result.to_xdr()
    with pytest.raises(ValueError, match="inner transaction differs"):
        orders.verify_shop(doc)


def test_shop_requires_both_signatures():
    from stellar_sdk import TransactionBuilder

    verifier = orders
    doc = checkout.load()[0]["shop"]
    for role in ("fee", "payment"):
        env = TransactionBuilder.from_xdr(doc["envelope_xdr"], shop.NETWORK)
        signed = env if role == "fee" else env.transaction.inner_transaction_envelope
        signed.signatures.clear()
        with pytest.raises(ValueError):
            verifier.verify_shop(dict(doc, envelope_xdr=env.to_xdr(), transaction=env.hash_hex()))
