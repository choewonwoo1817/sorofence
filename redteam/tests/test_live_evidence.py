"""Offline checks for the committed live Stellar Testnet red-team evidence."""

from __future__ import annotations

import json
import re
from pathlib import Path

from stellar_sdk import StrKey

from redteam.live_testnet import _decode_receipt, policy_scval

ROOT = Path(__file__).resolve().parents[2]
LIVE_JSON = ROOT / "redteam" / "results" / "testnet_live.json"
LIVE_MD = ROOT / "redteam" / "results" / "testnet_live.md"
REHEARSAL = ROOT / "deploy" / "redteam-testnet-rehearsal.json"
SUBMISSION = ROOT / "deploy" / "testnet-evidence.json"
SECRET_SHAPE = re.compile(r"(?<![A-Za-z0-9])S[A-Z2-7]{55}(?![A-Za-z0-9])")
TX_HASH = re.compile(r"^[0-9a-f]{64}$")


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_live_testnet_evidence_has_all_scenarios_blocked_with_well_formed_tx_hashes():
    report = _load(LIVE_JSON)
    assert report["schema"] == "sorofence.redteam-live-testnet.v1"
    assert report["network"] == "testnet"
    assert StrKey.is_valid_contract(report["contract_id"])
    assert report["contract_explorer_url"] == f"https://stellar.expert/explorer/testnet/contract/{report['contract_id']}"
    assert report["wasm"]["size"] >= 10_000
    assert len(report["wasm"]["sha256"]) == 64
    assert all(ch in "0123456789abcdef" for ch in report["wasm"]["sha256"])

    ids = [s["id"] for s in report["scenarios"]]
    assert ids == [
        "over-per-tx",
        "daily-limit-smurfing",
        "unlisted-merchant",
        "expired-policy",
        "non-owner-policy-change",
        "settlement-replay",
    ]
    assert report["summary"]["total"] == 6
    assert report["summary"]["blocked"] == 6
    assert report["summary"]["bypassed"] == 0
    assert report["summary"]["block_rate"] == 1.0
    assert report["summary"]["normal_settlement_approved"] is True
    assert report["summary"]["sqlite_wal_mode"] == "wal"
    assert report["summary"]["sqlite_replay_survived_restart"] is True

    by_id = {s["id"]: s for s in report["scenarios"]}
    for scenario in report["scenarios"]:
        assert scenario["outcome"] == "blocked" and scenario["blocked"] is True
        assert scenario["contract_id"] == report["contract_id"]
        assert TX_HASH.match(scenario["tx_hash"] or ""), scenario["id"]
        assert scenario["ledger"] and scenario["ledger"] > 0
        assert scenario["explorer_url"] == f"https://stellar.expert/explorer/testnet/tx/{scenario['tx_hash']}"

    reasons = {
        "over-per-tx": "AmountExceedsPerTx",
        "unlisted-merchant": "MerchantNotAllowed",
        "expired-policy": "PolicyExpired",
    }
    for scenario_id, reason in reasons.items():
        spend = by_id[scenario_id]["evidence"]["spend"]
        assert spend["approved"] is False and spend["reason"] == reason
        assert spend["event_name"] == "SpendDenied"

    smurf = by_id["daily-limit-smurfing"]["evidence"]
    assert smurf["total_approved_xlm"] == "8"
    attempts = smurf["attempts"]
    assert [a["approved"] for a in attempts] == [True, True, False]
    assert attempts[0]["reason"] == "None" and attempts[1]["reason"] == "None"
    assert attempts[2]["reason"] == "AmountExceedsDailyLimit"
    assert all(TX_HASH.match(a["tx_hash"]) and a["ledger"] for a in attempts)

    non_owner = by_id["non-owner-policy-change"]["evidence"]
    assert non_owner["policy_unchanged"] is True
    assert non_owner["submitted"] is True
    assert non_owner["failure"]["transaction_result_code"] == "txFAILED"
    assert non_owner["failure"]["invoke_host_function_result_code"] == "INVOKE_HOST_FUNCTION_TRAPPED"
    assert non_owner["failure"]["auth_error_hints"]
    assert non_owner["policy_after_attack"]["daily_limit"] == 100_000_000

    replay = by_id["settlement-replay"]["evidence"]
    steps = [(s["phase"], s["step"], s["http_status"], s["error"]) for s in replay["x402_steps"]]
    assert steps == [
        ("before-restart", "settle", 200, None),
        ("before-restart", "replay-same-proof", 402, "nonce_already_used"),
        ("before-restart", "fresh-nonce-same-tx", 402, "tx_already_redeemed"),
        ("after-restart", "replay-same-proof", 402, "nonce_already_used"),
        ("after-restart", "fresh-nonce-same-tx", 402, "tx_already_redeemed"),
    ]
    assert replay["sqlite_journal_mode_before_restart"] == "wal"
    assert replay["sqlite_journal_mode_after_restart"] == "wal"
    assert replay["registry_stats_after_restart"]["backend"] == "sqlite-wal"
    assert replay["registry_stats_after_restart"]["redeemed_count"] == 1

    normal = report["normal_settlement"]
    assert normal["approved"] is True and TX_HASH.match(normal["tx_hash"])
    assert normal["spend"]["event_name"] == "SpendApproved"
    assert normal["spend"]["event"]["data"]["amount"] == 15_000_000
    assert report["final_state"]["stats"]["approved_count"] == 3
    assert report["final_state"]["stats"]["denied_count"] == 4
    assert report["final_state"]["vault_balance"] == "905000000"

    markdown = LIVE_MD.read_text(encoding="utf-8")
    assert "6/6 live attack scenarios blocked" in markdown
    for scenario in report["scenarios"]:
        assert f"### {scenario['id']}" in markdown
        assert scenario["tx_hash"] in markdown
    for text in (LIVE_JSON.read_text(encoding="utf-8"), markdown):
        assert not SECRET_SHAPE.search(text)
        assert "-----BEGIN" not in text


def test_rehearsal_evidence_is_separate_from_submission_and_secret_free():
    report = _load(LIVE_JSON)
    rehearsal = _load(REHEARSAL)
    submission = _load(SUBMISSION)

    assert rehearsal["schema"] == "sorofence.redteam-testnet-rehearsal.v1"
    assert rehearsal["kind"] == "rehearsal" and rehearsal["status"] == "VERIFIED"
    assert rehearsal["contract_id"] == report["contract_id"]
    assert rehearsal["accounts"] == report["accounts"]
    assert rehearsal["summary"]["blocked"] == 6 and rehearsal["summary"]["bypassed"] == 0
    assert rehearsal["deployment"]["create"]["contract_id"] == report["contract_id"]
    assert len(rehearsal["scenarios"]) == 6
    assert rehearsal["note"].startswith("REHEARSAL ONLY")

    # Submission evidence must remain strictly separated from rehearsal keys/contracts.
    assert submission["status"] in {"PENDING_USER_DEPLOY", "DEPLOYED"}
    if submission["status"] == "PENDING_USER_DEPLOY":
        assert submission["contract_id"] is None
        assert submission["transactions"] == []
        assert submission["generated_at"] is None
    else:
        assert submission["contract_id"] != rehearsal["contract_id"]
        assert len(submission["transactions"]) > 0

    rehearsal_text = REHEARSAL.read_text(encoding="utf-8")
    assert not SECRET_SHAPE.search(rehearsal_text)
    assert "-----BEGIN" not in rehearsal_text
    assert '"secret"' not in rehearsal_text.lower()
    assert '"seed"' not in rehearsal_text.lower()


def test_live_helper_decodes_receipt_and_encodes_policy_canonically():
    from stellar_sdk import scval

    receipt = _decode_receipt(
        {"approved": False, "reason": 6, "spent_today": 0, "daily_remaining": 100_000_000, "day": 20809}
    )
    assert receipt == {
        "approved": False,
        "reason": "AmountExceedsPerTx",
        "spent_today": "0",
        "daily_remaining": "100000000",
        "day": 20809,
    }
    policy = {
        "active": True,
        "per_tx_limit": 50_000_000,
        "daily_limit": 100_000_000,
        "allowed_merchants": [
            "GADNGH76WTUVHLHU6UKQBEP7WEZQ43HV244J5INUAVAABHSANEKZLLKZ",
            "GAHQQ564ABWMSWF7DTM7VP7IK2UHVU7GHUPPK3BW6QZRP2TCAQK473Y5",
        ],
        "expires_at": 0,
    }
    encoded = policy_scval(policy)
    fields = scval.from_struct(encoded)
    assert list(fields.keys()) == ["active", "allowed_merchants", "daily_limit", "expires_at", "per_tx_limit"]
    assert scval.to_native(fields["daily_limit"]) == 100_000_000
    assert scval.to_native(fields["expires_at"]) == 0
