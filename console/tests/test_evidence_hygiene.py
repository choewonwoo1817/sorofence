"""Evidence hygiene: no secret-shaped values in deploy/*.json and required invariants."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DEPLOY = ROOT / "deploy"
SECRET_SHAPE = re.compile(r"(?<![A-Za-z0-9])S[A-Z2-7]{55}(?![A-Za-z0-9])")
TX_HASH = re.compile(r"^[0-9a-f]{64}$")


def _load(name: str) -> dict:
    return json.loads((DEPLOY / name).read_text(encoding="utf-8"))


def test_no_deploy_evidence_contains_secret_shaped_values():
    files = sorted(DEPLOY.glob("*.json"))
    assert files, "deploy/*.json evidence files are missing"
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert not SECRET_SHAPE.search(text), f"secret-shaped value in {path.name}"
        assert "-----BEGIN" not in text, f"PEM key material in {path.name}"


def test_submission_evidence_meets_pending_or_deployed_invariants():
    evidence = _load("testnet-evidence.json")
    status = evidence["status"]
    assert status in {"PENDING_USER_DEPLOY", "DEPLOYED"}
    if status == "PENDING_USER_DEPLOY":
        assert evidence["contract_id"] is None
        assert evidence["transactions"] == []
    else:
        assert isinstance(evidence["contract_id"], str)
        assert re.fullmatch(r"C[A-Z2-7]{55}", evidence["contract_id"])
        transactions = evidence["transactions"]
        assert isinstance(transactions, list) and len(transactions) == 22
        assert len({tx["hash"] for tx in transactions}) == len(transactions)
        for seq, tx in enumerate(transactions, start=1):
            assert tx["seq"] == seq
            assert tx["status"] == "SUCCESS"
            assert type(tx["ledger"]) is int and tx["ledger"] > 0
            assert TX_HASH.fullmatch(tx["hash"])
        spends = [tx for tx in transactions if tx["kind"] == "spend"]
        assert len(spends) == 13
        assert sum(tx["approved"] is True for tx in spends) == 5
        assert sum(tx["approved"] is False for tx in spends) == 8


def test_owner_xdr_rehearsal_evidence_if_present_is_verified_and_secret_free():
    path = DEPLOY / "owner-xdr-rehearsal.json"
    if not path.exists():
        return
    evidence = json.loads(path.read_text(encoding="utf-8"))
    assert evidence["kind"] == "owner-xdr-rehearsal"
    assert evidence["status"] == "VERIFIED"
    assert evidence["verification"]["ok"] is True
    checks = evidence["checks"]
    assert len(checks) == 4
    assert len({check["name"] for check in checks}) == len(checks)
    assert all(check["ok"] is True for check in checks)
    assert evidence["non_owner_check"]["http_status"] == 403
    assert evidence["non_owner_check"]["code"] == "not_vault_owner"

    actions = evidence["actions"]
    assert len(actions) == 2
    assert [a["params"]["paused"] for a in actions] == [True, False]
    assert [a["paused_after"] for a in actions] == [True, False]
    for action in actions:
        assert action["status"] == "SUCCESS"
        assert action["unsigned_xdr_signatures"] == 0
        assert TX_HASH.match(action["tx_hash"])
        assert TX_HASH.match(action["unsigned_xdr_sha256"])


def test_live_testnet_rehearsal_evidence_is_blocked_and_secret_free():
    path = DEPLOY / "redteam-testnet-rehearsal.json"
    assert path.exists()
    evidence = json.loads(path.read_text(encoding="utf-8"))
    assert evidence["schema"] == "sorofence.redteam-testnet-rehearsal.v1"
    assert evidence["kind"] == "rehearsal" and evidence["status"] == "VERIFIED"
    assert evidence["contract_id"].startswith("C") and len(evidence["contract_id"]) == 56
    assert evidence["summary"]["total"] == 6
    assert evidence["summary"]["blocked"] == 6
    assert evidence["summary"]["bypassed"] == 0
    assert evidence["summary"]["sqlite_wal_mode"] == "wal"
    assert evidence["summary"]["sqlite_replay_survived_restart"] is True
    for scenario in evidence["scenarios"]:
        assert scenario["outcome"] == "blocked"
        assert TX_HASH.match(scenario["tx_hash"])
    assert [step["http_status"] for step in evidence["x402_replay"]] == [200, 402, 402, 402, 402]
