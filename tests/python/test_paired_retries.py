"""Check the two published test arms separately from the outbid.sh completions."""
import json

import pytest

from scripts import paired_retries as trial


def test_pairs_and_exclusions(monkeypatch):
    checked = []
    monkeypatch.setattr(trial, "check_live", checked.extend)
    pairs = trial.verify()
    assert checked == []
    assert trial.verify(live=True) == pairs
    assert len(checked) == len({r["tx"] for r in checked}) == 32
    assert len(pairs) == 10
    assert sum(p["control_micros"] for p in pairs) == 36_000
    assert sum(p["gate_micros"] for p in pairs) == 18_000
    for p in pairs:
        amount = 5000 if p["seller"] == "api-xpay" else 1000
        assert (p["control_micros"], p["gate_micros"]) == (2 * amount, amount)
    excluded = json.loads(trial.FILE.read_bytes())["excluded"]["outbid.sh"]
    assert checked[-2:] == excluded and [r["micros"] for r in excluded] == [1000, 1000]
    assert set(r["tx"] for r in excluded).isdisjoint(
        r["tx"] for p in pairs for r in p["control"] + p["gate"])


def test_changed_snapshot_rejected(tmp_path, monkeypatch):
    changed = tmp_path / "changed.json"
    changed.write_bytes(trial.FILE.read_bytes().replace(b'"T1"', b'"T2"', 1))
    monkeypatch.setattr(trial, "FILE", changed)
    with pytest.raises(ValueError, match="snapshot"):
        trial.verify()


def test_one_attached_usdc_debit_from_publisher():
    row = trial.verify()[0]["control"][0]
    shared = dict(transactionHash=row["tx"], blockHash=row["block_hash"], blockNumber="0x3ace319")
    topics = [trial.TRANSFER, "0x" + trial.PAYER[2:].zfill(64), "0x" + row["recipient"][2:].zfill(64)]
    log = dict(shared, address=trial.USDC, topics=topics, data=f"0x{row['micros']:064x}",
               removed=False, logIndex=hex(row["log_index"]))
    receipt = dict(shared, status="0x1", logs=[log])
    assert trial.debit(row["tx"], receipt) == row
    for invalid in ({"status": "0x0"}, {"transactionHash": "wrong"}, {"blockHash": "wrong"},
                    {"logs": [log, log]}, {"logs": [dict(log, removed=True)]},
                    {"logs": [dict(log, address="other")]}, {"logs": [dict(log, topics=topics[::-1])]},
                    {"logs": [dict(log, topics=[trial.TRANSFER, topics[2], topics[1]])]}):
        with pytest.raises(ValueError):
            trial.debit(row["tx"], receipt | invalid)
    changed = receipt | {"logs": [dict(log, data=f"0x{999:064x}")]}
    assert trial.debit(row["tx"], changed) != row
