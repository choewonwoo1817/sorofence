import hashlib
import json

import pytest

from scripts.receipts import invoice_recovery


def test_recovery_covers_all_reviewed_suppliers():
    gross, recovered, written_off = invoice_recovery.verify()
    assert (gross, recovered, written_off) == (37_358_063, 37_316_413, 41_650)
    assert gross == recovered + written_off
    data = json.loads(invoice_recovery.SNAPSHOT.read_bytes())
    contractor = data["audit"]["contractor"]
    assert contractor["duplicate_pence"] == 18_034_322
    assert contractor["received"] == ["2017-03-20", "2017-03-23"]
    assert "written_off_pence" not in contractor
    assert "recovered_pence" not in contractor


def test_snapshot_and_reconciliation_are_checked_separately(tmp_path, monkeypatch):
    data = json.loads(invoice_recovery.SNAPSHOT.read_bytes())
    data["minutes"]["final_written_off_pence"] = 26_500
    changed = tmp_path / "audit.json"
    changed.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(invoice_recovery, "SNAPSHOT", changed)
    with pytest.raises(ValueError, match="transcription changed"):
        invoice_recovery.verify()
    monkeypatch.setattr(invoice_recovery, "SNAPSHOT_SHA256", hashlib.sha256(changed.read_bytes()).hexdigest())
    with pytest.raises(ValueError, match="write-off"):
        invoice_recovery.verify()
