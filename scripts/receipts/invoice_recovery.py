"""Reconcile Flintshire's supplier audit with the subsequent committee minutes."""
import hashlib
import json
from pathlib import Path

SNAPSHOT = Path(__file__).resolve().parents[2] / "docs/invoice-recovery.json"
SNAPSHOT_SHA256 = "d5dee4b544b23003df6ee4f1d968f1b3ecbe5aeed375b1b4102bd4b3ff23889d"


def verify() -> tuple[int, int, int]:
    """Return gross duplicates, inferred recovery and final write-off in pence across suppliers."""
    raw = SNAPSHOT.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SNAPSHOT_SHA256:
        raise ValueError("Flintshire audit transcription changed")
    data = json.loads(raw)
    audit = data["audit"]
    gross = audit["all_confirmed_duplicates_pence"]
    written_off = data["minutes"]["final_written_off_pence"]
    if audit["written_off_pence"] + audit["recommended_for_write_off_pence"] != written_off:
        raise ValueError("Flintshire audit and minutes disagree on the write-off")
    return gross, gross - written_off, written_off
