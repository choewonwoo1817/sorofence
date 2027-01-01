"""Exercise the two-authorizations trial without submitting any payments."""
import pytest

from scripts.receipts import worker_race


def test_two_calls_one_payment():
    assert worker_race.verify(*worker_race.load()) == 250514


@pytest.mark.parametrize("field,source", [
    ("ledger", 1), ("source_account", 2), ("hash", 2), ("parameters", 0),
    ("asset_balance_changes", 2), ("result_xdr", 2), ("fee_charged", 1),
    ("envelope_xdr", 2),
])
def test_conflicting_receipts(field, source):
    rows, metadata = worker_race.load()
    rows[3][field] = rows[source][field]
    with pytest.raises(ValueError):
        worker_race.verify(rows, metadata)


def test_swapped_events():
    rows, metadata = worker_race.load()
    metadata[2], metadata[3] = metadata[3], metadata[2]
    with pytest.raises(ValueError, match="events or return"):
        worker_race.verify(rows, metadata)
