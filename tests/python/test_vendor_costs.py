import json

import pytest

from scripts import vendor_costs as costs


def test_cumulative_recovery_and_independent_examples():
    records = costs.public_records(costs.load())
    assert records["dhs"]["later_recovered_cents"] - records["dhs"]["first_recovered_cents"] == 4_060_679
    assert records["dhs_principal_after_recovery_cents"] == 0
    assert records["modeled_stable_id_wrong_recipient_cents"] == 8_111_690
    assert records["essex_note_shortfall_cents"] == 51_441
    assert records["uk_outstanding_pence_at_report"] == 13_363_700
    assert records["virginia_mixed_recovery_fee_cents"] == 6_095_000


def test_both_sellers_accept_the_same_payment_id_but_the_order_matches_only_one():
    rows = costs.load()["vendors"]
    for rotate in (False, True):
        result = costs.replay(rows, rotate=rotate)
        assert result["payment_id"] == ([1, 1] if rotate else [1, 0]) * 3 + [1, 1] * 2
        assert result["shared_db"] == [1, 0] * 3 + [0, 1] * 2


def test_changed_transcription_rejected(monkeypatch, tmp_path):
    path = tmp_path / "recovery.json"
    path.write_bytes(costs.FILE.read_bytes().replace(b"2847471", b"2847472"))
    monkeypatch.setattr(costs, "FILE", path)
    with pytest.raises(ValueError, match="transcription"):
        costs.load()


def test_fee_proxy_and_refund_sign_change():
    fees = costs.verified_fees(costs.load())
    assert costs.trial(fees, 0, 0) == {"vs_payment_id": 14_860_522, "vs_shared_db": -153_210}
    assert costs.trial(fees, 100, 0) == {"vs_payment_id": -139_478, "vs_shared_db": -153_210}
    assert costs.trial(fees, 100, -153_210) == {"vs_payment_id": 13732, "vs_shared_db": 0}
    changed = costs.load()
    changed["fees"]["single_stroops"] += 1
    with pytest.raises(ValueError, match="Fee snapshot"):
        costs.verified_fees(changed)


@pytest.mark.parametrize("rate", [-1, 101, 0.5, True])
def test_bad_refund_rejected(rate):
    with pytest.raises(ValueError):
        costs.trial(costs.load()["fees"], rate, 0)


def example():
    return json.loads(costs.FILE.with_name("vendor-expenses.example.json").read_bytes())


def test_time_and_fees_are_charged_once_in_cents():
    expenses = example()
    assert costs.expense_delta(expenses, 3596) == {"vs_payment_id": -30, "vs_shared_db": -150}
    expenses["vault"]["staff_seconds"] = 0
    expenses["payment_id"]["recovery_fees_cents"] = 34
    expenses["shared_db"]["other_cents"] = 8
    expenses["vault"]["payment_fees_cents"] = 10
    assert costs.expense_delta(expenses, 3596) == {"vs_payment_id": 144, "vs_shared_db": -2}


@pytest.mark.parametrize("value", [-1, None, True, 1.1, "10"])
def test_unknown_expenses_cannot_be_silently_zero(value):
    data = example()
    data["shared_db"]["other_cents"] = value
    with pytest.raises(ValueError):
        costs.expense_delta(data, 3596)


def test_missing_arms_fail():
    data = example()
    del data["payment_id"]
    with pytest.raises(ValueError):
        costs.expense_delta(data, 3596)
