"""Interoperability checks for the two Stellar ScVal address variants."""

import json
from pathlib import Path

import pytest

from sorofence_core.merkle import MerkleAllowlist, address_to_xdr_bytes, compute_cosign_digest

ROOT = Path(__file__).resolve().parents[2]
ACCOUNT = "GDOVIFILHOH43F2EWSGAUIW2WDSVW2OUXYVNNCFWF5CBINW3O72AURFW"
CONTRACT = "CDSRYQ2FWO6UB74E5E2VMNP63DAP472T7AKAM62TVNNFOYD3VT7KKGZK"


def test_stellar_scval_reference_bytes():
    assert address_to_xdr_bytes(ACCOUNT).hex() == (
        "000000120000000000000000dd54150b3b8fcd9744b48c0a22dab0e55b69d4be2ad688b62f441436db77f40a"
    )
    assert address_to_xdr_bytes(CONTRACT).hex() == (
        "0000001200000001e51c4345b3bd40ff84e9355635fed8c0fe7f53f814067b53ab5a57607bacfea5"
    )
    assert address_to_xdr_bytes("가맹점") == "가맹점".encode()


def test_submission_addresses_match_stellar_sdk():
    sdk = pytest.importorskip("stellar_sdk")
    doc = json.loads((ROOT / "deploy/testnet-evidence.json").read_text(encoding="utf-8"))
    for address in [*doc["accounts"].values(), doc["contract_id"], doc["contract"]["token"]]:
        assert address_to_xdr_bytes(address) == sdk.Address(address).to_xdr_sc_val().to_xdr_bytes()


def test_rejects_mistyped_strkey_and_duplicate_lookup_keys():
    with pytest.raises(ValueError, match="checksum"):
        address_to_xdr_bytes(ACCOUNT[:-1] + "A")
    with pytest.raises(ValueError, match="duplicate"):
        MerkleAllowlist([(ACCOUNT, "first"), (ACCOUNT, "second")])


@pytest.mark.parametrize(("amount", "expiry"), [(1.25, 42), (True, 42), (1, 42.5), (1, 2**32), (2**127, 42)])
def test_cosign_fields_must_fit_their_integer_wire_types(amount, expiry):
    with pytest.raises(ValueError):
        compute_cosign_digest(contract=CONTRACT, agent="agent", merchant=ACCOUNT,
                              amount=amount, intent_hash=bytes(32), expiry_ledger=expiry)
