"""Unit tests for BN254 Zero-Knowledge Private Budget Prover & Verifier."""

from __future__ import annotations

import hashlib
import time

import pytest

from sorofence_core.zk_budget import (
    BN254_G,
    BN254_H,
    BN254_NEG_G,
    ZK_BIT_WIDTH,
    ZK_MAX_UNITS,
    ZkBitProof,
    ZkRangeProof,
    commit_budget,
    derive_pedersen_h,
    g1_add,
    g1_is_on_curve,
    prove_zk_budget_spend,
    verify_zk_budget_proof,
)

CONTRACT = "CBKOS7NL7KKKOFIISJDCRQRYWOB72YE5JNCTPE7JEL7WUS5MOUJ2PXQY"
AGENT = "GCTPY5GHHAAACNJ6MRJZWMJIVXRK2QAHDFWFRJVPI7R67XKXNPWDXHMQ"
MERCHANT = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7"
INTENT_HASH = hashlib.sha256(b"sorofence-zk-budget-intent-v9").digest()
DAY = 20814


def test_generators_on_curve_and_h_nothing_up_my_sleeve() -> None:
    assert g1_is_on_curve(BN254_G)
    assert g1_is_on_curve(BN254_NEG_G)
    assert g1_is_on_curve(BN254_H)
    assert g1_add(BN254_G, BN254_NEG_G) is None
    assert derive_pedersen_h() == BN254_H


@pytest.mark.parametrize("value", [True, 10.5, "100", -1, ZK_MAX_UNITS + 1])
def test_budget_limit_requires_whole_units(value) -> None:
    with pytest.raises(ValueError, match="limit_units"):
        commit_budget(value)
    with pytest.raises(ValueError, match="limit_units"):
        _demo_spend(value, DAY)


def _demo_spend(limit: int, day: int) -> ZkRangeProof:
    return prove_zk_budget_spend(
        contract=CONTRACT, agent=AGENT, merchant=MERCHANT, intent_hash=INTENT_HASH,
        day=day, limit_units=limit, blinding=123, spent_before_units=0, spend_amount_units=1,
    )


@pytest.mark.parametrize("day", [True, 1.5, "1", -1, 1 << 64])
def test_budget_day_requires_unsigned_integer(day) -> None:
    with pytest.raises(ValueError, match="day"):
        _demo_spend(100, day)


def test_valid_multi_spend_sequence_including_exact_zero_remainder() -> None:
    # Hidden daily budget = 100 units (10.0 XLM at 0.1 XLM/unit)
    blinding = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    limit_commit, r = commit_budget(100, blinding)

    # Spend 1: 40 units (rem = 60)
    t0 = time.perf_counter()
    p1 = prove_zk_budget_spend(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=DAY,
        limit_units=100,
        blinding=r,
        spent_before_units=0,
        spend_amount_units=40,
        deterministic_seed=b"test-seed-1",
    )
    prove_ms = (time.perf_counter() - t0) * 1000.0
    assert len(p1.bits) == ZK_BIT_WIDTH
    assert prove_ms < 5000.0
    assert verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=40,
        proof=p1,
    )

    # Spend 2: 50 units (total = 90, rem = 10)
    intent2 = hashlib.sha256(b"intent-2").digest()
    p2 = prove_zk_budget_spend(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=intent2,
        day=DAY,
        limit_units=100,
        blinding=r,
        spent_before_units=40,
        spend_amount_units=50,
    )
    assert verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=intent2,
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=90,
        proof=p2,
    )

    # Spend 3: exact remaining 10 units (total = 100, rem = 0)
    intent3 = hashlib.sha256(b"intent-3").digest()
    p3 = prove_zk_budget_spend(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=intent3,
        day=DAY,
        limit_units=100,
        blinding=r,
        spent_before_units=90,
        spend_amount_units=10,
    )
    assert verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=intent3,
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=100,
        proof=p3,
    )

    # Spend 4: over-budget 1 unit (101 > 100) cannot be proven
    with pytest.raises(ValueError, match="outside provable range"):
        prove_zk_budget_spend(
            contract=CONTRACT,
            agent=AGENT,
            merchant=MERCHANT,
            intent_hash=INTENT_HASH,
            day=DAY,
            limit_units=100,
            blinding=r,
            spent_before_units=100,
            spend_amount_units=1,
        )


def test_overbudget_replay_and_tamper_rejected() -> None:
    limit_commit, r = commit_budget(100, 999999999999999999)
    valid = prove_zk_budget_spend(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=DAY,
        limit_units=100,
        blinding=r,
        spent_before_units=0,
        spend_amount_units=40,
        deterministic_seed=b"tamper-test",
    )

    # 1. Replaying proof for an over-budget spend (110 > 100) fails
    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=110,
        proof=valid,
    )

    # 2. Wrong merchant binding fails
    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant="GBAVV6EJLRLPWJAUZUMK2FJRIRBOKJQBO64HUU5DSYLEYUD76254HBW7",  # Testnet compute merchant
        intent_hash=INTENT_HASH,
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=40,
        proof=valid,
    )

    # 3. Wrong intent hash binding fails
    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=hashlib.sha256(b"tampered-intent").digest(),
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=40,
        proof=valid,
    )

    # 4. Wrong day binding fails
    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=DAY + 1,
        limit_commitment=limit_commit,
        new_spent_units=40,
        proof=valid,
    )

    # 5. Tampered scalar s0 in bit 0 fails
    b0 = valid.bits[0]
    bad_s0 = bytes([b0.s0[0] ^ 0x01]) + b0.s0[1:]
    tampered = ZkRangeProof(
        bits=(
            ZkBitProof(
                bit_commit=b0.bit_commit,
                a0=b0.a0,
                a1=b0.a1,
                c0=b0.c0,
                s0=bad_s0,
                s1=b0.s1,
            ),
            *valid.bits[1:],
        )
    )
    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=40,
        proof=tampered,
    )

    # 6. Off-curve forged point fails cleanly (returns False, never crashes)
    bad_point = bytes([0x01]) + b"\x00" * 63
    forged = ZkRangeProof(
        bits=(
            ZkBitProof(
                bit_commit=bad_point,
                a0=b0.a0,
                a1=b0.a1,
                c0=b0.c0,
                s0=b0.s0,
                s1=b0.s1,
            ),
            *valid.bits[1:],
        )
    )
    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=40,
        proof=forged,
    )

    # 7. Modular wrap-around (new_spent_units = BN254_R + 40) and malformed intent/day must fail cleanly!
    from sorofence_core.zk_budget import BN254_R

    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=BN254_R + 40,
        proof=valid,
    )
    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=b"too-short",
        day=DAY,
        limit_commitment=limit_commit,
        new_spent_units=40,
        proof=valid,
    )
    assert not verify_zk_budget_proof(
        contract=CONTRACT,
        agent=AGENT,
        merchant=MERCHANT,
        intent_hash=INTENT_HASH,
        day=-1,
        limit_commitment=limit_commit,
        new_spent_units=40,
        proof=valid,
    )

    # 7. Round-trip hex dict serialization
    rt = ZkRangeProof.from_hex_dict(valid.to_hex_dict())
    assert rt == valid
    assert ZK_MAX_UNITS == 65_535


@pytest.mark.parametrize(("width", "units"), [(12, 4095), (16, 65_535)])
def test_budget_proof_width_boundaries(width, units):
    params = dict(contract=CONTRACT, agent=AGENT, merchant=MERCHANT, intent_hash=INTENT_HASH, day=DAY)
    limit, blind = commit_budget(units, 123)
    proof = prove_zk_budget_spend(**params, limit_units=units, blinding=blind, spent_before_units=0,
                                  spend_amount_units=1, bit_width=width)
    assert len(proof.bits) == width
    wire = proof.to_hex_dict()
    assert ZkRangeProof.from_hex_dict(wire) == proof
    assert ZkRangeProof.from_hex_dict({"bits": wire["bits"]}) == proof
    for wrong in (28 - width, str(width), float(width), None):
        with pytest.raises(ValueError, match="bit_width"):
            ZkRangeProof.from_hex_dict({**wire, "bit_width": wrong})
    with pytest.raises(ValueError, match="vector"):
        ZkRangeProof.from_hex_dict({"bits": wire["bits"][:-1]})
    assert verify_zk_budget_proof(**params, limit_commitment=limit, new_spent_units=1, proof=proof)
    with pytest.raises(ValueError, match="bit proof"):
        prove_zk_budget_spend(**params, limit_units=units, blinding=blind, spent_before_units=0,
                              spend_amount_units=1, bit_width=width - 1)


def test_scalar_encoding_matches_the_contract():
    from sorofence_core.zk_budget import BN254_R, fr_from_bytes

    assert fr_from_bytes((BN254_R - 1).to_bytes(32, "big")) == BN254_R - 1
    for value in (BN254_R, BN254_R + 1, 2**256 - 1):
        with pytest.raises(ValueError, match="canonical"):
            fr_from_bytes(value.to_bytes(32, "big"))
