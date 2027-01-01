"""BN254 Zero-Knowledge Private Budget Prover & Verifier (SoroFence).

Implements a zero-trusted-setup, homomorphic Pedersen commitment + 12- or 16-bit
Cramer-Damgard-Schoenmakers (CDS) 1-out-of-2 Sigma OR-Proof over BN254 (alt_bn128),
using the wire format of ``contracts/sorofence-zk-budget/src/lib.rs``.
Python checks both branches independently. The contract batches them.

Security & Privacy Properties:
- **Zero Plaintext Budget On-Chain:** Only the 64-byte Pedersen commitment
  ``C_limit = limit_units * G + r_limit * H`` represents the daily limit.
  Payment amounts and cumulative spend remain public.
- **Homomorphic Spend Accounting:** On spend ``amount_units``, the contract
  computes ``C_rem = C_limit + (-new_spent_units) * G`` natively via BN254 G1
  arithmetic and checks ``sum(2^i * B_i) == C_rem`` in a single ``g1_msm`` call.
- **Zero Trusted Setup:** Nothing-up-my-sleeve generator ``H`` is derived
  deterministically via SHA-256 try-and-increment from
  ``b"SF_BN254_PEDERSEN_H_V1" || u32_be(4)`` with unknown discrete log
  ``log_G(H)``.
- **Non-Replayable Context Binding:** Every bit's Fiat-Shamir challenge binds
  ``contract || agent || merchant || intent_hash || utc_day || bit_index || C_limit || C_rem || B_i || A0_i || A1_i``.
"""

from __future__ import annotations

import hashlib
import secrets
import struct
from dataclasses import dataclass
from typing import Any

from .merkle import address_to_xdr_bytes

# BN254 (alt_bn128) base field modulus p and scalar field order r
BN254_P = 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47
BN254_R = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001

# Standard G1 generator G = (1, 2) and its negation -G = (1, p - 2)
BN254_G: tuple[int, int] = (1, 2)
BN254_NEG_G: tuple[int, int] = (1, BN254_P - 2)

# Nothing-up-my-sleeve Pedersen generator H (first valid curve point at ctr=4 from
# SHA-256(b"SF_BN254_PEDERSEN_H_V1" || u32_be(ctr)), even y)
BN254_H_SEED_DOMAIN = b"SF_BN254_PEDERSEN_H_V1"
BN254_H_CTR = 4
BN254_H: tuple[int, int] = (
    0x2A3690F7049A6B9185D112A2E5F45A2C7503960C318240146FEF907CC60E855E,
    0x105464F3EE0B8A9E8861DEA893C5D800DFA737C59AFFF1C7B26889E7265DAD04,
)

ZK_BIT_WIDTH = 16
ZK_MAX_UNITS = (1 << ZK_BIT_WIDTH) - 1  # 65,535 units
ZK_CHALLENGE_DOMAIN = b"SF_ZK_BIT_V1"

G1Point = tuple[int, int] | None  # None represents the point at infinity O


# ---------------------------------------------------------------------------
# Pure-stdlib BN254 G1 curve arithmetic (Jacobian coordinates for fast scalar mul)
# ---------------------------------------------------------------------------


def g1_is_on_curve(pt: G1Point) -> bool:
    """Return True iff ``pt`` is O or lies on y^2 = x^3 + 3 (mod p)."""
    if pt is None:
        return True
    x, y = pt
    if not (0 <= x < BN254_P and 0 <= y < BN254_P):
        return False
    return (y * y - (x * x * x + 3)) % BN254_P == 0


def g1_neg(pt: G1Point) -> G1Point:
    if pt is None:
        return None
    x, y = pt
    return (x, (-y) % BN254_P)


def _jac_double(X: int, Y: int, Z: int) -> tuple[int, int, int]:
    if Y == 0 or Z == 0:
        return (0, 1, 0)
    p = BN254_P
    A = (X * X) % p
    B = (Y * Y) % p
    C = (B * B) % p
    D = (2 * ((X + B) * (X + B) - A - C)) % p
    E = (3 * A) % p
    F = (E * E) % p
    X3 = (F - 2 * D) % p
    Y3 = (E * (D - X3) - 8 * C) % p
    Z3 = (2 * Y * Z) % p
    return (X3, Y3, Z3)


def _jac_add(P: tuple[int, int, int], Q: tuple[int, int, int]) -> tuple[int, int, int]:
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    if Z1 == 0:
        return Q
    if Z2 == 0:
        return P
    p = BN254_P
    Z1Z1 = (Z1 * Z1) % p
    Z2Z2 = (Z2 * Z2) % p
    U1 = (X1 * Z2Z2) % p
    U2 = (X2 * Z1Z1) % p
    S1 = (Y1 * Z2 * Z2Z2) % p
    S2 = (Y2 * Z1 * Z1Z1) % p
    if U1 == U2:
        if S1 != S2:
            return (0, 1, 0)
        return _jac_double(X1, Y1, Z1)
    H = (U2 - U1) % p
    I_val = (4 * H * H) % p
    J = (H * I_val) % p
    r_val = (2 * (S2 - S1)) % p
    V = (U1 * I_val) % p
    X3 = (r_val * r_val - J - 2 * V) % p
    Y3 = (r_val * (V - X3) - 2 * S1 * J) % p
    Z3 = (((Z1 + Z2) * (Z1 + Z2) - Z1Z1 - Z2Z2) * H) % p
    return (X3, Y3, Z3)


def _to_affine(J: tuple[int, int, int]) -> G1Point:
    X, Y, Z = J
    if Z == 0:
        return None
    p = BN254_P
    z_inv = pow(Z, p - 2, p)
    z2 = (z_inv * z_inv) % p
    z3 = (z2 * z_inv) % p
    return ((X * z2) % p, (Y * z3) % p)


def g1_add(P: G1Point, Q: G1Point) -> G1Point:
    if P is None:
        return Q
    if Q is None:
        return P
    return _to_affine(_jac_add((P[0], P[1], 1), (Q[0], Q[1], 1)))


_H_POWERS: list[tuple[int, int, int]] | None = None


def _get_h_powers() -> list[tuple[int, int, int]]:
    global _H_POWERS
    if _H_POWERS is None:
        cur = (BN254_H[0], BN254_H[1], 1)
        table = [cur]
        for _ in range(255):
            cur = _jac_double(*cur)
            table.append(cur)
        _H_POWERS = table
    return _H_POWERS


def g1_mul(pt: G1Point, scalar: int) -> G1Point:
    k = scalar % BN254_R
    if pt is None or k == 0:
        return None
    if pt == BN254_H:
        table = _get_h_powers()
        res = (0, 1, 0)
        idx = 0
        while k > 0:
            if k & 1:
                res = _jac_add(res, table[idx])
            k >>= 1
            idx += 1
        return _to_affine(res)
    res = (0, 1, 0)
    addend = (pt[0], pt[1], 1)
    while k > 0:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(*addend)
        k >>= 1
    return _to_affine(res)


def g1_to_bytes(pt: G1Point) -> bytes:
    """Serialize a BN254 G1 point as 64 big-endian bytes (Ethereum/Soroban format)."""
    if pt is None:
        return b"\x00" * 64
    return pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def g1_from_bytes(data: bytes) -> G1Point:
    """Deserialize 64 big-endian bytes into a validated BN254 G1 point."""
    if len(data) != 64:
        raise ValueError(f"expected 64 bytes for BN254 G1 point, got {len(data)}")
    if data[0] & 0xC0:
        raise ValueError("BN254 G1 flag bits must be unset")
    if data == b"\x00" * 64:
        return None
    x = int.from_bytes(data[:32], "big")
    y = int.from_bytes(data[32:], "big")
    pt = (x, y)
    if not g1_is_on_curve(pt):
        raise ValueError("point is not on BN254 G1 curve")
    return pt


def fr_to_bytes(scalar: int) -> bytes:
    return (scalar % BN254_R).to_bytes(32, "big")


def fr_from_bytes(data: bytes) -> int:
    if len(data) != 32:
        raise ValueError(f"expected 32 bytes for BN254 Fr scalar, got {len(data)}")
    value = int.from_bytes(data, "big")
    if value >= BN254_R:
        raise ValueError("Non-canonical BN254 scalar")
    return value


# ---------------------------------------------------------------------------
# Pedagogical / Deterministic Generator Verification
# ---------------------------------------------------------------------------


def derive_pedersen_h() -> tuple[int, int]:
    """Reproduce the public generator from the documented domain and counter."""
    for ctr in range(64):
        x = int.from_bytes(
            hashlib.sha256(BN254_H_SEED_DOMAIN + struct.pack(">I", ctr)).digest(),
            "big",
        ) % BN254_P
        rhs = (pow(x, 3, BN254_P) + 3) % BN254_P
        y = pow(rhs, (BN254_P + 1) // 4, BN254_P)
        if (y * y) % BN254_P == rhs:
            if y % 2 == 1:
                y = BN254_P - y
            return (x, y)
    raise RuntimeError("failed to derive BN254 Pedersen generator H")


# ---------------------------------------------------------------------------
# Pedersen Commitments & 12/16-Bit CDS Sigma OR-Proof
# ---------------------------------------------------------------------------


def _validate_limit(limit_units: int) -> None:
    if isinstance(limit_units, bool) or not isinstance(limit_units, int) or not 0 <= limit_units <= ZK_MAX_UNITS:
        raise ValueError(f"limit_units must be an integer in [0, {ZK_MAX_UNITS}]")


def commit_budget(limit_units: int, blinding: int | None = None) -> tuple[bytes, int]:
    """Commit to a hidden daily budget ``limit_units`` in ``[0, 65535]``.

    Returns ``(commitment_64_bytes, blinding_scalar)``.
    """
    _validate_limit(limit_units)
    if blinding is None:
        r_val = 1 + secrets.randbelow(BN254_R - 1)
    else:
        if type(blinding) is not int:
            raise ValueError("invalid blinding scalar")
        r_val = blinding % BN254_R
        if r_val == 0:
            raise ValueError("blinding scalar must be non-zero mod r")
    pt = g1_add(g1_mul(BN254_G, limit_units), g1_mul(BN254_H, r_val))
    return g1_to_bytes(pt), r_val


def _bit_challenge(
    *,
    contract: str,
    agent: str,
    merchant: str,
    intent_hash: bytes,
    day: int,
    bit_index: int,
    limit_commitment: bytes,
    c_rem: bytes,
    bit_commit: bytes,
    a0: bytes,
    a1: bytes,
) -> int:
    if not isinstance(intent_hash, (bytes, bytearray)) or len(intent_hash) != 32:
        raise ValueError("expected 32-byte intent_hash")
    h = hashlib.sha256()
    h.update(ZK_CHALLENGE_DOMAIN)
    h.update(address_to_xdr_bytes(contract))
    h.update(address_to_xdr_bytes(agent))
    h.update(address_to_xdr_bytes(merchant))
    h.update(intent_hash)
    h.update(struct.pack(">Q", int(day)))
    h.update(struct.pack(">I", int(bit_index)))
    h.update(limit_commitment)
    h.update(c_rem)
    h.update(bit_commit)
    h.update(a0)
    h.update(a1)
    return int.from_bytes(h.digest(), "big") % BN254_R


@dataclass(frozen=True)
class ZkBitProof:
    bit_commit: bytes  # 64B
    a0: bytes          # 64B
    a1: bytes          # 64B
    c0: bytes          # 32B
    s0: bytes          # 32B
    s1: bytes          # 32B

    def to_hex_dict(self) -> dict[str, str]:
        return {
            "bit_commit": self.bit_commit.hex(),
            "a0": self.a0.hex(),
            "a1": self.a1.hex(),
            "c0": self.c0.hex(),
            "s0": self.s0.hex(),
            "s1": self.s1.hex(),
        }

    @classmethod
    def from_hex_dict(cls, d: dict[str, str]) -> ZkBitProof:
        return cls(
            bit_commit=bytes.fromhex(d["bit_commit"]),
            a0=bytes.fromhex(d["a0"]),
            a1=bytes.fromhex(d["a1"]),
            c0=bytes.fromhex(d["c0"]),
            s0=bytes.fromhex(d["s0"]),
            s1=bytes.fromhex(d["s1"]),
        )


@dataclass(frozen=True)
class ZkRangeProof:
    bits: tuple[ZkBitProof, ...]

    def to_hex_dict(self) -> dict[str, Any]:
        return {
            "bit_width": len(self.bits),
            "bits": [b.to_hex_dict() for b in self.bits],
        }

    @classmethod
    def from_hex_dict(cls, d: dict[str, Any]) -> ZkRangeProof:
        # Contract XDR carries the vector alone. Local JSON may also declare its width.
        bits = d.get("bits") if isinstance(d, dict) else None
        if not isinstance(bits, (list, tuple)) or len(bits) not in (12, ZK_BIT_WIDTH):
            raise ValueError("Expected a vector of 12 or 16 bit proofs")
        width = d.get("bit_width", len(bits))
        if type(width) is not int or width != len(bits):
            raise ValueError("bit_width does not match the proof vector")
        return cls(bits=tuple(ZkBitProof.from_hex_dict(b) for b in bits))


def _deterministic_scalar(seed: bytes, label: bytes, idx: int) -> int:
    digest = hashlib.sha256(seed + label + struct.pack(">I", idx)).digest()
    val = int.from_bytes(digest, "big") % (BN254_R - 1)
    return val + 1


def prove_zk_budget_spend(
    *,
    contract: str,
    agent: str,
    merchant: str,
    intent_hash: bytes,
    day: int,
    limit_units: int,
    blinding: int,
    spent_before_units: int,
    spend_amount_units: int,
    deterministic_seed: bytes | None = None,
    bit_width: int = ZK_BIT_WIDTH,
) -> ZkRangeProof:
    """Generate a 12- or 16-bit BN254 ZK Range Proof proving
    ``spent_before_units + spend_amount_units <= limit_units``
    without revealing ``limit_units``.
    """
    if type(bit_width) is not int or bit_width not in (12, ZK_BIT_WIDTH):
        raise ValueError("Expected a 12- or 16-bit proof")
    max_units = (1 << bit_width) - 1
    _validate_limit(limit_units)
    if isinstance(day, bool) or not isinstance(day, int) or not 0 <= day < (1 << 64):
        raise ValueError("day must be an unsigned 64-bit integer")
    if isinstance(spend_amount_units, bool) or not isinstance(spend_amount_units, int) or spend_amount_units <= 0:
        raise ValueError("spend_amount_units must be positive")
    if isinstance(spent_before_units, bool) or not isinstance(spent_before_units, int) or spent_before_units < 0:
        raise ValueError("spent_before_units must be non-negative")
    new_spent = spent_before_units + spend_amount_units
    rem = limit_units - new_spent
    if rem < 0 or rem > max_units:
        raise ValueError(
            f"remaining budget {rem} outside provable range [0, {max_units}] "
            f"(limit={limit_units}, new_spent={new_spent})"
        )

    limit_commit_bytes, r_limit = commit_budget(limit_units, blinding)
    limit_pt = g1_from_bytes(limit_commit_bytes)
    c_rem_pt = g1_add(limit_pt, g1_mul(BN254_NEG_G, new_spent))
    c_rem_bytes = g1_to_bytes(c_rem_pt)

    def rand_scalar(label: bytes, idx: int) -> int:
        if deterministic_seed is not None:
            return _deterministic_scalar(deterministic_seed, label, idx)
        return 1 + secrets.randbelow(BN254_R - 1)

    # Solve the last blinding so sum(2^i * r_i) == r_limit (mod r)
    bit_blindings: list[int] = []
    weighted_sum = 0
    for i in range(bit_width - 1):
        ri = rand_scalar(b"r_bit", i)
        bit_blindings.append(ri)
        weighted_sum = (weighted_sum + (1 << i) * ri) % BN254_R

    inv_top = pow(1 << (bit_width - 1), BN254_R - 2, BN254_R)
    r_last = ((r_limit - weighted_sum) * inv_top) % BN254_R
    bit_blindings.append(r_last)

    bit_proofs: list[ZkBitProof] = []
    for i in range(bit_width):
        b_i = (rem >> i) & 1
        r_i = bit_blindings[i]
        b_pt = g1_add(g1_mul(BN254_G, b_i), g1_mul(BN254_H, r_i))
        b_bytes = g1_to_bytes(b_pt)

        w = rand_scalar(b"w_bit", i)
        if b_i == 0:
            c1 = rand_scalar(b"c_sim", i)
            s1 = rand_scalar(b"s_sim", i)
            a0_pt = g1_mul(BN254_H, w)
            b_minus_g = g1_add(b_pt, BN254_NEG_G)
            a1_pt = g1_add(g1_mul(BN254_H, s1), g1_neg(g1_mul(b_minus_g, c1)))
            a0_bytes = g1_to_bytes(a0_pt)
            a1_bytes = g1_to_bytes(a1_pt)
            e = _bit_challenge(
                contract=contract,
                agent=agent,
                merchant=merchant,
                intent_hash=intent_hash,
                day=day,
                bit_index=i,
                limit_commitment=limit_commit_bytes,
                c_rem=c_rem_bytes,
                bit_commit=b_bytes,
                a0=a0_bytes,
                a1=a1_bytes,
            )
            c0 = (e - c1) % BN254_R
            s0 = (w + c0 * r_i) % BN254_R
        else:
            c0 = rand_scalar(b"c_sim", i)
            s0 = rand_scalar(b"s_sim", i)
            a0_pt = g1_add(g1_mul(BN254_H, s0), g1_neg(g1_mul(b_pt, c0)))
            a1_pt = g1_mul(BN254_H, w)
            a0_bytes = g1_to_bytes(a0_pt)
            a1_bytes = g1_to_bytes(a1_pt)
            e = _bit_challenge(
                contract=contract,
                agent=agent,
                merchant=merchant,
                intent_hash=intent_hash,
                day=day,
                bit_index=i,
                limit_commitment=limit_commit_bytes,
                c_rem=c_rem_bytes,
                bit_commit=b_bytes,
                a0=a0_bytes,
                a1=a1_bytes,
            )
            c1 = (e - c0) % BN254_R
            s1 = (w + c1 * r_i) % BN254_R

        bit_proofs.append(
            ZkBitProof(
                bit_commit=b_bytes,
                a0=a0_bytes,
                a1=a1_bytes,
                c0=fr_to_bytes(c0),
                s0=fr_to_bytes(s0),
                s1=fr_to_bytes(s1),
            )
        )

    return ZkRangeProof(bits=tuple(bit_proofs))


def verify_zk_budget_proof(
    *,
    contract: str,
    agent: str,
    merchant: str,
    intent_hash: bytes,
    day: int,
    limit_commitment: bytes,
    new_spent_units: int,
    proof: ZkRangeProof,
) -> bool:
    """Verify a 12- or 16-bit BN254 ZK Range Proof with independent branch checks."""
    if (
        not isinstance(proof, ZkRangeProof)
        or not isinstance(proof.bits, (tuple, list))
        or not isinstance(limit_commitment, (bytes, bytearray))
        or len(proof.bits) not in (12, ZK_BIT_WIDTH)
        or isinstance(new_spent_units, bool)
        or not isinstance(new_spent_units, int)
        or not (0 <= new_spent_units <= 0xFFFFFFFF)
        or not isinstance(intent_hash, (bytes, bytearray))
        or len(intent_hash) != 32
        or isinstance(day, bool)
        or not isinstance(day, int)
        or not (0 <= day < (1 << 64))
    ):
        return False
    try:
        limit_pt = g1_from_bytes(limit_commitment)
    except ValueError:
        return False

    c_rem_pt = g1_add(limit_pt, g1_mul(BN254_NEG_G, new_spent_units))
    c_rem_bytes = g1_to_bytes(c_rem_pt)

    reconstructed: G1Point = None
    for i, bp in enumerate(proof.bits):
        if not isinstance(bp, ZkBitProof) or not all(isinstance(v, (bytes, bytearray)) for v in
                                                   (bp.bit_commit, bp.a0, bp.a1, bp.c0, bp.s0, bp.s1)):
            return False
        try:
            b_pt = g1_from_bytes(bp.bit_commit)
            a0_pt = g1_from_bytes(bp.a0)
            a1_pt = g1_from_bytes(bp.a1)
            c0 = fr_from_bytes(bp.c0)
            s0 = fr_from_bytes(bp.s0)
            s1 = fr_from_bytes(bp.s1)
        except ValueError:
            return False

        reconstructed = g1_add(reconstructed, g1_mul(b_pt, 1 << i))

        e = _bit_challenge(
            contract=contract,
            agent=agent,
            merchant=merchant,
            intent_hash=intent_hash,
            day=day,
            bit_index=i,
            limit_commitment=limit_commitment,
            c_rem=c_rem_bytes,
            bit_commit=bp.bit_commit,
            a0=bp.a0,
            a1=bp.a1,
        )
        c1 = (e - c0) % BN254_R

        # Branch 0: s0 * H == A0 + c0 * B_i
        if g1_mul(BN254_H, s0) != g1_add(a0_pt, g1_mul(b_pt, c0)):
            return False

        # Branch 1: s1 * H == A1 + c1 * (B_i - G)
        b_minus_g = g1_add(b_pt, BN254_NEG_G)
        if g1_mul(BN254_H, s1) != g1_add(a1_pt, g1_mul(b_minus_g, c1)):
            return False

    return reconstructed == c_rem_pt
