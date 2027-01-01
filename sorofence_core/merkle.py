"""Merkle-Blind Private Merchant Allowlist & Tier-2 Co-Sign Digest helpers.

Mirrors the exact Soroban Protocol 30 SHA-256 preimages in
``contracts/orbitguard-policy/src/merkle.rs``:

1. **Merkle-Blind Private Allowlist (`SF_MERKLE_LEAF_V1` / `SF_MERKLE_NODE_V1`):**
   Stores a single 32-byte SHA-256 root on-chain (O(1) storage supporting up to
   ``2^20 = 1,048,576`` private merchants with zero plaintext vendor addresses
   exposed in ``get_policy()``). Each merchant receives a blinded leaf salt and
   an O(log N) sorted-pair inclusion proof verified on-chain inside ``spend_guarded``.

2. **Tier-2 Semantic Firewall Co-Signer (`SF_COSIGN_V1`):**
   Computes the exact 32-byte SHA-256 digest signed by an out-of-band Ed25519
   semantic firewall co-signer for spends above ``fast_lane_limit``:
   ``SHA-256(b"SF_COSIGN_V1" || contract.to_xdr || agent.to_xdr || merchant.to_xdr ||
   amount_be16 || intent_hash_32 || expiry_ledger_be4)``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from dataclasses import dataclass
from typing import Any

MAX_MERKLE_DEPTH = 20


def address_to_xdr_bytes(address: str) -> bytes:
    """Encode a Stellar G/C StrKey as ScVal::Address, or a local label as UTF-8.

    The core also runs without stellar-sdk. Installing it must not change the
    bytes used to build a merchant list or prepare a payment.
    """
    if not isinstance(address, str):
        raise TypeError("expected a Stellar address or a text label")
    if not re.fullmatch(r"[GC][A-Z2-7]{55}", address):
        return address.encode("utf-8")
    raw = base64.b32decode(address)
    if raw[-2:] != struct.pack("<H", binascii.crc_hqx(raw[:-2], 0)):
        raise ValueError("invalid Stellar StrKey checksum")
    payload = raw[1:-2]
    if raw[0] == 6 << 3:
        # SCV_ADDRESS, SC_ADDRESS_TYPE_ACCOUNT, PUBLIC_KEY_TYPE_ED25519.
        return struct.pack(">III", 18, 0, 0) + payload
    if raw[0] == 2 << 3:
        return struct.pack(">II", 18, 1) + payload
    raise ValueError("unsupported Stellar StrKey version")


def _bytes32(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        if len(value) != 32:
            raise ValueError(f"expected 32 bytes, got {len(value)}")
        return value
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return bytes.fromhex(value)
    if value.lower().startswith("0x") or len(value) == 64:
        raise ValueError("expected 64 hex digits without a prefix")
    return hashlib.sha256(value.encode("utf-8")).digest()


def merkle_leaf(merchant: str, leaf_salt: str | bytes) -> bytes:
    """Salted leaf hash matching ``OrbitGuardPolicy::verify_merkle_internal``."""
    h = hashlib.sha256()
    h.update(b"SF_MERKLE_LEAF_V1")
    h.update(address_to_xdr_bytes(merchant))
    h.update(_bytes32(leaf_salt))
    return h.digest()


def merkle_node(left: bytes, right: bytes) -> bytes:
    """Sorted-pair internal node hash matching ``OrbitGuardPolicy::verify_merkle_internal``."""
    a, b = (left, right) if left <= right else (right, left)
    h = hashlib.sha256()
    h.update(b"SF_MERKLE_NODE_V1")
    h.update(a)
    h.update(b)
    return h.digest()


def verify_merkle_proof(
    *,
    root: str | bytes,
    merchant: str,
    leaf_salt: str | bytes,
    proof: list[str] | list[bytes],
) -> bool:
    """Verify a salted sorted-pair SHA-256 Merkle inclusion proof."""
    if len(proof) > MAX_MERKLE_DEPTH:
        return False
    cur = merkle_leaf(merchant, leaf_salt)
    for sib in proof:
        cur = merkle_node(cur, _bytes32(sib))
    return cur == _bytes32(root)


@dataclass(frozen=True)
class MerkleEntry:
    merchant: str
    salt_hex: str
    leaf_hex: str


class MerkleAllowlist:
    """Private merchant allowlist compiled into a single 32-byte SHA-256 root."""

    def __init__(self, entries: list[tuple[str, str | bytes]]) -> None:
        if not entries:
            raise ValueError("MerkleAllowlist requires at least one merchant")
        if len(entries) > 1 << MAX_MERKLE_DEPTH:
            raise ValueError(f"MerkleAllowlist supports at most {1 << MAX_MERKLE_DEPTH} entries")
        self._entries: list[MerkleEntry] = []
        self._by_merchant: dict[str, int] = {}
        for idx, (merchant, salt) in enumerate(entries):
            if merchant in self._by_merchant:
                raise ValueError("duplicate merchant in MerkleAllowlist")
            salt_b = _bytes32(salt)
            leaf_b = merkle_leaf(merchant, salt_b)
            self._entries.append(
                MerkleEntry(merchant=merchant, salt_hex=salt_b.hex(), leaf_hex=leaf_b.hex())
            )
            self._by_merchant[merchant] = idx

        # Build binary Merkle layers bottom-up (duplicate odd tail node deterministically).
        layers: list[list[bytes]] = [[bytes.fromhex(e.leaf_hex) for e in self._entries]]
        while len(layers[-1]) > 1:
            prev = layers[-1]
            nxt: list[bytes] = []
            for i in range(0, len(prev), 2):
                left = prev[i]
                right = prev[i + 1] if i + 1 < len(prev) else prev[i]
                nxt.append(merkle_node(left, right))
            layers.append(nxt)
        self._layers = layers

    @property
    def root_hex(self) -> str:
        return self._layers[-1][0].hex()

    @property
    def depth(self) -> int:
        return len(self._layers) - 1

    @property
    def count(self) -> int:
        return len(self._entries)

    def proof_for(self, merchant: str) -> dict[str, Any]:
        """Generate the salted inclusion proof for ``merchant``."""
        if merchant not in self._by_merchant:
            raise KeyError(f"merchant not in private allowlist: {merchant}")
        idx = self._by_merchant[merchant]
        siblings: list[str] = []
        pos = idx
        for layer in self._layers[:-1]:
            sib_pos = pos ^ 1
            sib = layer[sib_pos] if sib_pos < len(layer) else layer[pos]
            siblings.append(sib.hex())
            pos //= 2
        entry = self._entries[idx]
        return {
            "merchant": merchant,
            "leaf_salt": entry.salt_hex,
            "leaf": entry.leaf_hex,
            "proof": siblings,
            "root": self.root_hex,
            "depth": self.depth,
        }


def compute_cosign_digest(
    *,
    contract: str,
    agent: str,
    merchant: str,
    amount: int,
    intent_hash: str | bytes,
    expiry_ledger: int,
) -> str:
    """Compute the exact 32-byte ``SF_COSIGN_V1`` digest verified by ``spend_guarded``."""
    if type(amount) is not int or not -(1 << 127) <= amount < (1 << 127):
        raise ValueError("amount must be a signed 128-bit integer")
    if type(expiry_ledger) is not int or not 0 <= expiry_ledger < (1 << 32):
        raise ValueError("expiry_ledger must be an unsigned 32-bit integer")
    pre = bytearray()
    pre.extend(b"SF_COSIGN_V1")
    pre.extend(address_to_xdr_bytes(contract))
    pre.extend(address_to_xdr_bytes(agent))
    pre.extend(address_to_xdr_bytes(merchant))
    pre.extend(amount.to_bytes(16, byteorder="big", signed=True))
    pre.extend(_bytes32(intent_hash))
    pre.extend(struct.pack(">I", expiry_ledger))
    return hashlib.sha256(bytes(pre)).hexdigest()
