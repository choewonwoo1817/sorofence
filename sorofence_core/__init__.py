"""SoroFence core — reusable enforcement/audit building blocks.

SoroFence is a reference implementation of a three-layer enforcement stack for
delegated AI-agent payments and actions:

1. **Static layer** — ``guardlint`` (AST rules OG015–OG017) checks a delegated
   spend/execute contract for single-use nullifiers, expiry checks and
   intent/parameter binding *before* it is deployed.
2. **Runtime layer** — this package's :mod:`sorofence_core.capability` state
   machine (single-use capability + on-chain-style nonce nullifier + canonical
   intent commitment) with a tiny adapter protocol any runtime can implement.
   The Soroban contract ``OrbitGuardPolicy`` (``spend_with_capability``) is the
   reference adapter; :class:`sorofence_core.capability.InMemoryCapabilityLedger`
   is the executable Python mirror held to it by shared parity vectors.
3. **Verification & audit layer** — non-silent deny trails (``SpendDenied`` /
   ``CapabilityDenied`` events, ``deny_trail`` below), the x402 multi-RPC
   settlement cross-check, the reproducible red-team harness and the one-command
   judge verifier (``scripts/verify-submission.py``).

This package has **no third-party dependencies** (stdlib only) so the core
state machine and canonical intent commitment can be reused by a client, a
verifier, an MCP server, a console or another chain's adapter.
"""

from .capability import (
    CAPABILITY_DENY_REASONS,
    MAX_DELEGATION_DEPTH,
    Capability,
    CapabilityDecision,
    CapabilityError,
    CapabilityLedger,
    CircuitBreakerState,
    ConsumedNullifier,
    DelegationMeta,
    InMemoryCapabilityLedger,
    evaluate_capability_rules,
    run_capability_parity_vectors,
)
from .intent import (
    INTENT_FIELDS,
    Intent,
    IntentError,
    canonical_intent_json,
    intent_diff,
    intent_hash,
    intent_hash_bytes,
    normalize_intent,
)
from .merkle import (
    MAX_MERKLE_DEPTH,
    MerkleAllowlist,
    MerkleEntry,
    compute_cosign_digest,
    merkle_leaf,
    merkle_node,
    verify_merkle_proof,
)
from .policy import (
    DAY_SECONDS,
    DENY_REASONS,
    I128_MAX,
    I128_MIN,
    Decision,
    Policy,
    evaluate_rules,
)
from .zk_budget import (
    BN254_G,
    BN254_H,
    BN254_NEG_G,
    BN254_P,
    BN254_R,
    ZK_BIT_WIDTH,
    ZK_MAX_UNITS,
    ZkBitProof,
    ZkRangeProof,
    commit_budget,
    derive_pedersen_h,
    prove_zk_budget_spend,
    verify_zk_budget_proof,
)

__version__ = "9.0.0"

__all__ = [
    "__version__",
    "BN254_G",
    "BN254_H",
    "BN254_NEG_G",
    "BN254_P",
    "BN254_R",
    "CAPABILITY_DENY_REASONS",
    "DAY_SECONDS",
    "DENY_REASONS",
    "I128_MAX",
    "I128_MIN",
    "INTENT_FIELDS",
    "MAX_DELEGATION_DEPTH",
    "MAX_MERKLE_DEPTH",
    "ZK_BIT_WIDTH",
    "ZK_MAX_UNITS",
    "Capability",
    "CapabilityDecision",
    "CapabilityError",
    "CapabilityLedger",
    "CircuitBreakerState",
    "ConsumedNullifier",
    "Decision",
    "DelegationMeta",
    "InMemoryCapabilityLedger",
    "Intent",
    "IntentError",
    "MerkleAllowlist",
    "MerkleEntry",
    "Policy",
    "ZkBitProof",
    "ZkRangeProof",
    "canonical_intent_json",
    "commit_budget",
    "compute_cosign_digest",
    "derive_pedersen_h",
    "evaluate_capability_rules",
    "evaluate_rules",
    "intent_diff",
    "intent_hash",
    "intent_hash_bytes",
    "merkle_leaf",
    "merkle_node",
    "normalize_intent",
    "prove_zk_budget_spend",
    "run_capability_parity_vectors",
    "verify_merkle_proof",
    "verify_zk_budget_proof",
]
