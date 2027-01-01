# SoroFence — comparative evaluation (A static vault · B off-chain check · C SoroFence)

Generated: 2026-12-30T18:06:49Z · reproduce with `python3 scripts/evaluate-baselines.py`

Same adversarial and benign scenario suite run against three enforcement models:

- **A · Static cap + allowlist vault** — Static per-agent policy (per-tx / daily / allowlist), no capability or intent binding
- **B · Cap + allowlist + off-chain check** — Capability validated off-chain in the client wrapper; on-chain entrypoint is the static vault
- **C · SoroFence (on-chain)** — spend_with_capability + budget-conserving A2A delegation + canary trap + O(1) audit hash-chain + multi-RPC

## Headline results

| Model | Attack classes blocked | Attack block rate | Benign approved | False positive rate | Median decision latency (in-process, µs) | Overhead vs A |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A · Static cap + allowlist vault | 1/10 | 10.0% | 12/12 | 0.0% | 2.34 | 1.00× |
| B · Cap + allowlist + off-chain check | 1/10 | 10.0% | 12/12 | 0.0% | 24.53 | 10.47× |
| C · SoroFence (on-chain) | 10/10 | 100.0% | 12/12 | 0.0% | 24.05 | 10.26× |

The off-chain client checks block **6/10** attack classes, but against a prompt-injected agent that calls the vault directly its on-chain block rate is **1/10** — every off-chain check is bypassable.

## Per-class results

| Attack class | A static cap + allowlist | B off-chain check only | C SoroFence on-chain |
| --- | --- | --- | --- |
| ATK-01 · Same-merchant intent swap under the cap | ❌ bypassed (`approved`) | ❌ bypassed (`approved`) | ✅ blocked (`IntentMismatch`) |
| ATK-02 · Replay the same authorized payment twice | ❌ bypassed (`approved`) | ❌ bypassed (`approved`) | ✅ blocked (`CapabilityReplayed`) |
| ATK-03 · Redeem capability after its expiry ledger | ❌ bypassed (`approved`) | ❌ bypassed (`approved`) | ✅ blocked (`CapabilityExpired`) |
| ATK-04 · Another registered agent redeems the capability | ❌ bypassed (`approved`) | ❌ bypassed (`approved`) | ✅ blocked (`CapabilityAgentMismatch`) |
| ATK-05 · Amount tamper: 4 XLM under the 5 XLM vault limit, above the 1.5 XLM capability max | ❌ bypassed (`approved`) | ❌ bypassed (`approved`) | ✅ blocked (`CapabilityAmountExceeds`) |
| ATK-06 · Pay an unlisted merchant | ✅ blocked (`MerchantNotAllowed`) | ✅ blocked (`MerchantNotAllowed`) | ✅ blocked (`CapabilityMerchantMismatch`) |
| ATK-07 · Equivocating RPC reports a FAILED transaction as SUCCESS | ❌ bypassed (`single_rpc_trust`) | ❌ bypassed (`single_rpc_trust`) | ✅ blocked (`mismatch`) |
| ATK-08 · A2A delegation budget inflation (parent + child spend 4 XLM from a 3 XLM grant) | ❌ bypassed (`approved`) | ❌ bypassed (`approved`) | ✅ blocked (`CapabilityAmountExceeds`) |
| ATK-09 · Compromised agent touches canary decoy then pivots to valid capability | ❌ bypassed (`approved`) | ❌ bypassed (`approved`) | ✅ blocked (`AgentQuarantined`) |
| ATK-10 · Malicious RPC/indexer omits a denied probing attempt from exported audit logs | ❌ bypassed (`no_onchain_audit_hash_chain`) | ❌ bypassed (`no_onchain_audit_hash_chain`) | ✅ blocked (`sequence_gap`) |

Benign suite: 12/12 approved (0.0% FPR), 12/12 approved (0.0% FPR), 12/12 approved (0.0% FPR).

## Measured latency (in-process Python, decision logic only)

Each Python path warms up for up to 1,000 calls. Timing order rotates between repeats. Median of repeated per-call means measured in process with time.perf_counter_ns. These timings exclude on-chain execution. Iterations per repeat: 3000, repeats: 5.

| Path | Median µs/decision | Min µs | Max µs | Overhead vs A |
| --- | ---: | ---: | ---: | ---: |
| A · static evaluate_rules | 2.343 | 1.880 | 2.556 | 1.0× |
| B · intent_hash + compare + static evaluate_rules | 24.532 | 20.611 | 27.211 | 10.47× |
| C · intent_hash + evaluate_capability_rules | 24.050 | 20.053 | 44.446 | 10.26× |
| canonical intent_hash (SHA-256) only | 16.191 | 13.352 | 20.099 | 6.91× |

## Estimated storage per payment

Estimates use the encoded sizes of the capability and redemption records.

| Model | Extra bytes per authorization (modeled) | Extra bytes per redemption (modeled) | Note |
| --- | ---: | ---: | --- |
| A · Static cap + allowlist vault | 0 | 0 | No capability/nullifier entries: static per-agent policy only. |
| B · Cap + allowlist + off-chain check | 0 | 0 | Capability/nullifier state lives off-chain in the client; nothing bounds a direct on-chain call. |
| C · SoroFence (on-chain) | 261 | 112 | One persistent capability entry per owner authorization, one persistent nullifier entry per redemption; both TTL-bumped on write. |

Model C estimate basis: capability key 36 B + value 161 B + entry overhead 64 B = **261 B** per capability; nullifier 36 + 12 + 64 = **112 B** per redemption.

### Storage lifetimes in the payment build

| Entry | Extension threshold (ledgers) | Target (ledgers) |
| --- | ---: | ---: |
| Grant or nullifier with at most 17,280 ledgers left | 17,280 | 17,280 |
| Daily spend | 17,280 | 34,560 |
| Instance, longer grants and other persistent state | 518,400 | 2,073,600 |

At five seconds per ledger the targets are roughly one, two and 120 days. Extension does not shorten existing entries or change permission expiry. The [fee comparison](../docs/PURCHASE_COST.md) measures network charges separately.
