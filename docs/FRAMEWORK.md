# How SoroFence authorizes payments

A team can authorize a purchase for one agent and one merchant, then check the result against a public ledger. SoroFence combines source checks, a Soroban spending policy and a separate settlement verifier. The [Python reference implementation](../sorofence_core/capability.py) also runs offline.

Single-use capabilities and intent commitments have [prior art](RESEARCH_BASIS.md). The contribution here is the combination of a reasoned receipt for a committed denial, checks on settlement data and a way to compare implementations on shared cases. The [Testnet trials](../README.md#testnet-verification-scope) also show how multiple vaults count independent reports and resume payments after clearance.

## How the layers fit together

| Layer | Input and result | Scope |
| --- | --- | --- |
| Source checks | [GuardLint](../guardlint/README.md) examines Rust source and produces findings in text, JSON, Markdown or SARIF. | Its 20 rules cover selected patterns. A clean report cannot establish runtime behavior. |
| Spending decision | The [Soroban vault](../contracts/orbitguard-policy/src/settlement.rs) uses policy, current state and the requested payment to return a receipt. The capability path also checks the registered commitment. | The [Python implementation](../sorofence_core/capability.py) supports local previews. The [Node SDK](../packages/sorofence-sdk/README.md) covers intent construction and base policy decisions. |
| Settlement and audit | The [merchant verifier](../x402_demo/verifier.py) compares payment requirements with recorded events. The [verification guide](../AGENTS.md) explains how to read transaction results independently. | A transaction can succeed while a payment is denied. Event availability depends on RPC retention. |

The receipt contains `approved`, `reason`, `spent_today`, `daily_remaining` and `day`. The reason list below covers the base and capability paths. The [buyer desk](FIELD_TRIAL.md#buyer-desk) links the vault, smart account, private budget and registry in one 27-transaction run. The [verification results](TEST_RESULTS.md) also cover separate trials.

## Run the intent example

Run the following from the repository root with Python 3.10 or newer. The unit price is 10 stroops. The [Node SDK example](../packages/sorofence-sdk/README.md#match-a-python-payment-intent) produces the same two lines.

```python
from sorofence_core.intent import intent_for_x402

intent = intent_for_x402(resource_id="data", merchant="A", amount_base_units=10, task_id="001")
print(intent.canonical_json())
print(intent.commitment_hex())
```

Pass a positive integer quantity and a nonnegative integer unit price. Each field must be at most `2**127 - 1` in both Python and Node. When registering a spending cap, separately check that the product is positive and fits that same range. The helper rejects fractional prices, booleans and numeric strings. For a quote in XLM, first convert it to integer stroops. Neither example reads a wallet or submits a transaction.

## Reusable interfaces (`sorofence_core`)

The [Python protocol](../sorofence_core/capability.py) uses two properties, seven read methods and one state change. These are interface descriptions.

| Adapter member | Result |
| --- | --- |
| `token`, `is_paused` | Token identifier and pause state, both properties |
| `current_ledger()`, `current_time()` | Ledger sequence and Unix seconds |
| `vault_balance()` | Integer token base units |
| `get_policy(agent)` | Policy or `None` |
| `get_daily_spend(agent)` | Pair of UTC day number and amount spent |
| `get_capability(cap_id)` | Capability or `None` |
| `is_nullifier_consumed(cap_id)` | Boolean |
| `consume_nullifier(cap_id)` | `ConsumedNullifier` |

Call `redeem_capability(ledger, agent=..., merchant=..., amount=..., cap_id=..., intent_hash=...)` from `sorofence_core.capability`. It consumes the nullifier on approval. The adapter handles balance updates and settlement. Optional methods supply quarantine, ancestor revocation and canary status.

The Python function `evaluate_capability_rules` checks conditions in this order. The first match determines the result. The Python evaluator returns `InvalidAmount` unless the amount is a positive integer in the signed 128-bit range. Convert serialized integer text before calling it.

```text
VaultPaused → AgentNotRegistered → AgentRevoked → AgentQuarantined → PolicyExpired →
CapabilityNotFound → CapabilityRevoked → CapabilityParentRevoked → CapabilityAgentMismatch →
CapabilityExpired → CanaryTriggered → CapabilityMerchantMismatch → CapabilityTokenMismatch →
CapabilityReplayed → IntentMismatch → CapabilityAmountExceeds → MerchantNotAllowed →
AmountExceedsPerTx → AmountExceedsDailyLimit → VaultInsufficient → approved
```

The [25 shared cases](../shared/capability_parity_vectors.json) exercise the capability flow. The full reason catalog includes contract extensions. Codes 21–25 describe outcomes outside this Python function. The index in `CAPABILITY_DENY_REASONS` and the Node SDK's `DENY_REASONS` gives the numeric code.

```text
0 None · 1 VaultPaused · 2 AgentNotRegistered · 3 AgentRevoked · 4 PolicyExpired ·
5 MerchantNotAllowed · 6 AmountExceedsPerTx · 7 AmountExceedsDailyLimit · 8 VaultInsufficient ·
9 CapabilityNotFound · 10 CapabilityRevoked · 11 CapabilityExpired · 12 CapabilityReplayed ·
13 IntentMismatch · 14 CapabilityAgentMismatch · 15 CapabilityMerchantMismatch ·
16 CapabilityTokenMismatch · 17 CapabilityAmountExceeds · 18 AgentQuarantined ·
19 CapabilityParentRevoked · 20 CanaryTriggered · 21 MerkleProofInvalid ·
22 CosignerRequired · 23 CosignerExpired · 24 CosignerReplayed · 25 ImmuneBlocked
```

## Vault events used for settlement

| Event | topics | data fields |
| --- | --- | --- |
| `SpendApproved` | `agent`, `merchant` | `amount`, `spent_today`, `daily_remaining` |
| `SpendDenied` | `agent`, `merchant` | `amount`, `reason` |
| `CapabilitySpent` | `agent`, `cap_id` | `merchant`, `amount`, `intent_hash`, `consumed_ledger`, `spent_today`, `daily_remaining` |
| `CapabilityDenied` | `agent`, `cap_id` | `merchant`, `amount`, `reason`, `intent_hash` |
| `CapabilityRegistered` | `cap_id`, `agent` | `merchant`, `max_amount`, `expiry_ledger`, `intent_hash` |
| `CapabilityRevoked` | `cap_id`, `agent` | — |

## Capability decision model

A capability authorizes one agent to pay one merchant in one token up to a stated amount. The reference path is `spend_with_capability` in the [vault](../contracts/orbitguard-policy/src/settlement.rs). Ordinary `spend` calls use a separate path. The model below describes the capability path. It does not imply that every recorded payment used a capability.

| Condition | Expected outcome |
| --- | --- |
| Invalid amount | Argument error. No payment or policy receipt. |
| Valid request denied by policy | Return a reason and record the denial. Leave the spending bucket, funds and unused capability untouched. A denial can change the agent's quarantine state. |
| Approved | Mark the capability ID consumed, update daily spending and transfer the amount. Publish the approval and capability events. |

The model assumes atomic contract execution. A failed transfer rolls back the invocation. A local preview changes no state. The Python adapter's `redeem_capability` consumes an approved ID, while the caller remains responsible for atomic settlement and accounting.

### What a receipt establishes

| Property | Basis and limit |
| --- | --- |
| Single use | An approval writes a persistent consumption record before transfer. Later approvals for that ID are excluded while the record is retained. Earlier checks can return a different denial reason. |
| Intent | The supplied commitment must match the registered commitment. Both parties must use the same seven fields and canonical encoding. The contract cannot inspect an API response or infer the quote from a digest. |
| Expiry | An approval must occur at or before the expiry ledger. This assumes a monotonic ledger sequence. Policy expiry separately uses Unix time. |
| Audit trail | A committed policy denial returns a receipt and emits events. A failed invocation cannot provide the same evidence. Archive events needed beyond the RPC retention window. |
| Recipient and payer | The agent, merchant and vault token must match the registered capability. The owner is responsible for selecting those identities. |
| Budget | The capability ceiling and base policy both apply. At issuance, check that the ceiling is no greater than the authorized quantity times the maximum unit price in token base units. |
| Settlement agreement | With extra RPCs configured, a difference in the compared transaction fields prevents redemption. Agreement depends on provider integrity and does not establish independent consensus. |

These are design arguments. The [shared vectors](../shared/capability_parity_vectors.json) check specific cases. The [verification results](TEST_RESULTS.md) distinguish replayed examples from live reads.

## Porting checklist

1. Implement the adapter methods above, including quarantine, ancestry and canary reads if supported.
2. Preserve the decision order. Test expiry at the exact ledger and spending on both sides of midnight UTC.
3. Commit consumption, accounting and transfer atomically. Roll back all three if settlement fails.
4. Keep policy denials visible to the caller. Distinguish those results from failed transactions.
5. Bind the maximum amount to the authorized quote. Keep the capability and consumption records available through expiry.

## Verification commands

Run from the repository root with the [console requirements](../console/requirements.txt), Node.js 22.12+ and npm installed. On Windows, use `python` in place of `python3`. No command submits a payment. The SDK verifier installs the local tarball in a fresh project and checks the examples, five valid intents, two out-of-range intents and the basic policy receipts.

```bash
python3 -m pytest -q tests/python/test_framework_core.py -k intent
npm ci --prefix packages/sorofence-sdk --ignore-scripts
node --test packages/sorofence-sdk/test/intent.test.mjs
python3 scripts/verify-sdk.py
```

For the remaining suites, use [the repository guide](../AGENTS.md). See the [security model](SECURITY.md), [policy comparison](../evaluation/REPORT.md) and [research sources](RESEARCH_BASIS.md) for assumptions and scope.
