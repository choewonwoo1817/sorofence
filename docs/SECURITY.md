# SoroFence security model

Use Stellar Testnet and test funds only. The [verification results](TEST_RESULTS.md) cover local checks and recorded Testnet transactions.

## Direct payment and session authority

In the [smart account trial](FIELD_TRIAL.md#direct-session) the scoped key authorizes the token transfer from the account. The fee payer cannot change its signed terms. A session limit is per session key. It does not enforce an HTTP resource, a shared cap across unrelated keys or delivery. Use an intent grant for item-specific approval. The browser session uses public limits. The private budget trial restricts funding to one smart account, whose separate session policy restricts spending. The owner retains administrative authority. The direct journal never reissues the payment after a missing response. Manual reconciliation may be necessary.

## External checkout state

The [buyer journal](FIELD_TRIAL.md#recover-a-checkout) is private and belongs to one trusted purchasing authority. Give its workers exclusive access. A writable, shared source checkout is unsuitable for the journal. Output directories contain only exported proofs. The journal holds response bytes, hashes and a signed, ledger-locked return. It stores no private key or outbound payment header. The client checks the payer, owner, asset, amount, signature and minimum ledger before submitting a return. It never substitutes an alternate destination.

For the [signed order handoff](HANDOFF.md), workers can hold separate copies of the same signed transaction. Anyone holding that packet can broadcast it while it is valid. Keep packets private and preserve the original before dispatch. The recovery command reads the ledger by default. `--submit-same` permits a broadcast of those same bytes. A new signature on a replacement transaction can authorize another payment.

## Payment controls

The [owner vault](../deploy/testnet-evidence.json) is deployed on Stellar Testnet. The [13 recorded payment decisions](../console/owner-spend-events.json) include five approvals and eight denials. The [verification guide](TEST_RESULTS.md) separates these decisions from the x402 session and later contract trials.

| Question | Evidence | Limit |
| --- | --- | --- |
| Did the owner vault approve a payment? | Compare the receipt and event with the transaction at its recorded ledger. | Transaction success alone cannot distinguish an approval from a policy denial. |
| Can the same vault vote twice toward quorum? | The [two-vote trial](../deploy/registry-quorum-onchain-proof.json) records a repeated report and an independent confirmation. | This is one configured registry and its participating vaults. |
| Did payments resume after clearance? | The [recovery trial](../deploy/registry-immune-onchain-proof.json) records a denial and subsequent approval by vault D. | The recovery trial uses a separate registry with a one-vote threshold. |
| Which code produced each contract? | The [registry trial snapshot](registry-source.zip) and [build guide](../AGENTS.md#rebuild-the-registry-trial-contracts) give the inputs for the vote and recovery trials. | Check the contract ID and WASM digest against the relevant receipt. |

The [smart account](../deploy/passkey-onchain-proof.json) and [private budget](../deploy/private-budget-onchain-proof.json) are separate experiments. The owner vault evidence does not establish that every payment used a passkey, a private budget proof or a registry.

### Reading registry status

A distinct accredited reporter adds one vote for a target in the current round. A repeated report from the same vault leaves the count and expiry unchanged. A block remains effective through its expiry ledger. The next report after expiry starts a new round. Owner clearance also ends a pending round.

New registries index each target as reports arrive. On a legacy instance without a complete index, unknown hashes stay blocked. The owner can call `index_legacy_target` for each known address, then compare address and hash decisions at the same ledger. This does not certify completeness. For open-ended hash lookups, initialize a fresh registry and verify reporter accreditation, quorum and all active blocks before switching subscribers. Keep the existing registry in use until those checks pass.

Use `is_blocked` or `is_hash_blocked` for a current decision. The [registry](../contracts/sorofence-immune-registry/src/lib.rs) retains the last report. The `active_blocks` counter reconciles expired entries when the target is next reported or cleared. A subscriber checks the registry during its own invocation, so the recorded ledger gaps do not guarantee a delivery time.

## Who controls a payment

| Participant | Authority and responsibility |
| --- | --- |
| Owner | Chooses the token and the spending policy. Can control funds, pause the vault and authorize upgrades. Protect the owner key and check contract, network, arguments and destination before signing. |
| Agent | Authorizes its own spending requests. An active policy bounds the merchant, amount and time window. The agent can still spend the available budget at an eligible merchant. |
| Merchant | Sets the resource, price and payment terms. A verified payment cannot establish the quality, delivery or business identity of the service. |
| Console | Displays ledger data and prepares unsigned owner transactions. The wallet signs externally. The console can relay the signed envelope to Testnet. |
| RPC provider | Supplies transaction data and simulations. An unavailable provider can prevent confirmation. Recorded data shown during an outage describes a previous state. |

Keep wallet files, recovery phrases, signing keys and local configuration outside the repository. The ordinary [judge walkthrough](../AGENTS.md#1-run-the-console) requires no wallet. The [x402 demo command](LIVE_DEMO.md#create-a-new-testnet-payment) creates a new vault and submits payments with temporary Testnet keys. The [offline purchase checks](../README.md#offline-purchase-checks) only read records. See the [MCP operating modes](MCP_INTEGRATION.md) before allowing a client to run a live purchase.

## Policy boundaries

The [vault contract](../contracts/orbitguard-policy/src/) enforces spending rules. A local preview estimates the result for a particular state. Balances, policies, approvals and ledger time can change before a transaction commits.

- A positive payment must fit the per-payment ceiling, remaining UTC daily budget and available balance. One XLM equals 10,000,000 integer stroops. A daily limit resets at midnight UTC, so payments just before and after midnight draw on separate days.
- A committed policy denial leaves funds in the vault. It can increment counters, publish a reason and affect quarantine. An invalid argument or a failed transfer has different transaction semantics.
- Revocation and pause affect future decisions once committed. They cannot reverse a completed transfer. Additional controls such as guardians depend on the contract version and configuration.
- A capability adds restrictions to the base policy. The [decision model](FRAMEWORK.md#capability-decision-model) covers single use, intent, inclusive expiry, token and merchant binding, and storage lifetime. An intent commitment cannot establish what an off-chain API actually delivered.
- Keep persistent state available through the authorization period. Monitor ledger entry lifetimes, arrange restoration when needed and retain evidence beyond the RPC history window. This project makes no guarantee about archival costs or long-term Testnet availability.

### Owner review

An [approval proposal](../console/escalation.py) can change a merchant list, spending limits or expiry. Review the [policy comparison](../console/policy_diff.py) before authorizing an update. A policy change can affect future purchases as well as the payment that prompted it. Closing an item locally does not establish that the ledger applied the proposed policy.

## Settlement and replay

The [x402 verifier](../x402_demo/verifier.py) checks the server's payment requirement against transaction data. The vault path checks the contract, payment event, payer, merchant, amount and asset. An exact token transfer has different evidence and cannot establish a vault policy decision. The local demo can replay recorded transactions using their recorded timeline. It does not send a new payment.

| Result | Merchant behavior |
| --- | --- |
| Approved and verified | Consume the challenge and transaction identifier in the [registry](../x402_demo/registry.py) before releasing the resource. |
| Policy denial | Return the denial without delivering the paid resource. |
| Configured RPCs disagree | Return `402 rpc_mismatch` and leave the challenge unredeemed. |
| Required RPC lookup unavailable | Return `503 rpc_unavailable`. Retry after the provider recovers. |

The default configuration trusts one provider. Set `SOROFENCE_EXTRA_RPC_URLS` to compare status, ledger, close time and normalized payment events across providers. Every configured provider must agree. This comparison depends on provider integrity and does not perform light-client verification.

The merchant tracks challenge nonces and redeemed transaction hashes off-chain. A transaction reference alone does not authenticate the HTTP caller. The merchant registry and the vault's on-chain capability consumption records serve separate purposes. Use shared, durable redemption state if multiple processes or hosts serve the same merchant.

## Running the console

1. Bind the demo to loopback. For Docker, publish the local port with `-p 127.0.0.1:8787:8787`. Avoid exposing the demo directly to the internet.
2. The local demo has no API token by default. When set, `SOROFENCE_API_TOKEN` protects POST, PUT, PATCH and DELETE requests under `/api/` through `X-API-Token` or a bearer token. It also protects forced refreshes via `GET /api/live/*?refresh=1`. Ordinary reads and `/x402/` remain outside its scope. A hosted service also needs transport security, access controls and traffic limits.
3. Keep the SQLite database outside the release. The default location is `.data/sorofence.db` in a checkout and `~/.sorofence/.data/sorofence.db` in an installed wheel. Set `SOROFENCE_DB_PATH` to select another path. In-memory databases lose redemption and queue state when closed.
4. Treat audit exports, RPC configuration and purchase history as private operational data. The [budget trial](BUDGET_TRIAL.md#export-a-pilot-summary) can export aggregates. Small samples can identify participants even when aliases are absent.
5. Testnet transactions and public addresses are visible to others. Removing a local file does not remove ledger history or earlier copies of a public repository.

## Release integrity

The [CI workflow](../.github/workflows/ci.yml) checks dependency locks before installation, pins external actions to commit IDs and disables persisted checkout credentials. The [Dockerfile](../Dockerfile) pins both base images by digest, installs frontend dependencies with lifecycle scripts disabled and runs the service as a non-root user. Follow the [dependency update checklist](../SUBMISSION_CHECKLIST.md#5-reviewing-dependency-updates) when changing these inputs.

Pins identify the selected inputs. Maintainers still need to review changes to those inputs, build tools, generated assets and distribution packages. The [local lock check](../scripts/check-locks.py) documents the covered manifests.

## Test environments

The [local suite](../redteam/results/latest.md) executes 27 scenarios and checks one recorded registry trial. The [Testnet suite](../redteam/results/testnet_live.md) runs six scenarios with temporary accounts. The [comparison](../evaluation/REPORT.md) measures decision time in Python and estimates storage from encoded fields.

[Research sources](RESEARCH_BASIS.md) · [Verification commands](../AGENTS.md)
