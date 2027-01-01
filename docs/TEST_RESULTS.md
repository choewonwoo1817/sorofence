# SoroFence verification results

[Choose a report on Testnet](https://choewonwoo1817.github.io/sorofence/live.html) · [Watch 60 seconds](https://choewonwoo1817.github.io/sorofence/#film) · [External checkout, retry receipts and costs](FIELD_TRIAL.md)

After installing the console requirements and Node.js 22.12+, run `./verify.sh` from the repository root for the offline purchase checks. The [27 buyer desk records](FIELD_TRIAL.md#buyer-desk), [13 direct session records](FIELD_TRIAL.md#direct-session) and [15 browser records](BATCH_TRIAL.md#spending-session) are separate from the four relay purchases and the 137 historical vault transactions.

Run `python scripts/verify-handoff.py` to check 13 shutdown-trial transactions and the [four records for two separately signed calls](HANDOFF.md#recover-from-the-grant). Add `--live` to compare them with Horizon. The [browser lookup](https://choewonwoo1817.github.io/sorofence/#race) finds the calls from the grant.

[Check a buyer’s order log](BUYER_CHECK.md) with `python3 -I -S scripts/order_audit.py --example` (Python 3.10+, no packages). Expect three orders to review out of four synthetic orders. After installing console requirements, run `python3 scripts/verify-buyer.py` to compare shared and independent reservations. Add `--live` to recount two Mainnet recipients and read four Testnet offers without paying.

[Simulate a spend against the four deployed contracts](https://choewonwoo1817.github.io/sorofence/live.html#desk) to inspect the current registry decision. The simulation is unsigned. Its result can change when a block expires. The [27 signed transactions](FIELD_TRIAL.md#buyer-desk) preserve the outcome at the time of the purchase.

Run the checks below from the repository root. On Windows, use `python` in place of `python3`. No wallet or transaction signature is needed. The [52-second console and registry tour](assets/sorofence.mp4) covers the separate voting and recovery trials.

## Reproduce two decisions locally

With Python 3.10 or later, run the budget example without installing packages or connecting to a network.

```sh
python3 -m console.budget --agent agent-research --per-tx 5 --daily 8 10 --details
```

The four eligible purchases total 10 XLM. A daily limit of 8 XLM holds the last 5 XLM purchase because only 3 XLM remains. A limit of 10 XLM admits all four. The command models two policies on the same purchase history. It cannot measure savings or customer adoption.

After [installing the console dependencies](../AGENTS.md#1-run-the-console), run `python3 scripts/run-demo.py --check`. Expect `status` to be `ready` with both `ui` and `parity` true. This checks local readiness without opening a port.

## Read the recorded evidence

[Order verification](ORDER_EVIDENCE.md) covers the three-policy trial (19 transactions), recovery after a dropped HTTP response (6 transactions) and a separate external Testnet USDC payment. Run `python3 scripts/verify-orders.py` offline or add `--live`. Run `python3 scripts/market-activity.py --live --quote` to reproduce the public transfer count and compare the advertised recipient. Both checks are read-only.

[Matched purchases](PURCHASE_COST.md) cover 37 signed Testnet transactions, including setup and a fourth order with two extra attempts. [HTTP settlement](../deploy/purchase-http.json) adds six separate transactions. Run `python3 scripts/verify-purchase-cost.py --live` and `python3 scripts/verify-capability-payment.py --optimized --live`. These sets are independent of the 137-record inventory.

| Evidence | Records | Interpretation |
| --- | ---: | --- |
| [Owner vault](../deploy/testnet-evidence.json) | 22 | Deployment, owner operations and spending transactions. The submitted vault is `DEPLOYED`. |
| [Owner payment events](../console/owner-spend-events.json) | 13 | 5 approvals and 8 denials within the owner vault transactions. |
| [x402 session](../deploy/x402-session-evidence.json) | 11 | 5 settlements and 6 policy denials on a separate vault. The purchase count excludes 2 replay checks. |
| [Two-vote trial](../deploy/registry-quorum-onchain-proof.json) | 4 | A repeat vote from the first vault leaves the count at one. A second vault confirms and the next payment is denied. |
| [Recovery trial](../deploy/registry-immune-onchain-proof.json) | 5 | A separate registry uses one vote. Vault D receives a denial, then approval after clearance. |

A successful Stellar transaction can record a denied payment. Compare the [two-vote view](assets/judge-overview.png) with the [recovery view](assets/judge-recovery.png). The two experiments use different registries. Their rows do not form a single timeline.

## Check the network separately

The [verification inventory](../README.md#testnet-verification-scope) lists which files contribute to the 137 transaction status and ledger comparisons and eight vault owner checks. For payment decisions, `python3 -m console.spend_events --json` compares the owner receipts with events from Testnet. For ledgers outside the RPC window, the [verifier](../console/spend_receipts.py) compares the contract return value and full event list with the operation result from Horizon. The [build guide](../AGENTS.md#rebuild-the-registry-trial-contracts) covers reproduction of the deployed WASM files from archived inputs.

The [independent deployment](../deploy/rehearsal-evidence.json) and [owner vault](../deploy/testnet-evidence.json) use different contract IDs. Run `python3 -m console.spend_events --rehearsal --json` to check the 13 decisions on the independent vault.

For the x402 vault, run `python3 -m console.spend_events --x402 --json`. The command compares the 11 recorded purchases with Testnet events, including exact ledger close times, payment amounts and parties. The five approved purchases total 11.5 XLM. The HTTP responses come from the saved session. This command does not contact the merchant or send payments.

## Verification results

Measurements use the repository build and the linked Stellar Testnet transactions.

| Check | Observed result |
| --- | --- |
| [Buyer records](BUYER_CHECK.md) | `python3 -I -S scripts/order_audit.py --example` flags 3/4 synthetic orders. `python3 scripts/verify-buyer.py` checks the pinned records and reproduces 1 vs 5 reservations. |
| [Signed order](BUYER_CHECK.md#one-approval-two-cities) | One signed Seoul order. Seven vault calls and one separate Rail402 payment of 0.001 test USDC. The recovered receipt matched the first export. |
| [Worker recovery](HANDOFF.md) | 13/13 Testnet records matched Horizon. Three separate vaults each paid 1.5 test XLM once. Read-only recovery from each signed file returned the same public report. Order fees were 62,021 stroops with SQLite, 62,021 with signed copies and 230,827 with a grant. |
| [High-dollar vendor cases](NET_COST.md) | Five public records reconciled through the next reporting period. Replayed locally in SQLite and Soroban. The shared database fee is a proxy. Actual operating costs remain unknown. |
| [Reported retry and distinct orders](BUYER_CHECK.md#one-buyer-seven-debits) | Seven Base transfers and block times checked. One grant per order refused the second 0.001656 charge locally. Issuing a fresh grant each time paid all seven. Direct returns use a separate [saved search](return-window.json). |
| [External retry pairs](BUYER_CHECK.md#ten-paired-retries) | Checked 32 Base receipts. Ten paired cases account for 30 transfers and two more are separate. The local replay refused ten retries. Net benefit is unknown. |
| [Matched order costs](BUYER_CHECK.md#compare-two-checkouts) | The synthetic exports produce 182 and 105 cents in total costs. Missing refund or fulfillment data withholds the difference. |
| [Public Stellar incident](BUYER_CHECK.md#what-two-stellar-debits-tell-us) | `python3 scripts/retry-evidence.py --live` compares two Stellar mainnet debits and two Base transfers. HTTP outcomes come from the publishers. |
| [Paid requests](BUYER_CHECK.md#when-a-paid-request-fails) | `python3 scripts/verify-field.py` checks the local replay of 288 same-order retries and 288 independently approved purchases. Add `--base` to recheck the scout’s USDC debits. |
| [Checkout](FIELD_TRIAL.md) | With Node.js 22.12+, `python3 scripts/verify-checkout.py` checks the four-contract buyer desk, four relay sales, the separate direct session, the browser order and [eight Rail402 weather records](BUYER_CHECK.md#one-approval-two-cities). `python3 scripts/verify-field.py` checks the three CSV orders, recovery and loss arithmetic. |
| Python core, console, MCP and GuardLint | The Windows suite covers runtime configuration, storage and live Testnet reads. The POSIX launcher runs on Linux in CI. |
| [Spending session](BATCH_TRIAL.md#spending-session) | 15 browser records with two WebAuthn signatures and three payments. The separate [13-record direct trial](FIELD_TRIAL.md#direct-session) verifies a single smart-account transfer to Mooring. |
| [Device grant and batched proofs](BATCH_TRIAL.md) | 25/25 signed transactions matched Horizon. One native MSM reduced the 12-bit instruction budget by 73.9%. A 16-bit proof authorized a separate 4 test XLM payment. |
| [Two-term MSM comparison](CONTRACT_TRIAL.md) | 22/22 Horizon records matched. Chrome used a virtual authenticator on GitHub Pages. Identical proof verification used 33.1% less instruction budget. |
| Browser order | Eight archived Testnet transactions. Ledgers 6509709–6509711 recorded denial, 1.5 XLM paid and retry denied. |
| Account authorizations | With Node.js 22.12+, five [account calls](account-calls.json.gz) matched the owner and session key roles, session payment and pause. Run `python3 scripts/verify-registry-events.py --account-archive` offline. |
| Source and receipt bundle | `python3 scripts/verify-records.py` checks the complete ZIP against the published inputs and its SHA-256. |
| [Interrupted orders](FIELD_TRIAL.md#interrupted-payments) | Two archived Testnet orders cover saved delivery and return after expiry (16 signed transactions). Separate live links show a deposit and its return before release. |
| Three CSV orders | 21 vault transactions and three external Testnet USDC payments. Mooring, Nirium and Rail402 received 0.052 combined. The local SKU and order-ID replay matched the vault in the separate report comparison. |
| External checkout | Seven vault transactions followed by one payment to Stellar’s demo. The buyer reopened its local copy of the 6,851-byte response with a matching digest. |
| Testnet spending events | All 37 decisions matched their Stellar result commitments. The [independent vault](../deploy/rehearsal-evidence.json) approved 1.5 XLM at ledger 6384293 and rejected an unlisted merchant at ledger 6384295. |
| [Testnet capability payment](../deploy/x402-capability-proof.json) | 6/6 signed transactions matched Horizon and RPC. The owner registered the grant in ledger 6506492 and the agent used it in 6506493. The transfer was 1.5 XLM and the remaining balance was 18.5 XLM. |
| Rust workspace | 82 tests passed across the four contracts, including five settlement tests and a 2,000-step state-machine test. |
| Live history | `python3 scripts/verify-submission.py --horizon` passed 13/13. All 137 Testnet hashes, ledgers and results matched, as did 8 RPC owners and 37 spending decisions. |
| Offline history | `python3 scripts/verify-submission.py --archive` passed 13/13 with the [transaction archive](testnet-history.json.gz) and [owner audit events](../deploy/owner-audit-events.json). |
| JavaScript helpers / SDK | 106 tests passed, including [payment recovery from a grant](../tests/js/recover.test.mjs), the [four-contract simulation](../tests/js/browser-trial.test.mjs), [worker recovery receipts](../tests/js/handoff.test.mjs), the [net cost calculation](../tests/js/net-cost.test.mjs), the [retry window](../tests/js/retry-window.test.mjs), the [owner grant and eight spend calls](../tests/js/browser-trial.test.mjs), restoration, passkey scope and retries, deployment order and the [approval cost comparison](../tests/js/economics.test.mjs). Strict SDK consumer typecheck and installed tarball/Python parity passed. |
| Console UI | 23 tests passed. TypeScript checks and the production build passed. |
| GuardLint | All four contracts: 0 findings, Grade A. Heuristic source checks only. |
| Clean-runner fixture | Missing UI dependencies produce SKIP and `--require-all` exit 2, without running UI tests. |
| Source and binary provenance | 26/26 contract build inputs match. Isolated rebuild reproduced 4/4 WASM hashes. |
| Shared registry | 5/5 recovery steps, 5/5 deployed hashes and 2/2 Org C transfers re-read from RPC. |
| WebAuthn | 12/12 transaction statuses/ledgers, 5/5 account calls/signature variants, 2/2 deployed hashes and 1.5 XLM transfer matched. |
| Owner vault | The owner vault passed 24/24 checks. Horizon confirmed the two signed owner calls to pause and resume payments. |
| Readiness and dependency locks | Demo `--check` ready; Python 56, npm 173, current Cargo 226 and archived Cargo 226 lock records checked. |

[Build verification](../AGENTS.md#verify-the-contract-build) · [Dependency checks](../SUBMISSION_CHECKLIST.md#5-reviewing-dependency-updates)

## What the tests cover

The contract suite checks spending, expiry, delegation, quorum changes and recovery. The console suite covers payment quotes, receipts, retries and wallet state. The SDK and Python library share the same policy examples.

Run `python3 -m redteam --contracts --no-write --check` to exercise the Soroban test host. RT-25 pays 3 XLM once and rejects the second use of the co-signature. RT-28 records two independent reports, blocks a payment and releases 1 XLM after clearance.

For a signed payment on Stellar Testnet, run `python3 scripts/verify-capability-payment.py --live`. The merchant issued a 402 challenge, returned the report once and rejected two retries.

## Continuous integration

[CI runs on main](https://github.com/choewonwoo1817/sorofence/actions/workflows/ci.yml?query=branch%3Amain) cover dependency locks, contracts, the SDK, the console, container startup and cross-platform launchers. The [workflow](../.github/workflows/ci.yml) treats the live RPC step as optional. Check transaction availability separately with the [verification commands](../SUBMISSION_CHECKLIST.md#2-independent-verification-commands).
