# Check an existing payment flow

If the buyer can sign once and distribute copies, [try recovering a report from one file](HANDOFF.md). A replacement worker can confirm the original payment without access to the first worker’s database.

For orders that allow one seller payment, compare your own checkout with the same cases before changing wallets. This local check needs Python 3.10+ and no packages, credentials or uploads.

```sh
python3 -I -S scripts/order_audit.py --example
```

The [synthetic example](order-observations.csv) exits 0 when the counts match the expected result. Three of four orders need review. The first has two observations of one transfer. The second has two transfers with no confirmed delivery. The third has unknown settlement. The fourth paid for a different item.

[Check five vendor overpayments and compare costs after refunds](NET_COST.md). [See a reported retry and legitimate same-price orders](#one-buyer-seven-debits) or [compare two checkouts](#compare-two-checkouts).

## Use an export

Make a local UTF-8 CSV outside the repository with the sample header. Use consistent aliases of 1–128 ASCII letters, digits, dots, underscores, colons or hyphens. Omit credentials, personal information, URLs and response bodies.

| Field | Meaning |
|---|---|
| order | Stable approval ID across attempts. Each separately approved purchase needs a different ID. |
| approved | Alias for approved terms including product, request, seller, network, asset and price. |
| requested | Alias from the actual request using the same mapping. Obtain it independently of the approval. |
| status | Final state per attempt. Use `settled` for a verified transfer, `declined` for a confirmed refusal and `unknown` for uncertainty. Replace unresolved rows once reconciled. |
| transfer | Alias for one seller transfer including network, transaction and event index. Exclude intermediary releases and refunds. Blank unless settled. |
| delivery | `received` or `unconfirmed` for settled transfers. Otherwise blank. A received observation resolves delivery for that transfer. |

Run the following command with the path to your export. Using the supplied sample as an ordinary input file returns 1.

```sh
python3 -I -S scripts/order_audit.py docs/order-observations.csv
```

The command emits aggregate JSON. Exit 0 means no listed exceptions, 1 means manual review and 2 means invalid or conflicting input. Categories overlap. The check trusts the export. It cannot infer order identity from amounts, verify omitted transfers or establish losses. Never use an unknown outcome as permission to pay again.

## Compare two checkouts

Run the same order manifest through two workflows using a test environment or an offline replay. Never pay a live invoice twice to produce a control. Use the [baseline](baseline.csv) and [candidate](candidate.csv) as templates. Replace the synthetic rows with local, pseudonymous records. No wallet, network or installed packages are needed.

```sh
python3 -I -S scripts/order_audit.py --compare docs/baseline.csv docs/candidate.csv
```

The example has one order. The baseline pays 200 cents, recovers 25 and incurs 7 in fees and labor. Its repeated receipt counts once. The candidate pays 100 and incurs 5. Both deliver B. The difference is **77 cents** with 17 fewer seconds of review and 30 ms more waiting. These example numbers are invented to test the calculation.

Use the six observation fields above and append these columns. Record all monetary values as nonnegative integers in one accounting unit. Use the same reconciliation cutoff in both exports. Leave unknown fields blank. Enter zero only when confirmed.

| Columns | Scope | Meaning |
|---|---|---|
| `unit` | Both exports | One common unit such as `usd_cents` or `testnet_stroops`. Never add token and fiat values directly. |
| `paid`, `recovered` | Distinct settled transfer | Positive gross debit and cumulative documented refund or credit. Leave both blank for unsettled attempts. |
| `fees`, `review_cost` | Order | Total fees including refused attempts, and labor cost. Repeat the same totals on each observation of this order. |
| `review_seconds`, `wait_ms` | Order | Staff time and elapsed wait, reported separately. Repeat each order total. |

The tool matches approval IDs and terms across arms, rejects shared transfer references and counts each order’s overhead once. The output includes the unit and aggregates only. Total cost is gross less recoveries plus fees and review cost. A positive `baseline_minus_candidate` means less spend under the candidate. Integration costs and the value of waiting are outside this calculation. A shadow replay estimates a scenario. It cannot establish customer savings.

Exit 0 means the cost difference is computable, including when it is negative. Read the exception counts separately. Exit 1 gives a null difference if costs or settlement are unknown or either workflow lacks a confirmed receipt for the approved item on any order. Exit 2 indicates malformed or incompatible exports. Reuse the manifest in a later period to check whether the result persists.

## One buyer, seven debits

**A failed response can still cost money.** A reviewer at *What Agents Buy* [reported trying the same market lookup twice](https://whatagentsbuy.com/p/jarvisclaw-cannot-settle) after the client indicated a settlement failure. Neither attempt returned data. At 00:13 UTC on August 9, 2026, [the first payment](https://basescan.org/tx/0x370c722ecb7d9937f87589ef3c46c6a166cd496bd1fcf095d6416c00c8025001) and [the retry](https://basescan.org/tx/0x842e5dbca0bec39a0d1a8d0da99901b9c805e18c7a56a8ae4b8b24e687f11604) both settled on Base. The second debit added **0.001656 USDC** to the first.

We selected three reviews from the same payer to compare an unintended repeat with distinct purchases. The [seven transfers](buyer-retry.json) establish who paid whom, how much and when. The reviewer supplied the request descriptions. We assigned the order labels. No approval IDs were available on Base.

| Observed purchases | USDC debited | Why they matter |
|---|---:|---|
| JarvisClaw, two attempts 18 seconds apart | 0.003312 | Same lookup, one reported retry |
| [EuroCompliance, three different requests](https://whatagentsbuy.com/p/eurocompliance-rechecked) | 0.050000 | A web extraction and a market forecast cost 0.015 each, 24 seconds apart. A 0.020 purchase fell between them. |
| [Tracepair, checks on two different receipts](https://whatagentsbuy.com/p/tracepair-checked) | 0.020000 | The same reviewer later paid to evaluate duplicate detection. The two fees went to Tracepair. |

### Which charge would a buyer stop?

[Change the time window](https://choewonwoo1817.github.io/sorofence/#retry-window). Our timer holds another payment from this buyer to the same recipient for the same amount within the selected interval. This is a hypothetical buyer rule. Tracepair investigated receipts after payment.

| Replay of the seven attempts | Payments | Extra retry paid | Distinct orders held | Gross, USDC units |
|---|---:|---:|---:|---:|
| Fresh approval per attempt | 7 | 1 | 0 | 0.073312 |
| 30-second timer | 5 | 0 | 1 | 0.056656 |
| 18 to 23 seconds, chosen after seeing the sample | 6 | 0 | 0 | 0.071656 |
| One grant per reconstructed order | 6 | 0 | 0 | 0.071656 |

The [local Soroban test](../contracts/orbitguard-policy/tests/settlement.rs) runs both grant policies with mocked authorization, one test merchant per recipient and one token unit per micro-USDC. It checks the refusal reason, payout counters and seller balances. The timer is a separate calculation. A shared database keyed by the same stable approvals can also prevent this repeat. A shared grant can limit the vault release across independent stores. The external checkout also needs a shared journal to coordinate delivery. An order must keep its approval on retry. A new grant pays again.

**The first debit remains.** Our replay would have held half of the two charges. It cannot recover missing data. The [bounded search](return-window.json) found no direct USDC return from that recipient to this buyer in Base blocks 49,722,531–77,290,811. Credits, other addresses and later refunds remain unknown. This selected case gives no population error rate, net savings or evidence of customer adoption. The [Stellar checkout](#one-approval-two-cities) is a separate test of the approved item and receipt recovery.

```sh
python3 scripts/buyer_retry.py          # pinned records and comparison
python3 scripts/buyer_retry.py --live   # read seven Base receipts and their blocks
cargo test --locked -p orbitguard-policy --test settlement buyer_retry_one_grant_per_order_vs_per_attempt
```

Use `--returns` for a separate Blockscout check. It fails if either search is unavailable. Alternatively, save both JSON responses from the query URLs in [return-window.json](return-window.json) and pass the parsed objects to [verify_exports](../scripts/receipts/return_window.py) in forward, reverse order.

### What was actually written off?

An unrelated [Flintshire supplier audit](https://committeemeetings.flintshire.gov.uk/documents/s54650/Enc.%201%20for%20Internal%20Audit%20Progress%20Report%20201920.pdf?LLL=0#page=13) describes a £180,343.22 duplicate after a payment certificate used a different invoice number. Across all reviewed suppliers, the council confirmed £373,580.63 in duplicates. Its [committee minutes](https://committeemeetings.flintshire.gov.uk/documents/g4305/Public%20reports%20pack%2010th-Jul-2019%2010.00%20Audit%20Committee.pdf?LLL=0&T=10#page=8) report **£416.50 written off** and the rest recovered. The council does not assign the write-off to that contractor. The script checks the arithmetic on our [transcription](invoice-recovery.json) offline.

This accounting example explains why [our cost comparison](#compare-two-checkouts) deducts recoveries. It supplies no x402 loss estimate. Preserve the original purchase approval across retries even if the invoice number changes. If two approvals were issued, a one-use rule cannot connect them.

## Ten paired retries

[twzrd-sol published a Base mainnet test](https://github.com/x402-foundation/x402/issues/4367#issuecomment-7144909920) on November 24, 2026. Five sellers were selected because they had already shown duplicate settlements. Each seller faced a back-to-back repeat and a timed retry. Only two timed requests actually reached the two-second cutoff. The publisher grouped attempts by purchase and ran both external clients. This selection cannot estimate the frequency of duplicate purchases.

| External client | Orders | Transfers | Gross USDC |
|---|---:|---:|---:|
| Control | 10 | 20 | 0.036 |
| Buyer gate with local records | 10 | 10 | 0.018 |

We checked [32 payment references](paired-retries.json) including two additional completed purchases totaling 0.002 USDC, excluded from the table. Each matched a successful USDC transfer from the published payer, including the destination, amount, block hash and log index. The grouping comes from the publisher. We found a **0.018 USDC difference in gross payments**. The [order comparison](../scripts/order_audit.py) returns a null net difference because the trial does not establish delivery acceptance, refunds and operating costs.

**Separate local SoroFence replay.** We used each pair’s recipient and price with a one-use permission. All ten first attempts passed, all ten retries were refused, and ten separately approved orders passed. This ties the external gate on transfer count. SoroFence did not submit the Base transactions. Its additional check is visible in the [Stellar trial](FIELD_TRIAL.md#compare-seller-limits-a-payment-id-and-a-grant) when the first request names the wrong item.

Blocking another payment can still leave a buyer without the data. In a separate [SlamAI test](https://github.com/sarmadahsan/paidfor-data/blob/2d9550cbc2508b2c53a2f2d15e0b0b2c465f46d6/stress.json#L1163-L1216) and [API-XPay test](https://github.com/sarmadahsan/paidfor-data/blob/2d9550cbc2508b2c53a2f2d15e0b0b2c465f46d6/stress.json#L1301-L1354), PaidFor reported receiving the response on the second paid attempt. Seek delivery against the receipt before approving a new payment.

Run `python3 scripts/retry-evidence.py` with the console dependencies for the pinned transfers, comparison and policy replay. Add `--live` to check public receipts. Neither command pays a merchant.

## One approval, two cities

[See the three decisions and the seller payment](https://choewonwoo1817.github.io/sorofence/#weather). Rail402 quoted 0.001 test USDC each for [Seoul](https://demo.rail402.dev/weather?city=Seoul) and [Istanbul](https://demo.rail402.dev/weather?city=Istanbul). Both GET requests used the same endpoint, payout address and price. Only the query changed. A separate test key signed the [Seoul purchase decision](desk-approval.json) before checkout. The runner used that decision without another human prompt.

| Stage | Receipt | Result |
|---|---|---|
| Register the signed order | [Owner grant](https://horizon-testnet.stellar.org/transactions/1c5c58e6cb391b7aaa78d22013aa21a92bd77fdb34cd6e4578d25af96102f4e0/operations) | One permission for the Seoul digest |
| Request Istanbul | [Decision 13](https://horizon-testnet.stellar.org/transactions/58cb8020bf08acdf39ddd3ea9983971d5ea82d925226e2ea617afa371504dabc/operations) | Different intent, no release |
| Request Seoul | [Decision 0](https://horizon-testnet.stellar.org/transactions/5a04698a6bbd6dd3abaaba8f2fb631b828c72379d9ff5032bc8c6a9d1b0729f8/operations) | 0.001 test USDC released to the disposable payer |
| Request Seoul again | [Decision 12](https://horizon-testnet.stellar.org/transactions/e59f9937454b674b5b374cd2bfd720a33c554a9571d747810896a9683a0e86c7/operations) | Consumed grant, no release |
| Settle with Rail402 | [Seller transfer](https://horizon-testnet.stellar.org/transactions/a6d1ae15aa9c822190e861ff45c5a8fc830669d65c7d2a420f81b81f0432d518/operations) | One payment of 0.001 test USDC |

**What the buyer checks.** The [approval adapter](../scripts/receipts/approval.py) takes an independently trusted Ed25519 public key, checks the signed decision, its lifetime, order ID, exact GET URL and payment terms, and derives a grant ID from the signer and signature. The buyer checks the current quote again. The owner still signs a Soroban grant programmatically. An agent cannot replace the city on that grant. Before dispatch the runner checks the authorization lifetime again. The buyer must secure the issuing service and temporary payer. The contract enforces the digest at release. The seller accepts a standard x402 transfer and never sees the grant.

**What we observed.** The signed approval was a test fixture. Rail402 is an external Testnet demonstration service. The buyer received HTTP 200 with a 54-byte JSON response naming Seoul. A second process opened the same journal in resume mode and exported the same transaction and response digest. No second seller request was needed. The two HTTP offers and response are buyer observations. Only one paid request went to the seller. An expired approval remains verifiable at its recorded grant time.

**Reproduce.** With the [console requirements](../console/requirements.txt) and Node.js 22.12+, run `python3 scripts/verify-checkout.py` to verify the [pinned records](weather-checkout.json.gz) offline. Add `--live` to compare the seven vault records and seller payment with Horizon and count matching payments from the isolated payer. The [live page](https://choewonwoo1817.github.io/sorofence/#weather) verifies the signed approval and the owner signature, checks the grant ID and order hash in the registration, checks validity at registration time and compares all eight envelopes and results. The saved reply stays with the buyer. Its SHA-256 is `f70c4b5330cc871bd42cf7f89febc6f4d8eec9d47b5b76db72b6c56edb62cb89`.

**Where reuse helps.** The buyer can import an existing approval when it includes the exact item and payee. Workers must share the same journal and the same grant. Grant IDs are scoped to a vault. Starting an independent vault with a new approval can pay again. This trial demonstrates one signed import, with no claim of procurement system adoption or measured staff savings. Compare [fees and time](FIELD_TRIAL.md#approval-work) before using a separate grant for a small order.

## What two Stellar debits tell us

On August 5, 2026, [Agent Ledger](https://useagentledger.xyz/blog/x402-phantom-charge/) reported a paid Stellar API request that returned HTTP 402 and a subsequent request that returned data. Its vendor funded the experiment. The publisher says the first 0.02 USDC was left unrefunded by agreement.

| Stellar Mainnet | USDC | Delivery according to the buyer |
|---|---:|---|
| [07:29:36 UTC](https://horizon.stellar.org/transactions/f03a5d5b1da5c888b7d42936052241f75af8a217a55900136e8d4b4597ca4e99/operations) | 0.02 | First request settled after the HTTP failure |
| [07:32:23 UTC](https://horizon.stellar.org/transactions/9f102575897c5e277b6adee0ff7ab452373c79f6a951778b528b79db7ea40c31/operations) | 0.02 | Later request succeeded |

The [fee records](stellar-fees.json) show a separate sponsor paid 23,579 stroops per transaction. [Compare the buyer and operator costs](NET_COST.md#who-bears-a-second-payout).

We checked the [two successful transfers](stellar-retry.json) 167 seconds apart, with the same payer, recipient and USDC issuer. The ledger establishes 0.04 USDC of outflow. It cannot establish a common order ID, failed delivery or the refund agreement. The publisher’s report supplies that context. In the separate [Dexter case](FIELD_TRIAL.md#a-public-example-of-a-retry), the author explicitly attributed the extra 0.25 USDC payment on Base to a retry. Subsequent refunds there are unknown.

Run `python3 scripts/retry-evidence.py --live` for both public networks. For each price the local model compares three attempts with sufficient funds. A single grant pays once and holds a retry, then an independently approved order pays again. A buyer still needs to recover missing data. Stopping a retry after a failed response can leave the buyer without service. Neither incident establishes realized SoroFence savings or the frequency of duplicate orders.

## When a paid request fails

A buyer has two decisions after a missing response. First check whether money moved. If it did, look up the receipt or request delivery again under the same order. A second payment needs a new decision. A missing response alone says nothing about authorization.

[Settled](https://settled.tools/data) runs an automated x402 buyer. In October and November 2026 its export listed **7,134 distinct positive Base purchases** totaling 145.174488 USDC. The scout marked 288 as lacking a usable response. We re-read all 288 receipts on Base. Each contained one successful USDC debit from the scout at the reported amount. **11.456812 USDC left the wallet** across these observations. Refunds, credits and later delivery are unknown.

| Publisher observation | Payments | USDC debited |
|---|---:|---:|
| HTTP 4xx or 5xx | 206 | 8.703368 |
| Response exceeded the scout’s size limit | 21 | 1.806126 |
| Other unconfirmed outcomes | 61 | 0.947318 |

The listed recipient matched the transfer destination in 268 cases. In 20 cases it differed. Routing can involve intermediaries. We count debits from the buyer and make no attribution of fault. The scout favors cheap endpoints and revisits selected listings. One automated buyer cannot establish a market failure rate, demand on Stellar or SoroFence customer adoption.

### What can a buyer prevent?

- **Documented retry.** [Dexter reported a timeout](FIELD_TRIAL.md#a-public-example-of-a-retry) and paid 0.25 USDC twice. We verified the two debits. With one approval for the pair, the local policy allows 0.25 once. Issuing another approval allows another payment.
- **Controlled experiment.** For each of the 288 amounts and actual recipients, the [local policy replay](../scripts/receipts/delivery.py) sends an approved request, one simulated retry and a fresh approved order at the same price. The two policies each have funds and daily headroom for all three payments. Seller and amount limits allow all three. A one-use grant refuses 288 of 288 retries and accepts all 288 new orders. The payout difference of 11.456812 USDC assumes *every* flagged purchase is retried once. The export contains no such retry labels. Actual savings are unknown.
- **Stellar execution.** [Signed Testnet records](FIELD_TRIAL.md#compare-seller-limits-a-payment-id-and-a-grant) show the wrong report, the approved report and a retry paying 0, 1.5 and 0 test XLM. The vault cannot guarantee delivery or reverse the first payment. Sellers with stable payment IDs can also deduplicate retries.

### How much review work?

Suppose only orders above a threshold need individual approval. The table uses price alone before looking at outcomes. The last column counts flagged amounts that would reach review. Review does not guarantee prevention.

| Price in USDC | Reviews | Delivered | Flagged | Flagged USDC |
|---|---:|---:|---:|---:|
| All positive prices | 7,134 | 6,846 | 288 | 11.456812 |
| Above 0.01 | 1,689 | 1,585 | 104 | 10.358294 |
| Above 0.05 | 332 | 295 | 37 | 8.402126 |

Above five cents, 4.7% of purchases account for 73.3% of flagged dollars. In October this was 5.135 of 6.868850 USDC and in November 3.267126 of 4.587962. Even if every flagged dollar above five cents were recoverable, that is only about 0.025 USDC per review before fees. Start with **an existing approval** for a costly report and reuse it across workers. Keep routine lookups in a capped session. Use the [offline check](#use-an-export) to count your own distinct payments and subtract refunds before pricing a pilot.

### Reproduce the figures

After [installing the console requirements](../SUBMISSION_CHECKLIST.md#2-independent-verification-commands), run these read-only checks. The first two work offline.

```sh
python3 scripts/verify-field.py
python3 scripts/retry-evidence.py
python3 scripts/verify-field.py --base
python3 scripts/verify-field.py --scout-csv /path/to/scout-purchases.csv
```

The [reduced record](scout-payments.json.gz) derives from [Settled (settled.tools), scout purchases, 2026-12-31](https://settled.tools/data/scout-purchases.csv), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). We excluded 17 other-network observations and 35 zero-price Base rows without a transaction from 7,186 entries. We retained month, integer micro-USDC and outcome, adding transaction ID and listed payee only for flagged rows. We removed endpoint URLs, notes and response details. Separate debit records contain Base block hash, log index, actual payee and micro-USDC. The offline check uses a pinned extract. The Base option rechecks the 288 flagged debits against the public RPC. Delivery classifications and the rest of the volume come from Settled.

The original CSV SHA-256 was `f5eb7bdc4910353aee83f12d0dda8d37241a6f2f03472d0c2e568e898ea7b885`. We recovered [Settled’s published signer](https://settled.tools/data) `0x95b774e15D7DabFAd1aFc28055C24F78eBB8452A` from the EIP-191 signature over the 32 digest bytes. This signature covers the original CSV only.

<details><summary>Source signature</summary>

`0x50b4db620f8672329978d0b21529bf40dff7170ed675c4f2a385a1ec9c4fc3b31045313e4c21cad308da60869c745271cdceeb47e107ce802fdb5c9027fc728f1b`

</details>

The export grows. The CSV option compares the reduced observations for the same two UTC months.

## What we measured

**Two public recipient accounts.** From October 1 through December 30, 2026 (UTC), 478 of 545 observed USDC transfers were at or below one cent. For low-value purchases, compare approval and transaction costs with the [cost of the problem](FIELD_TRIAL.md#approval-work) before adding a grant.

| Advertised Mainnet recipient | Transfers | At most 0.01 USDC | Total USDC | Same sender and amount within five minutes |
|---|---:|---:|---:|---:|
| [Agent402](https://agent402.tools/api/hash?text=hi) | 536 | 469 | 3.765 | 17 |
| [Scopuly](https://api.scopuly.com/x402) | 9 | 9 | 0.072 | 0 |

We used the Stellar addresses in unpaid quotes observed on December 31. The [snapshot](buyer-trial.json) fixes those recipients, the UTC window and a digest of the ordered observations. The [recount](../scripts/verify-buyer.py) includes positive USDC transfers to each recipient in successful operations’ asset balance changes, excluding self-transfers. Recurrence compares successive transfers from the same sender at the same amount in different transactions. The ledger does not identify the product, prior approval or loss. These are two accounts with possible unrelated transfers. The [28-day Agent402 count](market-activity.json) overlaps this sample.

**Which buyers could reuse an approval?** We modeled a session for up to two transfers of at most 0.01 USDC each to the same seller. With a 15-minute window, 63 pairs fit among 478 transfers. If each transfer otherwise required its own approval, that would mean 415 approvals instead of 478. One sender accounted for 57 of the 63 pairs. A desk with repeated lookups is a better pilot candidate than a team making occasional purchases.

| Window | Agent402 pairs | Scopuly pairs | Senders with pairs | Most pairs from one sender |
|---|---:|---:|---:|---:|
| 5 minutes | 60 | 0 | 4 | 57 |
| 15 minutes | 63 | 0 | 4 | 57 |
| 60 minutes | 68 | 0 | 4 | 57 |

Run `python3 scripts/verify-buyer.py --live` to check the transfer digests and repeat the model. The model assumes a fresh session key for each window. In ledger order, the first eligible transfer opens a window for that sender and recipient. A second, distinct transaction before expiry and before UTC midnight closes the pair. An expired window starts again at the next eligible transfer. Each transfer counts once. Higher amounts are excluded. These timing windows cannot identify buyers, show whether the same approval would have been appropriate or establish actual labor savings. The [live session](BATCH_TRIAL.md#spending-session) uses test XLM. The [external checkout](FIELD_TRIAL.md#buyer-desk) used a separate single-payment USDC cap.

**Four public Testnet offers.** At 13:51 UTC on December 31, all four endpoints returned HTTP 402 and matched the saved purchase terms. Stellar and Mooring listed no extensions. Nirium and Rail402 listed only Bazaar. None of those responses advertised the payment identifier extension. Sellers may enforce other controls. These observations are separate from the [four relay checkouts](FIELD_TRIAL.md#three-external-sellers).

**Five workers and one approval.** In 20 local rounds with a shared journal, one of five processes claimed the order each time. With independent journals, all five claimed it in every round. These are reservations, with no funds moved. Use one shared store for this checkout. The [separate Stellar experiment](FIELD_TRIAL.md#two-workers-one-grant) used two transactions against one grant.

## Compare operating requirements

| Published decision | Reproduction |
|---|---|
| CofferHouse merged [five attempts](https://github.com/CofferHouse/cofferhouse-agent-suite/pull/97), [durable reservations](https://github.com/CofferHouse/cofferhouse-agent-suite/pull/98) and [recovery without a fresh quote](https://github.com/CofferHouse/cofferhouse-agent-suite/pull/99) in a simulated pilot. | [Five workers](../tests/python/test_checkout_recovery.py) share one journal. After simulated reply loss and a ledger outage, an archived transfer resolves payment. Delivery remains unconfirmed. |
| IPFS File Stager [enabled asynchronous claims](https://github.com/Permissionless-Software-Foundation/ipfs-file-stager/pull/61) following a Sepolia test including process termination and duplicate requests. | [Interrupted Testnet orders](FIELD_TRIAL.md#interrupted-payments) distinguish a saved delivery from unspent funds. Missing seller content requires seller cooperation. |
| [Dexter's report](FIELD_TRIAL.md#what-buyers-lost) attributes two transfers to one purchase. | [Offline controls](../tests/python/test_order_audit.py) flag the pair, count a repeated receipt once and reconcile three signed Testnet checkouts. |

CofferHouse also added [receipt reconciliation](https://github.com/CofferHouse/cofferhouse-agent-suite/pull/100). The [x402 documentation update](https://github.com/x402-foundation/x402/pull/4930) ties cached responses to request contents. These projects illustrate operating requirements. We have no confirmed external adoption of SoroFence.

The [x402 payment identifier](https://docs.x402.org/extensions/payment-identifier) supports retries. The [local cache comparison](FIELD_TRIAL.md#compare-seller-limits-a-payment-id-and-a-grant) covers one implementation.

Run the same cases after changing a wallet, provider or retry policy. Compare confirmed wrong payments, manual reconciliation time and total cost per completed order. Keep a shared database if it already enforces one atomic claim and checks the item. For separate workers without a shared database, compare [two claims against one shared vault](FIELD_TRIAL.md#two-workers-one-grant). A new grant per retry defeats that comparison.

After installing the [console requirements](../console/requirements.txt), reproduce the checks offline.

```sh
python3 -m pytest -q tests/python/test_order_audit.py tests/python/test_checkout_recovery.py
python3 scripts/verify-field.py
python3 scripts/verify-buyer.py
```

Add `--live` to the last command to repeat the Mainnet recount and fetch the four unpaid Testnet quotes. It makes read-only requests. A changed offer or unavailable service can prevent a live match. The worker experiment uses temporary directories and requires hard-link support.
