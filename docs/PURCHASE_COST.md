# What does one approved order cost?

A research team approves a market report. The provider sells an archive lookup for the same price. Later, a worker retries the approved order. A wallet that knows only the seller, amount and remaining budget sees three eligible transfers.

[Compare the transfers](https://choewonwoo1817.github.io/sorofence/#fees) · [Signed experiment](../deploy/purchase-cost.json) · [Separate HTTP purchase](../deploy/purchase-http.json) · [Market sample](#when-the-extra-check-is-worth-paying-for)

## Same parties, same price, different authorization

Three new Stellar Testnet vaults each received 20 XLM. They shared one owner, agent, seller, native asset, 1.5 XLM per-payment cap and 15 XLM daily cap. After three approved orders in each vault, the agent submitted these three requests. Each row shows **XLM transferred to the seller**, excluding network fees. All nine calls executed successfully.

| Policy | Different order | Authorized order | Retry | Total XLM |
|---|---:|---:|---:|---:|
| Amount and seller only | [1.5](https://stellar.expert/explorer/testnet/tx/ea7b14d89a81f05d73fc3aaa76b1465f8ae2e4d7f44e7ff097d4eea26e861974) | [1.5](https://stellar.expert/explorer/testnet/tx/f2f46a6ffc5192dbec604a729eae0c12597079d706d76c43f00359f5f527728a) | [1.5](https://stellar.expert/explorer/testnet/tx/49b2fcfd4a93f931f04b3f9b05f8c37d7eaa3d03ffc00821c9c3dd0702e625c0) | 4.5 |
| Single use, 120-day TTL | [0](https://stellar.expert/explorer/testnet/tx/daf836c917ff1438d6c3b0fb3f4f5535ef5b7091b78ce9eaeb842d5f039c75ec) | [1.5](https://stellar.expert/explorer/testnet/tx/84c2790b248e5cd1c259a4a8b7901bd10a703f50df85a520ffb3fc0909b7aebd) | [0](https://stellar.expert/explorer/testnet/tx/398bc305cfb35541615a4303f8b77fa77cad3e429a1dfedff5329a4abb4d83c4) | 1.5 |
| Single use, short TTL | [0](https://stellar.expert/explorer/testnet/tx/ec6861a1838c8f41febd6030475260cb8048de51772d82059504b243ce82a925) | [1.5](https://stellar.expert/explorer/testnet/tx/612e34bbeb85b4c620785e70ccc9b04ecf09b9a734e0c760c70fc122433f2969) | [0](https://stellar.expert/explorer/testnet/tx/4e0c4605101b7117f094d96d5cf75b096c7551941e8a27ae2cc8c0b00f04ddd0) | 1.5 |

The basic call takes an agent, a merchant and an amount. It has no order field. The labels describe the scripted sequence and the contract sees three identical calls. The two single-use arms also receive the same grant ID and an intent commitment. They return IntentMismatch, approval and CapabilityReplayed in that order. The third call is a fresh signed transaction with the same order. The 3 XLM difference is an experimental payout difference. A seller with its own duplicate checks could already reject a second request.

## Network charges on three ordinary purchases

We rotated the order of the three arms each round. Within each round the two single-use arms used identical grant terms, including the same expiration ledger. Each grant and redemption was signed separately. The basic and short TTL vaults used the same WASM. The 120-day TTL vault ran the [archived payment build](payment-source.zip). Separate deployments mean distinct ledger entries. All 37 transactions closed on 29 December 2026 UTC on Testnet.

| XLM fees | First purchase | Second | Third | Total | Of which rent |
|---|---:|---:|---:|---:|---:|
| Basic | 0.0050220 | 0.0013732 | 0.0013732 | 0.0077684 | 0.0036495 |
| Single use, 120-day TTL | 0.2632778 | 0.2027674 | 0.2027674 | 0.6688126 | 0.6615623 |
| Single use, short TTL | 0.0179921 | 0.0143435 | 0.0143435 | 0.0466791 | 0.0394289 |

The two single-use totals include all three owner grants and all three agent redemptions. The short TTL total was **93.02% lower than the 120-day TTL total** and **0.0389107 XLM higher than basic**. Per order the average extra charge over basic was 0.0129702 XLM. Excluded from all three columns are module upload, initialization, funding, agent registration and the separate substitution and retry scenario. Setup transactions are in the log. A new vault needs setup even when it processes only one order.

The measurement is small. Local time from preparation through polling, summed across the calls for each order, ranged from 4.3 to 5.6 seconds for basic, 8.7 to 9.9 for the 120-day TTL and 8.6 to 19.6 for the short TTL. Times exclude human approval and are observations from the runner. A fee reduction does not establish a latency improvement or a mainnet price.

### Where the fees went

The [policy](../contracts/orbitguard-policy/src/storage.rs) keeps grants, consumption markers and the daily total in persistent storage. For a grant with up to 17,280 ledgers left, the extension target is 17,280 ledgers. The daily bucket targets 34,560 ledgers when at or below 17,280. Long grants and agent policies retain the 120-day extension target. These are extension targets, subject to the network minimum. Time-based spending rules still use the ledger timestamp and the exact inclusive grant expiry.

After a persistent record leaves hot storage, a subsequent access may require restoration and incur another fee. The record is not deleted. This comparison measures active purchases, excluding later restoration. The test suite covers expiry, replay, daily rollover and long grants. See [Stellar storage](https://developers.stellar.org/docs/build/guides/storage/choosing-the-right-storage) and [fee accounting](https://developers.stellar.org/docs/learn/fundamentals/fees-resource-limits-metering).

### Independent x402 settlement

A fourth vault paid a local market-data API on Stellar Testnet. The owner [issued one grant](https://stellar.expert/explorer/testnet/tx/68d3260598c8962c5f2c02dc562bbd61e73887ad845fe63775e39a18f7cbdecd) and the agent [paid 1.5 XLM](https://stellar.expert/explorer/testnet/tx/ca30ad1773a21e5e29dc07fec62a629496f7d0d69c2a57238674a377f761d806) in ledger 6508820. The vault retained 18.5 XLM. The local API returned 402, 200, 402, 402 for an unpaid request, a valid receipt, repeat submission and reuse of the transaction with a fresh challenge. The ledger confirms the payment. HTTP status and delivery are local observations. The separate [120-day TTL purchase](../deploy/x402-capability-proof.json) remains independently verifiable.

## When the extra check is worth paying for

On 29 December 2026 UTC we counted HTTP method and path pairs in [Agent402's public OpenAPI catalog](https://agent402.tools/openapi.json). We selected offers advertising Stellar public-network USDC via x402, grouped fixed USD amounts by decimal value and excluded 33 dynamic prices. **576 of 592 fixed-price operations shared a price with at least one other operation** across 42 distinct price points. For example, article extraction and PDF processing both listed $0.001. The catalog also lists 516 at one cent or less. [Saved price counts and source digest](catalog-prices.json) · [Counting code](../scripts/catalog-prices.py)

This is one provider's catalog. It shows why price alone can leave an order ambiguous. It does not establish a common payout address, successful transactions, wrong orders, customer demand or savings. No third-party API was purchased. The Testnet trial priced a separate local API in XLM. The posted USD prices and Testnet XLM fees are different units.

An independent [October survey by Fizzl](https://fizzl.eu/research/x402-stellar-october-2026/) found 577 of 631 listed Stellar offers at one seller. [Stellar's x402 documentation](https://developers.stellar.org/docs/build/agentic-payments/x402) explains settlement. Neither source establishes adoption of SoroFence.

**First use case.** A platform lead who already approves individual data purchases can bind each approved job to its order before handing it to a worker. Use the extra check selectively when a substitution or duplicate would be costly. For cheap requests already covered by merchant idempotency, first compare the additional cost with the value of order-level control.

**Pilot decision.** Over a fixed week, match approved job IDs to actual invoice lines. Count only unrecovered charges that existing controls missed and the grant would have stopped. Convert the incremental fees at the team's observed rate and include approval time, reconciliation time and delays to essential jobs. Keep the rule only if the net benefit is positive on a later week and essential-job delays do not increase. A budget replay estimates holds. It cannot prove customer savings.

## Reproduce the numbers

After installing the [console dependencies](../AGENTS.md#1-run-the-console), run from the repository root. All these checks are read-only.

```bash
python3 scripts/verify-purchase-cost.py
python3 scripts/verify-purchase-cost.py --live
python3 scripts/verify-capability-payment.py --optimized --live
python3 scripts/catalog-prices.py
```

The offline check reads [37 signed records](purchase-cost-xdr.json.gz), verifies sources, signatures, deployments, grant terms, contract results, event commitments and payouts, and adds fees in stroops. The rent breakdown is taken from saved RPC metadata. The live flag checks signed envelopes, result XDR and ledgers with Horizon. For the [six HTTP records](purchase-http-xdr.json.gz), omit the live flag to work offline. Download the public OpenAPI file and pass its path to the catalog script to recount a fresh snapshot. Compare the digest before expecting identical totals.

For an independent run with new Testnet transactions, follow the [build instructions](../AGENTS.md#verify-the-contract-build). Extract [the payment workspace](payment-source.zip) and [the cost trial workspace](verification-records.zip) into separate directories and build each with Stellar CLI. Use the policy binaries in that order. Supply their policy WASM paths to [the generator](../scripts/measure-purchase-cost.py) with `--control`, `--optimized`, `--deploy-testnet` and `--out .data/new-run.json`. Create the output directory first. The runner uses fresh Friendbot-funded keys in memory and writes a new public transaction log. Prices, close times and fees can change.
