# When the payment worker disappears

[Check the three seller transfers](https://choewonwoo1817.github.io/sorofence/#handoff) · [Trial records](handoff.json) · [Signed transactions and results](handoff-xdr.json.gz)

A buyer can give several runners one approved payment without giving them a signing key or a shared database. In our Stellar Testnet trial, three processes submitted copies of one signed transaction and exited before saving a receipt. A fourth process confirmed a single 1.5 test XLM payment and reopened the approved sample report. **The network fee matched a shared SQLite claim.** The difference for the operator is where coordination happens.

## Recover from the grant

[Find the payment on Testnet](https://choewonwoo1817.github.io/sorofence/#race) · [Signed envelopes and results](worker-race.json) · [Event metadata](worker-events.json.gz)

A treasury may keep its approval log even when its runners lose their replies. The [browser lookup](recover.mjs) starts with the grant transaction ID and the expected owner and vault. It reads the seller and order terms from that registration. Neither spend hash is an input. The lookup reads the seller's subsequent operations, matches all seven invocation fields and follows the discovered hashes to the two Horizon results.

**Two successful calls, one transfer.** The owner deposited 4.5 test XLM. Both calls could have been funded. In ledger 6,540,102 two fee payers submitted different transactions with independent signatures from the same authorized agent. The first transferred 1.5 test XLM. The second returned decision 12 and transferred zero. Both paid network fees.

The [offline check](../scripts/receipts/worker_race.py) verifies the deposit, grant and two calls. It checks the signatures, grant arguments, event and return commitments, spending total, transfers and net fees. Run `python scripts/verify-handoff.py --live` to compare the signed envelopes and results to Horizon. The four transactions here are separate from the 13 in the worker shutdown trial.

The browser simulates missing replies by starting without the spend hashes. After discovery it checks the two results against the pinned archive. The two calls in one ledger are specific to this trial. A receipt confirms settlement. The seller still controls delivery.

### Look up another grant

Call `lookupPayment(sdk, {grantId, vault, owner})` from [recover.mjs](recover.mjs) with the Stellar SDK and the buyer's expected Testnet registration hash, vault and owner. This read-only function supports direct, single-signer calls for an exact-price native XLM payment to an account. The contract permits spending below the ceiling. This lookup requires the full quoted amount.

The lookup verifies the source signatures and reconciles the signed invocation arguments with Horizon. It follows up to ten pages of 200 seller operations and checks up to 20 matching attempts. It returns receipts only when exactly one has the expected transfer. The grant remains usable through its expiry ledger. Missing or contradictory records, a stalled cursor and an exhausted search budget leave the payment unresolved. Never issue another payment on that basis.

Horizon supplies settlement and balance changes. The archived Python verifier also checks the two agent signatures and the contract's event and return commitments. A new grant has a separate consumption record. Buyers must reuse the same grant across workers for one order.

## Compare the four routes

[Change the assumptions](https://choewonwoo1817.github.io/sorofence/#costs) · [Calculator](route-cost.mjs) · [Reproduction tests](../tests/js/recover.test.mjs)

For a concrete decision, take 1,000 valid orders of 1.5 test XLM each. Suppose 12 get one extra attempt with a new payment ID. Assume no refunds, incremental review or database overhead. The table excludes the common 1,500 test XLM of authorized purchases.

| Method | Network fees in test XLM | Unrecovered extra principal | Total extra cost |
|---|---:|---:|---:|
| Payment ID alone | 6.2765252 | 18 | 24.2765252 |
| Shared SQLite order claim | 6.2021000 | 0 | 6.2021000 |
| Copies of the same signed transaction | 6.2021000 | 0 | 6.2021000 |
| One grant with independently signed calls | 23.1063244 | 0 | 23.1063244 |

These are projections based on individual Testnet measurements. The repeated requests are hypothetical. The calculation uses integer stroops and charges both successful calls even when one returns a refusal.

- A stable payment ID suppresses every repeat at the seller. If IDs change, the ID-only model settles every new ID. We use the 62,021-stroop SQLite payment as the price of a plain payment. A refund reduces extra principal only.
- A reachable atomic order database or copies of a single pre-signed transaction pay 62,021 per order. Include only incremental database cost. Copies are useful when every runner can submit the same bytes.
- A grant costs 230,827 for one call in the handoff trial and 250,514 for two calls in the separate race. For N repeated orders the network projection is `(1000 − N) × 230827 + N × 250514`. Each second of additional review per order adds 1,000 seconds at 12 test XLM/hour.
- With new IDs, no refunds and no additional review, the grant first beats the ID-only model at **12 repeats per 1,000**. A 30-second review moves that to **78**. A stable ID remains cheaper on retries alone. At 12 repeats, shared storage must cost over 16.9042244 additional test XLM per 1,000 for the grant to cost less than SQLite.

The [ordinary purchase model](FIELD_TRIAL.md) uses a separate average fee premium for a different question, the cost of preventing wrong purchases. These thresholds cannot be combined. No trial measured buyer support costs, a production outage rate or customer savings. For an actual comparison [reconcile the two order logs](BUYER_CHECK.md#compare-two-checkouts), including credits, fees and staff time.

## Which control fits?

- **One signed payment, several runners.** Save the signed packet once and distribute copies. Each runner checks the buyer signature, expected order ID, report digest, seller, price and exact transaction. [Stellar sequence numbers](https://developers.stellar.org/docs/learn/fundamentals/transactions/operations-and-transactions) prevent a second settlement of those same bytes. The ledger is shared state. Runners need no common writable store.
- **Several transactions can spend one approval.** A one-use Soroban grant adds an on-chain check of the approved intent. In a [separate race](FIELD_TRIAL.md#two-workers-one-grant), two different transactions used the same grant in one ledger. Both executed and only one paid. A fresh grant, or an independent ordinary spending permission, is outside that guarantee.
- **Every worker already reaches the same order database.** Keep its atomic claim. It reduced RPC submissions from three to one here. The same signed packet can help a replacement recover if the database becomes unavailable.

A buyer must issue **one** packet per order, keep a durable copy before dispatch and send the expected buyer key and order ID through a trusted channel. Issuing new transactions for one order defeats the signed-copy approach. Anyone with a valid packet can submit it during its time window. Keep live packets private.

## Cost of one completed order

Each column used the same owner, signing agent, test seller, policy WASM, 20 test XLM deposit and 1.5 test XLM price. Each had a separate order and fresh vault. All amounts below are stroops (10,000,000 per test XLM), after network refunds.

| Observed per vault | Shared SQLite | Signed copies | Copies with grant |
|---|---:|---:|---:|
| Workers / reported submissions | 3 / 1 | 3 / 3 | 3 / 3 |
| Seller transfers | [1](https://horizon-testnet.stellar.org/transactions/2fda59fbd01a0b44fde390c5f25e529757f2431f907b012450b00ed81f736e5d/operations) | [1](https://horizon-testnet.stellar.org/transactions/d6c8a1e40d9836297f54c990cea3291a89d3d4a9b21300d929e773e54044c944/operations) | [1](https://horizon-testnet.stellar.org/transactions/0826ad21269ce8086ba34c0546a99ab2f90be8b1fdde61459d3f951e8e3bfee1/operations) |
| Payment fee | 62,021 | 62,021 | 114,041 |
| Grant registration | 0 | 0 | [116,786](https://horizon-testnet.stellar.org/transactions/a5ce4cd93c85a79226d67c44e3b5ce900ece461e48de0afc1a154bf39dad7447/operations) |
| **Order fees** | **62,021** | **62,021** | **230,827** |
| Setup fees | 4,940,018 | 4,940,018 | 4,940,018 |
| **Fees including setup** | **5,002,039** | **5,002,039** | **5,170,845** |
| Additional payments on recovery | 0 | 0 | 0 |

The grant cost 168,806 extra stroops. Both ordinary payments call `spend`, which leaves the report check to the signed packet. Only `spend_with_capability` also checks the intent inside the vault. The [wrong-item and refund comparison](NET_COST.md) uses a different workload and a modeled database fee.

**What if the transactions have different hashes?** In the [separate two-worker trial](FIELD_TRIAL.md#two-workers-one-grant) the [grant](https://horizon-testnet.stellar.org/transactions/64f305fd6375a92838990f381e5c60c7ec60123221e284c919ae69d55da45e8d) cost 113,711 stroops. The [paying call](https://horizon-testnet.stellar.org/transactions/1c009d178e2129c11f13c30cbe28806e79789c4d3477f32d8417219227797267) cost 115,783 and the [second call](https://horizon-testnet.stellar.org/transactions/ff0522a8478acfb473ae30b0336cd7b7a36cabf27ea1c8e04cde840f86a48d22) cost 21,020 despite moving no funds. That is 250,514 stroops before setup. Check `fee_charged` on each live record. These three hashes sit outside the 13 archived here.

Setup covers creation from existing WASM, deposit and agent registration. The deposit is working balance. The seller price, Friendbot funding and any WASM upload are excluded from fees. This is one run per case. Database hosting, RPC traffic, packet storage and staff time are unpriced. There is no measured dollar saving.

## Issue one payment per order

Use the original 32-character lowercase hexadecimal buyer order ID for every retry. The [issuer](../x402_demo/dispatch.py) checks the signed transaction and order terms before signing. It holds a SQLite write transaction while checking the issuer and order, then commits the signed packet before releasing it. The same ticket returns the saved packet. A different payment for that order or a second assignment of the same payment stops before signing.

The issuer keeps `approvals.sqlite3` in its private Testnet directory. Set `SOROFENCE_CHECKOUT_HOME` to an existing absolute path on a durable local disk or use `~/.sorofence/testnet`. Only the issuer needs this store. A runner receives one packet and the buyer's trusted public key and order ID. Keep live packets private. Anyone holding one can submit its exact payment until expiry.

After an interruption before the packet was copied, look up the original at the issuing desk. Replace the two placeholders with the original buyer references.

```sh
python scripts/agent-order.py --from-issuer --issuer OWNER_PUBLIC_KEY --order ORDER_ID
```

This command only reads the network. The issuer journal protects one issuing desk. Separate stores, fresh order IDs and direct contract registrations are independent. In the local console and MCP demonstrations, a task ID identifies one approval for the lifetime of that demo state. Inspect the original after a conflict. Use a different task ID for a genuinely separate order.

## Reopen an order without a wallet

From the repository root with [console dependencies](../console/requirements.txt) installed, run the first command offline. The second compares all 13 records to Horizon and counts transactions including failures for the three accounts in ledgers 6543014–6543029.

```sh
python scripts/verify-handoff.py
python scripts/verify-handoff.py --live
```

Export the signed-copy order to a new file. The next command starts a separate read-only worker. It derives the transaction hash from the signed packet, verifies the original envelope, result and transfer, then returns the sample report and its SHA-256 digest.

```sh
python scripts/verify-handoff.py --export handoff-order.json
python scripts/agent-order.py handoff-order.json --issuer GBLPMAOIMSBLOSGIJ54T6T4F2LHNTPIPDUFZRMBAWKZXHP3XL7XLFNZJ --order 17c4dca755d15566452ed8a839fb51bc
```

- If a worker stopped **before sending**, an operator can allow one submission with `--submit-same` on a current packet. Only an initial transaction lookup returning 404 allows it. An [RPC acknowledgment](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/sendTransaction) cannot release the report.
- If the response was lost, poll the same hash. A successful vault invocation can deny a payment. Recovery requires exactly one matching native transfer. An expired packet can still confirm a past payment. A missing or uncertain result stays unresolved. Never generate a replacement on timeout.
- The demo reconstructs a deterministic public report from the local catalog. Recovering a private seller response requires a saved copy or seller support. The [Rail402 weather purchase](BUYER_CHECK.md#one-approval-two-cities) uses a shared journal.

## What the records prove

The [verifier](../scripts/receipts/handoff_proof.py) checks signed envelopes, policy identity, arguments, execution results, fee events, refunds and seller transfers. The [worker experiment](../scripts/measure-handoff.py) records process exits and timings locally. The ledger cannot count identical RPC attempts or prove a process stopped. A start barrier aligned three processes on one host. Each sender exited after the RPC call without recording the reply. The fourth worker received the original packet and buyer references. The [fault tests](../tests/python/test_handoff.py) simulate lost responses and unavailable history. [Recovery tests](../tests/python/test_dispatch.py) cover interruption before submission.

For a **new** experiment only, `python scripts/measure-handoff.py --deploy-testnet --new-directory output/handoff-run` creates disposable Friendbot accounts and three fresh vaults on Stellar Testnet. The directory must be new and the recorded policy WASM must still be available. Each run creates different orders. Reconcile an interrupted run from the original packet instead of starting another run.
