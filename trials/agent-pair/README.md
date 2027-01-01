# Two worker keys, one API purchase

[Check ten receipts](../../docs/pair.html) · [Soroban worker contract](src/lib.rs) · [Signed records](proof.json.gz) · [Earlier single-agent trial](../../docs/HANDOFF.md)

A research desk can run two workers with different signing keys and no shared order database. The buyer registers a Soroban contract as one vault principal. The contract authenticates either worker and passes the signed order digest, amount, merchant and grant ID to the vault. The buyer must reuse one grant across both workers. A fresh grant authorizes another payment.

## Stellar Testnet

| Step | Ledger | Signing key | Vault decision | Paid to seller |
|---|---:|---|---|---:|
| [Other report](https://horizon-testnet.stellar.org/transactions/c870e41ead85b033d479b054a80b04ec15ebb101878bf9f713d3cda8675fe7c9/operations) | 6,554,092 | A | 13, wrong order | 0 |
| [Market report](https://horizon-testnet.stellar.org/transactions/58182a30e5a2e1cb4e04e736900f1709c3e9f4fc041df43267af44241d15b26e/operations) | 6,554,093 | B | 0, approved | 1.5 test XLM |
| [Market report](https://horizon-testnet.stellar.org/transactions/cbd57b48338d87fd3c928edf4a8c73fe6d707dd1bf8d0a42e603c990820fb9db/operations) | 6,554,093 | A | 12, already spent | 0 |

The [buyer grant](https://horizon-testnet.stellar.org/transactions/b132cf633d11b6cee8c8f8bd5c2a7efac3e5c635d72eee6be613b05272373c0e/operations) covered one market report. The vault held 4.5 test XLM. Both matching calls executed successfully. Only one emitted a native transfer to the test seller. One client prepared two independent envelopes and submitted them from two threads. The ledger establishes the two signed calls and their results. The [external Rail402 checkout](../../docs/BUYER_CHECK.md#one-approval-two-cities) uses a separate relay and journal for delivery.

- Vault `CCL7V2M4FC4EJ6F43VLJ3H6NFVL5JMSVTVX4IWNOKA374ZOEYAKYEMR2` uses the [checkout policy](../../deploy/purchase-build.json).
- Worker contract `CB3VG57CEQ7Y6GFA6IXAWAWUGH5TV2XLE4KG6BCZCWBIYVP355ZDYH36` uses SHA-256 `58e0d790c61473cdf8864e9f093725571628be8f5221cbce78117266e0b40e84`.

## Check the recordings

From the repository root with [Python dependencies](../../console/requirements.txt) installed, run the two offline checks. Add `--live` to either command for read-only comparisons with Stellar Testnet Horizon or Base respectively.

```sh
python trials/agent-pair/verify.py
python trials/agent-pair/market.py
```

The first command checks all ten transaction signatures, contract creation and arguments, scope, decision codes, event commitments and transfers. To compare the worker binary on Linux with Rust 1.101.0, target wasm32v1-none and Stellar CLI 30.1.0, run the following.

```sh
(cd trials/agent-pair && stellar contract build)
python trials/agent-pair/verify.py --wasm trials/agent-pair/target/wasm32v1-none/release/sorofence_agent_pair.wasm
```

For a **new Testnet experiment** with a new directory, run the next two commands. The first uses Friendbot, four disposable accounts and two fresh contracts. The policy code must still be available on Testnet. Scheduling may put the calls in different ledgers. The second checks the new records against Horizon. For a lost reply after all ten hashes were saved, use `python trials/agent-pair/run.py output/fresh-pair --recover` to read those hashes without resending.

```sh
python trials/agent-pair/run.py output/fresh-pair --deploy-testnet trials/agent-pair/target/wasm32v1-none/release/sorofence_agent_pair.wasm
python trials/agent-pair/verify.py --live --recording output/fresh-pair/proof.json.gz
```

## Which buyers benefit?

A stable seller-enforced payment ID handles repeats under that ID. A shared database can check the approved order too. If all workers can submit identical signed bytes, the [single-envelope route](../../docs/HANDOFF.md) avoids separate signature and grant fees. The two-key route serves buyers who need distinct signatures after dispatch and lack a common database.

In a [published x402 experiment](https://useagentledger.xyz/blog/x402-phantom-charge/), [two Stellar payments](../../docs/BUYER_CHECK.md) of 0.02 USDC settled 167 seconds apart. The publisher reports that the first response failed and the initial charge remained unrefunded by agreement. An unrelated [Western Australian audit](https://audit.wa.gov.au/reports-and-publications/reports/auditing-of-payroll-and-other-expenditure-using-data-analytic-procedures/what-did-we-find/) found ten duplicate payments totaling AUD 51,545. AUD 6,875 remained outstanding at the time of reporting. Recovery matters when evaluating cost. Neither sample estimates a buyer's future retry rate.

### Same price, different paths

[Settled (settled.tools), scout purchases](https://settled.tools/data), retrieved 1 January 2027, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The [derived file](same-price.json.gz) selects delivered, positive-price Base transactions, hashes authorities and paths, omits query strings and adds public USDC transfer observations. For the [dated CSV](https://settled.tools/data/scout-purchases.csv) with SHA-256 `e3dcf16056dfaf140f263115db98bf727ee6cfc14f0e970171892c9ede2518dd`, add `--csv PATH` to market.py to reproduce the reduction. The upstream export grows over time.

Of 6,914 selected observations, 100 consecutive pairs within groups matched on advertised recipient, authority, method and price, with distinct paths at most 60 seconds apart. The 196 distinct transaction receipts confirmed amounts. We excluded 16 pairs where at least one recipient differed. The remaining 84 pairs cover 168 distinct payments to 50 recipients. These are observations from one scout, not 50 buyers.

For each pair we approved the second path in a local ledger, substituted the first, submitted the approved path twice and issued a separate approval for the first. All 84 runs returned mismatch, approval, replay refusal and approval in that order. This tests whether the policy distinguishes requests. The source data contains no label for buyer intent or avoidable losses.

### Cost of separate keys

Stroops charged in the recorded trial and the [SQLite control](../../docs/HANDOFF.md) used as a proxy for simple payments follow. The control was measured separately. Both exclude account funding.

| Component | Two workers | Plain payment |
|---|---:|---:|
| Setup once | 9,681,940 | 4,940,018 |
| Per order | 117,007 grant + 114,287 payment | 62,021 |
| Repeat with a fresh payment ID | 16,765 | 62,021 |

The wrong report cost 10,129 stroops separately. For 1,000 valid orders of 1.5 test XLM, the incremental cost before retries is 174,014,922 stroops. Each avoided second charge saves the unrefunded share of 15,000,000 stroops plus 45,256 in fee difference. Assume one repeat at most per order, no database overhead and a review cost of 12 test XLM per hour. These are scenarios.

| Refunded share | Avoided second charges needed | With 30 extra seconds per order |
|---|---:|---:|
| 0% | 12 | 79 |
| 90% | 113 | 760 |
| 100% | Over 1,000 | Over 1,000 |
