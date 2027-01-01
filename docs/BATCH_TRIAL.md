# One approval, one payment

[Sign a Testnet order](https://choewonwoo1817.github.io/sorofence/live.html#device) · [25 signed transactions](batch-trial.json.gz) · [Build manifest](../deploy/build.json)

## Spending session

In [the session run](session-browser.json.gz) a disposable device credential authorized a 15-minute session with a single seller and a public 0.02 test XLM cap. [One signature](https://horizon-testnet.stellar.org/transactions/fba86a29e5d855f18c7bc183969f70bcb1e9e0cbb6c7203b05dca51fe8b5b200/operations) covered [two](https://horizon-testnet.stellar.org/transactions/e663686bbb5426809841b5ad96feaed50c4a40c3820449a80e13ae5fc675c425/operations) [lookups](https://horizon-testnet.stellar.org/transactions/68026e019eaa96397ef3bbcb2fb1e4a29e217b3fcec6da73e2003fed7360a241/operations) of 0.01 XLM each. The session key signed those transfers. A 1.5 XLM report exceeded the per-call limit and required a [separate passkey signature](https://horizon-testnet.stellar.org/transactions/af4e0ad81acb896ecfc275f55718f1e87e439b1136661606888db935fd6ee540/operations). [Archive](https://horizon-testnet.stellar.org/transactions/ecb7fa1a1afe44bddecdd3946004c18747f47096ab4ed876d47f4198e06f54cf/operations) and [the retry](https://horizon-testnet.stellar.org/transactions/c341420fa213d843feed01ce2b16215158fb78c258195a21b0c84845c36e0b9f/operations) paid zero. [Market intel](https://horizon-testnet.stellar.org/transactions/a1d68ae8ed04ed314be16d8b1d9c3c668103eafb3781f744ccb5991993de1330/operations) paid 1.5 XLM. Total seller receipts were 1.52 test XLM.

Chrome used a virtual CTAP2 authenticator at `https://localhost` with the release page served from local files. The 15 Testnet transactions took 79 seconds in that run. The session grant cost 1,671,855 stroops and the two lookups cost 827,604 and 12,020. The second used an existing daily record. Those three operations alone cost 0.2511479 test XLM. This small sample demonstrates fewer prompts. It cannot establish lower total costs. The [private budget and external USDC transfer](FIELD_TRIAL.md#direct-session) use a separate account.

Run `python3 scripts/verify-contract-trial.py --batch` with Node.js and the console requirements. It checks these 15 transactions and the separate 25 below. Add `--live` for Horizon. Use [the session button](https://choewonwoo1817.github.io/sorofence/live.html#session) to run the XLM route on your own device.

## Browser checkout

Check the selected report above the start button. When the signing prompt appears, select **Sign** within 60 seconds. If you miss it or cancel the device prompt, you have one more 30-second window to start signing the same order. Each device prompt is limited to 90 seconds. After the retry, start a new run.

Select **Use a device passkey**. Create a test credential, keep the tab open and select **Sign market-intel · 1.5 test XLM** or **Sign archive · 1.5 test XLM** when the order is ready. The setup key registers the public key and site. The passkey authorizes the single-use grant on Stellar Testnet. **Inspect signed authorization** opens the receipt.

The [pictured run](assets/order-result.png) used Chrome with a virtual CTAP2 platform authenticator on GitHub Pages. The recorded assertion verifies the origin, user presence, user verification and signature over the grant. A physical authenticator and a specific biometric method cannot be inferred from it.

| Order | Seller received |
|---|---:|
| [Approve Market intel](https://horizon-testnet.stellar.org/transactions/05d31b2651b5eddf20d2da0f222363c5c29334a7fa89b526271a0b83002313c9) | 0 |
| [Request Archive at the same price](https://horizon-testnet.stellar.org/transactions/93a30590f3d64a2d31fe9b7f306dfe66afbc407cc2bc938b1c10234cf374b137) | 0 |
| [Buy Market intel](https://horizon-testnet.stellar.org/transactions/149dd0bfb275a9b57621678b26086a80910d1b4378a6937999f4c9b57f62544e) | 1.5 test XLM |
| [Retry the payment](https://horizon-testnet.stellar.org/transactions/911b94d17f992d4812b4a5f9f878adb5329826eee30eb80a4204b614a05cfa22) | 0 |

The [policy upload](https://horizon-testnet.stellar.org/transactions/3e2d5f91d08b8025eb8f4e2cec4de58dd6ca66ecfe6e82d8040b22dfd5170b25) and 12 browser transactions use a disposable vault. The [external USDC purchase](FIELD_TRIAL.md) is separate.

## Private budget

The 25 transactions use the [recorded manifest](../deploy/build.json). Its [budget source](batch-budget.rs.gz) and [account source](batch-account.rs.gz) replace the corresponding `src/lib.rs` files in the [release inputs](../deploy/release.json). The offline batch check compares the reconstructed source hashes. The release targets 17,280 ledgers for a persistent intent marker and 34,560 for daily accounting. The network minimum may be longer. Restoring archived records preserves replay protection. UTC time determines the spending day.

The [Rust verifier](../contracts/sorofence-zk-budget/src/lib.rs) checks each encoded point and scalar and computes each Fiat–Shamir challenge. It derives a separate nonzero weight for each branch from the full statement and proof. A single native BN254 multi-scalar multiplication checks the weighted branch equations and the reconstructed remaining budget. The [Python verifier](../sorofence_core/zk_budget.py) checks the branches separately.

We registered a budget on a disposable contract, verified a 12-bit proof, [switched that contract to the batched build](https://horizon-testnet.stellar.org/transactions/52787b7bb24a18b58abb588d3be23a31710823ad8ce4b36240438863bd86def0) and repeated the same serialized operation. The contract address, proof, day, agent, intent and merchant stayed fixed.

| Testnet operation | Instructions budgeted | Result |
|---|---:|---|
| [12-bit, separate multiplications](https://horizon-testnet.stellar.org/transactions/335fa98cb990e6c8e50123263cb007ae6a3a3a4c68840d83910e6f921d2305f7) | 87,741,985 | Valid |
| [12-bit, single MSM](https://horizon-testnet.stellar.org/transactions/354cc9db3b98118f03cacbab8d32acd6b577d87bff86776bf59903d7ba18a38c) | 22,910,021 | Valid |
| [Payment with that proof](https://horizon-testnet.stellar.org/transactions/a23213ec89d3af81030aa834bc1b07da015b1033e84da0630b8579fae89d95a2) | 24,001,359 | 4 test XLM |
| [16-bit, single MSM](https://horizon-testnet.stellar.org/transactions/9d918d88499f5c22927fc21c006b3c831e4ab0472b57eda04679e7dc5e043377) | 29,086,568 | Valid |
| [Payment with the 16-bit proof](https://horizon-testnet.stellar.org/transactions/3bfe443a9e4a2c89ecfbe8a76957a0bae5998cef35cc048ddeac12dcf55d0d77) | 30,271,364 | 4 test XLM |

The **73.9% reduction** compares the first two signed instruction budgets for one proof. The [two-term MSM trial](CONTRACT_TRIAL.md) measures a different implementation. The [12-bit payment](https://horizon-testnet.stellar.org/transactions/a23213ec89d3af81030aa834bc1b07da015b1033e84da0630b8579fae89d95a2) incurred 398,487,528 stroops in fees to send 4 test XLM. The 16-bit payment incurred 1,080,161 stroops. These are individual Testnet observations. They do not establish a fee or latency advantage. The 16-bit run uses another agent with a range of 0–65,535 units. The daily limit stays committed. Payment amounts remain public.

A local Soroban SDK 30.1.0 replay of the same WASM calls estimated 84,010,945 and 21,672,382 CPU instructions for the matched 12-bit proof. Estimated memory rose from 1,472,555 to 1,823,988 bytes. The 16-bit check used an estimated 27,520,117 instructions and 1,988,909 bytes. Each call was measured twice with the same result.

The batch verifier uses a transcript-derived probabilistic check. This Testnet experiment demonstrates execution and cost on these inputs. It has not been independently audited.

## Reproduce

Use Python with the console dependencies and Node.js 22.12+ for P-256 verification. The first two commands work offline. The receipt checker also verifies each proof branch individually in Python. The last also compares every envelope and result to Testnet Horizon.

```sh
python scripts/verify-wasm.py --current --compare-source
python scripts/verify-contract-trial.py --batch
python scripts/verify-contract-trial.py --batch --live
```

[Build all four WASMs](../AGENTS.md#verify-the-contract-build) to check the binary hashes. The offline archive remains usable when public history expires.
