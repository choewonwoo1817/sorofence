# Two-term MSM and passkey trial

For the [single-MSM comparison and 16-bit payment](BATCH_TRIAL.md), use the separate 25-transaction record. The 22 transactions below reproduce the two-term comparison.

[Open the checkout](https://choewonwoo1817.github.io/sorofence/live.html#device) · [Download the 22 signed transactions and results](contract-trial.json.gz) · [Build inputs](../deploy/contract-build.json)

## Device approval

Choose a report and select **Use a device passkey**. Create a new test credential on a device that supports P-256. Leave the tab open while Friendbot funds the disposable accounts. Select **Sign market-intel · 1.5 test XLM** or **Sign archive · 1.5 test XLM** within 60 seconds and confirm on the device. **Inspect signed authorization** opens the public transaction.

The owner smart account uses a temporary Ed25519 setup key to register the passkey and bind the site. The passkey signs the single-use grant. The agent submits the payment. The public assertion includes the site and public key material. The test credential may remain in the device’s credential manager.

Chrome used a virtual CTAP2 platform authenticator at `https://choewonwoo1817.github.io` for this recording. The signature binds the grant to the Testnet network, smart account, invocation, nonce and expiration. User presence and verification flags are set. These flags do not identify which biometric or PIN a person used.

| Recorded action | Result |
|---|---|
| [Approve Market intel](https://horizon-testnet.stellar.org/transactions/0f1fbb2035f2cd9b43cbfe178dadd314e5d8fa4b9b93d22e28a225090de43967) | WebAuthn P-256 grant |
| [Request Archive](https://horizon-testnet.stellar.org/transactions/1b4555e37518a8ec1e9ac6d2643075577dc3c0b554bd684567d67a32cd46d5cb) | Different order, no transfer |
| [Buy Market intel](https://horizon-testnet.stellar.org/transactions/9c4793e92cc752159d04f9c6f319870ddb395f072da91b0ff3f41d9ec5b319a0) | 1.5 test XLM |
| [Retry](https://horizon-testnet.stellar.org/transactions/30ca66b8605087319785f559f063b3ced3696571001a18c9d572207917c29bf7) | Grant consumed, no transfer |

The [policy upload](https://horizon-testnet.stellar.org/transactions/2745246f072d9a180a43eaa5eb9abddce4030339b71ddec5581f071279f8988d) and 12 browser transactions are separate from the [external USDC checkout](FIELD_TRIAL.md).

## Private budget

The [single-MSM trial](BATCH_TRIAL.md) covers both 12- and 16-bit proofs. This two-term comparison uses the [archived sources](contract-trial-source.zip).

The [two-term verifier](contract-trial-source.zip) evaluates each of the 24 branch equalities independently using a two-term native BN254 multi-scalar multiplication. A final weighted sum still reconstructs the 12-bit commitment.

We deployed a disposable budget contract, verified one proof, [changed its code](https://horizon-testnet.stellar.org/transactions/669e509159ad0d95a5bb009dabc0d179232f79b94541b8c1e46f9e2078c56d65), then repeated the identical serialized operation. The address, proof, agent, merchant and committed budget stayed fixed.

| Testnet call | Instruction budget in signed envelope | Result |
|---|---:|---|
| [Separate multiplications](https://horizon-testnet.stellar.org/transactions/6b3b92d9d915864520afa031b6be08365e1b5967f3383b2f66008f85369ca28c) | 87,727,425 | Valid |
| [Two-term MSM](https://horizon-testnet.stellar.org/transactions/c2efcffe7f7b2587055521b5d86dc8032f919ac0779a8e46fe2d51827f4a385e) | 58,732,548 | Valid |
| [Payment with the same proof](https://horizon-testnet.stellar.org/transactions/e4d6b56bcb13cad504eb75d3c42b78d98c888fec3c2a861f347b8b01d4d4883c) | 59,823,590 | 4 test XLM |

The two verification calls show a **33.1% lower instruction budget** for this proof. Elapsed time and fees are separate measurements. The payment is excluded from the comparison.

## Verify

Use Python with the [console dependencies](../console/requirements.txt) and Node.js 22.12+ for built-in P-256 verification. No wallet or npm installation is needed.

```sh
python scripts/verify-contract-trial.py
python scripts/verify-contract-trial.py --live
python scripts/verify-wasm.py --trial --compare-source
```

The offline check verifies transaction signatures, results, ordered event commitments, transfers, and the passkey’s signed challenge. The live check also compares every envelope and result to Testnet Horizon. The saved archive remains usable after Testnet retention expires. See the [build instructions](../AGENTS.md#verify-the-contract-build) to reproduce both sets of WASM files.
