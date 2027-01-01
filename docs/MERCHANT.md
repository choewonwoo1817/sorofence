# Recover a reply after a worker exits

[Inspect 16 transactions](merchant.html) · [Verify the response archive](../scripts/verify-translation.py) · [Inspect the worker approvals](../scripts/receipts/relay.py)

Two workers each approved a Rail402 order, exited and left the issuer to collect the reply. A separate process recovered both saved HTTP bodies without a signing key or a second seller request. The sponsor paid the same fee as for the single-key control.

## Settlement fees per order

| Stellar Testnet route | Control | Worker A | Worker B | Where the worker signs |
|---|---:|---:|---:|---|
| Rail402 translation · 0.002 test USDC | [11,730](https://horizon-testnet.stellar.org/transactions/372768f7863d145ab18b2b9dc7a518828fc331b48a6e86df1d99ca3f390b070b) | [11,730](https://horizon-testnet.stellar.org/transactions/2eb4577e7ba53ed30c34c03d7d03c82e582f9df64e331cf7267a6b957d9facfb) | [11,730](https://horizon-testnet.stellar.org/transactions/7793c08456e17230f5f385391a3c60696c02ee16bcd9efb13e574847a0de9719) | Issuer checks worker consent before signing the transfer |
| Direct USDC · 0.001 test USDC | [100](https://horizon-testnet.stellar.org/transactions/137569e3858a9a72d1939d88cc9aa8fac6a933a8c033228b69e9a819e1289e42) | [100](https://horizon-testnet.stellar.org/transactions/d081e799e423a248f1eade010d66271a0ecbb40ced6e863451b973b6892b8fc5) | [100](https://horizon-testnet.stellar.org/transactions/1b361992a521c8bbcbd21e4272a84e59c8be5da3a5d478ca7d7cf8079b0c08e8) | Stellar checks the payer and a required extra signer |

Fees are in stroops. The sponsor paid the Rail402 fees. The payer paid the direct transfer fees. Payer setup cost 200 stroops once. The separate direct-payment recipient opened its trustline for 100 stroops. Both direct workers used the same payer, recipient, asset and amount as the control. They signed separate payments with consecutive sequence numbers. These are direct transfers between disposable accounts, independent of Rail402.

The Rail402 orders shared a payer, endpoint, input text and price. They requested Spanish, French and German respectively. Each HTTP 200 body contained the requested language code and the unchanged word “Hello”. The archive shows recovery of the exact reply. The demo returned no translated text for these three inputs.

The collector checks the owner's approval and the worker's signature over the approved order, then claims the order directory before signing a payment. A second worker cannot dispatch from that same journal. Workers do not need access to this disk. Preserve the issuer journal. If the collector itself stops after dispatch and before persistence, reconcile the original payment and request delivery or a refund.

For Rail402, the issuer can spend independently on-chain. Use the threshold account below when the issuer must also be constrained on-chain. For ordinary transfers, Stellar's [extra signer precondition](https://developers.stellar.org/docs/learn/fundamentals/transactions/operations-and-transactions) applies to the specified transaction. It does not permanently change the account thresholds. The samples measure [network fees](https://developers.stellar.org/docs/learn/fundamentals/fees-resource-limits-metering), excluding reserves and operating costs.

## Verify and recover

Open [the order desk](merchant.html) locally in Chrome or Edge. The bundled records open offline. **Match 16 transactions** compares the two groups of eight records against Testnet Horizon. Each fee links to the transaction.

Run with the [console dependencies](../console/requirements.txt). The commands below never sign a payment. Use a new output directory.

```sh
python scripts/verify-translation.py
python scripts/verify-translation.py --live --export output/replies
```

The output contains three HTTP bodies, a labeled Turkish example and the comparison report. The verifier checks the issuer and worker signatures, transaction envelopes, results, fees and the collector's signed hashes. The collector attests to the HTTP bodies. Horizon attests to settlement. The live check also compares the two payer histories. The [trial runner](../scripts/translation-trial.py) requires an explicit Testnet run and uses disposable Friendbot accounts. To reopen its completed journal, pass its directory to the verifier with `--journal`.

If another order interrupted a run, `python scripts/verify-translation.py --journal PATH --reply fr --export output/french` reopens one completed order using just the local account record and its signed case file.

With Chrome and Python Playwright installed, `python tests/browser/merchant.py --live` checks seven downloads at three screen widths. A simulated mismatch followed by a connection loss keeps downloads locked until all 16 records match.

## What happened to the first translation?

The [original payment](https://horizon-testnet.stellar.org/transactions/fda73baa86dd09707610d0eaa1508738c68f6f188c54e6cf15248c18eeacb410) settled once. The caller read zero response bytes. A retry using the same [payment identifier](https://docs.x402.org/extensions/payment-identifier) returned HTTP 402. A later retrieval at ledger 6,556,079, after authorization expiry at ledger 6,555,497, returned `invalid_exact_stellar_signature_expired`. The account showed one payment before and after retrieval.

The seller's published example matches the signed input digest for “Hello” in Turkish and gives “Merhaba”. The export labels this as `tr-example.json`. The original delivery remains unconfirmed. No replacement order was placed for that input.

## One authorization, two choices

A treasury sets its account threshold to three. Its signature has weight two. Each worker has weight one. The treasury approves a specific transfer once and either worker can complete it. The two workers together have insufficient weight. The same nonce prevents the alternate signature from paying again.

| Order | Worker | Paid, test USDC | Delivery | Alternate signature |
|---|---|---:|---|---|
| [Seoul](https://horizon-testnet.stellar.org/transactions/468a8df6f629af15742b39841391f977d54aa8113be2de725f63077de03d965e) | A | 0.001 | 54 bytes | Refused in simulation |
| [Busan](https://horizon-testnet.stellar.org/transactions/41f0dd4435a96b18206d0d3e571e670c5a4864b07a516861a99981cc68af1f9e) | B | 0.001 | 54 bytes | Refused in simulation |
| [Translation](https://horizon-testnet.stellar.org/transactions/fda73baa86dd09707610d0eaa1508738c68f6f188c54e6cf15248c18eeacb410) | A | 0.002 | Unconfirmed | Same request retried |

The translation used a separate payer and worker pair. Both weather signatures passed simulation before each purchase. Only the selected one went to the seller. The post-payment simulation returned Auth ExistingValue before expiry. The [separate vault race](../trials/agent-pair/README.md) shows two submitted calls. The vault enforces its own policies. Direct transfer authorization binds the asset, amount and recipient. The application binds the HTTP request to its own approval.

## Buyer decision

For a team that can distribute one signed request, the [handoff trial](HANDOFF.md) uses fewer signers. For workers with different signing keys, the [threshold module](../scripts/receipts/threshold.py) provides a reusable Testnet issuer and worker signing functions. Keep the issuer's order store persistent. Workers need the approval packet and their own keys. Every issuer must keep one durable record per order. A new authorization could permit another transfer.

The [Seoul control](https://horizon-testnet.stellar.org/transactions/1c6faea818b838c837e38f3e3b77c2240fb0579d4d9466531a8c59e7d0844544) and [Busan control](https://horizon-testnet.stellar.org/transactions/e1cc40f670274bc158a296808916fcaa6b881c7c9afa1f4fab31943e62e56942) matched city, price, seller and response bytes. The sponsor paid 11,730 stroops per control and 12,345 per threshold payment. The difference was 615 stroops, or 0.0000615 test XLM. The buyer's settlement fee was zero in both. Account setup cost 200 and 400 stroops respectively. The extra signers also require reserves. These two observations measure network costs. They do not estimate loss rates or operating savings.

## Reconcile without another charge

Run from the repository root with the [console dependencies](../console/requirements.txt). Use a new directory for each export.

```sh
python scripts/merchant-desk.py
python scripts/merchant-desk.py --live
python scripts/merchant-desk.py --export output/receipts
```

The verifier checks the archive digest, signatures, authority thresholds, transfer terms and signed alternatives. The live check compares the eight envelopes and results with Stellar Testnet Horizon and checks both threshold account histories. The archived HTTP observations establish what the client read. The ledger establishes payment. Testnet history may expire.

The export contains two service responses, a reconciliation summary and a request for the missing translation. The request contains the original transaction and request digest. It cannot sign another payment. A cooperating seller can bind the request, byte length and response digest with its signature using the [delivery format](../scripts/receipts/fulfillment.py). Import that file separately.

```sh
python scripts/merchant-desk.py --accept-delivery merchant-response.json --export output/resolved
```

The [x402 payment identifier](https://docs.x402.org/extensions/payment-identifier) allows sellers to cache responses. The observed translation retry did not return the result. Seller-signed import is tested using a local fixture. The order desk preserves the original HTTP observation even if an operator later imports a signed response.
