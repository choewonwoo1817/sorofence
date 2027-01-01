# Who should pay again?

[Inspect the orders](merchant.html) · [Two signing keys](pair.html) · [Verify payments and delivery](../scripts/merchant-desk.py)

A buyer paid Rail402 for three Stellar Testnet requests. Both weather reports arrived. A translation payment settled, the client read no response bytes and a second request with the same payment identifier returned HTTP 402. **Keep that order open for delivery or refund. No new payment is due.**

The [order desk](merchant.html) runs without a wallet. Choose a city to save its response or choose Translation to export the original payment reference. Match the saved records against Horizon with **Match 8 transactions**. The eight records comprise three account setups, three threshold payments and two single-signer purchases.

For a local copy, open `docs/merchant.html` in Chrome or Edge. The page reads the bundled archive offline. Only the Horizon check and external links need network access.

With Chrome, Python Playwright and the console dependencies installed, `python tests/browser/merchant.py` compares the downloaded files with the command-line export at three screen widths. A simulated mismatch followed by a connection loss keeps downloads locked. Add `--live` to repeat the check against Horizon and confirm the lock clears after all eight records match.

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
