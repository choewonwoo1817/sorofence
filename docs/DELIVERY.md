# Recover a public report from its payment

[Open the delivery check](delivery.html) · [Signed order](public-order.json) · [Stellar Testnet payment](https://horizon-testnet.stellar.org/transactions/9f1ef2b94dafe35704677858b165d81b292d9f30b75cfac31433422622b33a0a)

A worker orders a short public report. A seller commits to its bytes before payment. The payment needs three things to settle — the buyer's signature, the worker's signature and the opening of the seller's commitment. A replacement worker can recover the answer from Stellar with only the signed order. It never needs a wallet or another paid request.

For larger files, [save the encrypted copy before paying](PARCEL.md). A separate trial recovers 38,661 bytes with a second worker.

## Verify from the order alone

With the [console dependencies](../console/requirements.txt) installed, run the following from the repository root. The first command uses the quote and Horizon. The quote contains no transaction ID or answer. The second command checks the archived payments and recomputes the answer offline. Add `--live` to that command to check all five transactions and the buyer's transaction history.

```sh
python scripts/verify-public-report.py --order docs/public-order.json --live
python scripts/verify-public-report.py
```

The result is `2026-11|40|30|823350`. In November, the rule flagged 40 repeat purchases, 30 had another unconfirmed delivery, and those 30 debits totaled 823,350 micro-USDC before refunds. The [verifier](../scripts/receipts/report_proof.py) reconstructs the transaction on the Testnet network, verifies the offer and signatures, and checks the result against the history below. The browser checks pinned records against Horizon and extracts the report from the delivered envelope. Public Testnet history can expire.

## What the payment enforces

The [seller](../scripts/receipts/public_result.py) generates 32 random bytes and appends the public report of 1–32 bytes. The seller signs a quote containing the SHA-256 commitment, size, order, parties, asset, amount, sequence and expiry. A memo commits the payment to the quote. The two [Stellar extra signers](https://developers.stellar.org/docs/learn/fundamentals/transactions/operations-and-transactions) require the worker and the [HashX opening](https://developers.stellar.org/docs/learn/fundamentals/transactions/signatures-multisig). The seller completes the signed envelope with this opening. The buyer can read its suffix even if the entire off-chain reply is lost.

Only use this route for public data. An opening can become visible as soon as the envelope is shared, including on a failed submission. The chain checks a hash. The seller can commit to poor data, so the buyer must still check the meaning and format. The silent order reserves the buyer's sequence until its deadline or replacement. No reserve is deposited for this feature.

SoroFence ran the buyer, worker and seller on Testnet. This is a separate direct-payment route requiring seller participation. It cannot retrieve a past response from an unrelated API. For ordinary external x402 orders, use the [Rail402 collector](MERCHANT.md).

## Three orders at the same price

The same buyer, worker and seller used the same price, USDC asset and November report topic. The buyer's setup cost 200 stroops and the seller's trustline cost 100 once for the entire run.

| Outcome | Buyer principal after refund | Buyer fee | Seller fee | Result |
|---|---:|---:|---:|---|
| [Advance payment](https://horizon-testnet.stellar.org/transactions/b60ac063c6aa9dd68a2a95b106139e7beb5a74b10ad2f1bb9388c5da1bc3a213) and [full refund](https://horizon-testnet.stellar.org/transactions/09e5aec8703cd17ef5a64d8773a5f0215d2b9c4828f0842d21eca4c48b17cfe8) | 0 | 100 | 100 | No report |
| Conditional, seller silent | 0 | 0 | 0 | No report |
| [Conditional, seller settles](https://horizon-testnet.stellar.org/transactions/9f1ef2b94dafe35704677858b165d81b292d9f30b75cfac31433422622b33a0a) | 0.001 test USDC | 100 | 0 | 20 bytes recovered |

For the silent case the incomplete envelope was never submitted. The deadline passed. The successful report used the exact same account sequence, 28161585163796483, ruling out settlement of both orders. The combined fee difference on the two no-delivery outcomes was 200 stroops, or 0.0000200 test XLM. The buyer's share was 100 stroops. A completed payment with the public report cost the same network fee as the advance payment. Actual operating costs depend on integration, storage and support. [Compare two complete cost exports](BUYER_CHECK.md#operating-costs).

## When to ask for another check

[Settled (settled.tools), scout purchases, 2027-01-01](https://settled.tools/data) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The [reduced history](delivery-history.json.gz) covers positive, unique Base payments from October 1 through December 1 UTC. We replaced each exact URL, method and payee combination with one integer and kept order, month, price and delivery verdict. Reproduce it from the [CSV](https://settled.tools/data/scout-purchases.csv) with `python scripts/verify-public-report.py --source PATH`.

The rule uses only the last observed delivery on the same route to flag the next purchase. The base rate is 291 unconfirmed deliveries among 7,205 calls. Of 1,868 repeat calls, 53 followed an unconfirmed delivery. Of these, 41 were again unconfirmed and 12 delivered. This retrospective test missed 250 unconfirmed outcomes. It describes a single automated buyer. Its purchases are neither SoroFence adoption nor proof of duplicates.

| Month | Purchases | Flagged | Again unconfirmed | Delivered among flagged | Again unconfirmed, USDC |
|---|---:|---:|---:|---:|---:|
| October | 3,640 | 11 | 9 | 2 | 0.053000 |
| November | 3,494 | 40 | 30 | 10 | 0.823350 |
| December 1 | 71 | 2 | 2 | 0 | 0.030000 |
| Total | 7,205 | 53 | 41 | 12 | 0.906350 |

Even if all flagged unconfirmed debits were avoidable and none were refunded, the gross ceiling would be about 0.0171 USDC per review before any costs. This favors an automatic record check over manual review for small payments. The [local checker](delivery.html#watch) accepts a [five-column file](route-sample.csv). Give every payment a unique alias and reuse the same route alias only for an identical URL, method and payee. Use UTC seconds in strictly increasing order, integer micro-USDC, and received or unconfirmed. It displays up to 50 open routes. The file stays local.
