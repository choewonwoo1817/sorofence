# One approved order, one delivered report

A seller knows which payments it has handled. The buyer knows which job it approved. SoroFence binds one Soroban grant to that job. The worker can retrieve a lost response without requesting another payment.

[Replay an order](https://choewonwoo1817.github.io/sorofence/#purchase) · [Compare payouts](https://choewonwoo1817.github.io/sorofence/#comparison) · [External shop](https://choewonwoo1817.github.io/sorofence/#shop)

## Reproduce the checks

After installing the [console dependencies](../AGENTS.md#1-run-the-console), run from the repository root. These commands need no wallet and send no payments.

```sh
python3 scripts/verify-orders.py
python3 scripts/verify-orders.py --live
python3 scripts/market-activity.py --live --quote
python -m pytest -q console/tests/test_x402.py tests/python/test_order_evidence.py
```

The offline verifier decodes the shop transfer and two signed vault histories, checks the decisions and compares response digests. Live verification also reads Horizon, the delivery vault state and available RPC metadata. HTTP status, cache behavior and response loss are application observations. Ledger data shows the calls and transfers.

## Payment ID versus purchase authorization

Three fresh Testnet vaults shared the [same build](../deploy/purchase-build.json), owner, agent, seller, 20 XLM deposit, 1.5 XLM per-call limit and 15 XLM daily limit. The owner approved market intel. The worker requested an archive with ID A, market intel with ID B, then retried B. Values are seller receipts in test XLM, excluding fees.

| Control | Archive A | Market intel B | Retry B | Total |
|---|---:|---:|---:|---:|
| Seller and price | 1.5 | 1.5 | 1.5 | 4.5 |
| Seller and price plus a payment-ID cache | 1.5 | 1.5 | 0 | 3 |
| Single-use grant for market intel | 0 | 1.5 | 0 | 1.5 |

The [runner](../scripts/measure-purchase-cost.py) implements the retry behavior described by the [x402 payment-identifier extension](https://docs.x402.org/extensions/payment-identifier) in a local reference cache keyed by buyer, seller, item, price and ID. The repeated ID retrieves the first receipt without another contract call. The first two arms submit ordinary vault spends, which have no order field. IDs and products in those arms are runner inputs. The comparison covers this cache policy only. It does not benchmark a third-party facilitator.

On the [comparison page](https://choewonwoo1817.github.io/sorofence/#comparison), select **Verify grant and 8 calls**. The browser reconstructs the archive and market-intel order hashes from the recorded x402 terms and nonce. It checks the [owner grant](https://horizon-testnet.stellar.org/transactions/07b28b6ffde3fe71aa0aa386abccc15a778c429007890d5ee34abce017082d0b/operations), eight spend calls and balance changes against Horizon. The three grant calls carry the other hash, the approved hash and then the approved hash again. The fresh browser demo uses its own temporary seller and order format.

The grant arm submits all three calls. Its first and third calls return denials without transferring funds. Eight spend calls, one grant and ten setup transactions appear in the [experiment log](../deploy/payment-identifier.json) and [XDR archive](payment-identifier-xdr.json.gz). The [fee study](PURCHASE_COST.md) used separate vaults. Its 93.02% reduction compares two storage policies under the same grant rules.

## A reply disappears after settlement

The [in-process FastAPI merchant](../x402_demo/merchant.py) issued a challenge. The owner [registered one order](https://horizon-testnet.stellar.org/transactions/692ba706d3e7a5899db03773241cbfb3e0c67c06ea8368762559896ce2a1c5d0/operations) and the agent [paid 1.5 XLM](https://horizon-testnet.stellar.org/transactions/17e02efe62a68a2f16b4481f72673847106c2dcc6ee6bb029a395ea05c0f1b4b/operations). The buyer harness hashed the HTTP 200 bytes and discarded the response. A separate GET returned the same bytes. The merchant rejected two attempts to reuse the payment proof. The vault retained 18.5 XLM.

1. The client generates a random 32-byte key, encodes it as lowercase hex and sends the SHA-256 of that text in `X-Delivery-Commitment` with the quote request. It checks the echoed digest before authorizing.
2. [SQLite](../x402_demo/registry.py) stores the response and consumes the nonce and transaction in one commit. If the write fails, the entire commit rolls back.
3. Within one hour, request `GET /x402/{resource}/delivery` with the original `X-Payment-Nonce` and private `X-Delivery-Key` headers over HTTPS or loopback. Keep the key private. Expired snapshots become inaccessible and a subsequent challenge purges them. Recovery handles a lost reply after merchant commit. An interruption before that point requires reconciliation.

Keep one private retrieval key per order. For the SoroFence merchant, repeating the same commitment while the quote is open returns the same nonce and terms. A changed item, an expired quote still on file or a settled order returns HTTP 409. A settled order stays closed after the one-hour response window. Unpaid expired quotes can be purged, so the buyer must retain its own [issuance record](HANDOFF.md#issue-one-payment-per-order). Other sellers can use the [signed response exchange](FIELD_TRIAL.md#recover-a-missing-seller-response) if they support it.

[Six transactions and recovered body](../deploy/order-delivery.json) · [Signed XDR](order-delivery-xdr.json.gz) · [Public sample](delivered.json). The browser checks the sample digest locally.

## External x402 purchase

The recorded standalone client received a 402 from [Stellar’s demo](https://stellar.org/x402-demo/api/protected/testnet), checked a pinned quote and authorized one [standard Stellar exact transfer](https://raw.githubusercontent.com/x402-foundation/x402/e24ef17d3eb960f0ee165f4abafbc546ae42debd/specs/schemes/exact/scheme_exact_stellar.md). A facilitator submitted it. The shop returned HTTP 200 with a 6,851-byte body. Only its digest and length are published. [Horizon shows 0.01 Testnet USDC in ledger 6509328](https://horizon-testnet.stellar.org/transactions/8905c3d0493484741fb4766e8993faefb674a70ff3c41c2095e7ae54a2bc5f53/operations). [Saved envelope and result](../deploy/stellar-shop.json).

The client checked the URL, seller, network, asset and price locally. The external shop accepted standard authorization XDR. The XLM grant and retrieval key are separate features of the [vault-aware merchant](../x402_demo/protocol.py).

## Where order approval is worth testing

The [Agent402 catalog study](PURCHASE_COST.md#when-the-extra-check-is-worth-paying-for) found 576 of 592 fixed-price operations shared a price. We also read [public Stellar operations](https://horizon.stellar.org/accounts/GDNJXCKW7ZM7GEEVP674TWPU26YJNBQ2FI4ZIPRKTPTNUEJMDHFJWWRL/operations?limit=200&order=desc&cursor=284506205715156994) for the recipient advertised by [the unpaid price challenge](https://agent402.tools/api/hash?text=hi). From December 1 through 28, 2026 UTC, we counted 103 inbound USDC transfer entries across 103 successful transactions, 18 amounts and four sending addresses. One address accounted for 74 transfers.

For each sender and amount, count a transfer when its preceding match was in a different transaction within the specified time. Counts were zero within one minute, one within five minutes and two within one hour. [Aggregate and source digest](market-activity.json) · [Counting code](../scripts/market-activity.py). Addresses may represent intermediaries. Transfers may be unrelated to API calls. The ledger does not identify approved items, refunds or distinct customers.

The low short-window count makes a weak case for adding a grant to every cheap retry. Start with teams that already approve specific reports. Use seller-side deduplication for ordinary retries. Add a grant when substituting a different product would violate the approval. Measure unrecovered charges, fees, review time and delays against authorized jobs before estimating savings.

## Optional fresh runs

The [Stellar shop command](../scripts/stellar-shop.py) uses the [guarded checkout and shared recovery journal](FIELD_TRIAL.md#recover-a-checkout) and exports the seller receipt. These commands create new Testnet transactions using disposable Friendbot accounts. Use an existing writable directory and new filenames. The shop depends on the current quote and Testnet order-book liquidity.

```sh
python3 scripts/stellar-shop.py --buy-testnet --out .data/new-shop.json
python3 scripts/demo-live-x402.py --capability --recover-delivery --wasm target/wasm32v1-none/release/orbitguard_policy.wasm --json-out .data/new-delivery.json
python3 scripts/measure-purchase-cost.py --payment-id --deploy-testnet --optimized target/wasm32v1-none/release/orbitguard_policy.wasm --out .data/new-comparison.json
```

To reconcile a Stellar shop order after an interruption, keep the original buyer journal and choose a new output name. This command does not start a purchase.

```sh
python3 scripts/stellar-shop.py --resume --out .data/recovered-shop.json
```
