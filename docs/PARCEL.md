# A backup worker can reopen a paid file

[Recover the CSV](https://choewonwoo1817.github.io/sorofence/parcel.html) · [Stellar payment](https://horizon-testnet.stellar.org/transactions/88fc210f7b625853da344f723f99c0b873c91b4a5c9b8b6fee64e05fc84732b1) · [Direct control](https://horizon-testnet.stellar.org/transactions/92d1dabab828892d5d7ac69922f994ceaf77b5e7158e8a1f7db41149e9d1b111)

A team buys a public reconciliation report. The worker that paid exits before it saves the answer. The backup has a copy of the encrypted file from before the purchase. It can finish without the seller, a signing key or a new payment.

## What a buyer gets

The file lists 291 purchases for which an automated buyer reported no usable answer. Each line links a purchase to a successful Base USDC debit. A payments team can match it to a receipt, investigate a payee change or ask for delivery before approving a retry. In the browser, choose **Recover file**, then **Repeat** or **Payee differs**. The CSV contains the full transaction IDs for independent reconciliation.

| Observed on Base | Count |
|---|---:|
| Positive payments with unique transaction IDs | 7,205 |
| Usable responses reported by the buyer | 6,914 |
| Other payments, including errors and oversized replies | 291 |
| USDC debited across those 291 payments, before refunds | 11.506812 |
| Distinct recipient addresses on those payments | 180 |
| Previous purchase on the same URL, method and advertised payee also unconfirmed | 41 |
| Transfer recipient differs from advertised address | 20 |

[Settled (settled.tools), scout purchases, 2027-01-01](https://settled.tools/data), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The sample covers one automated buyer from October 1 through December 1, 2026 UTC. We removed URLs and request details, assigned chronological purchase numbers and joined the unconfirmed rows to the buyer's USDC transfer events. An intermediary can receive a payment. Neither a changed payee nor a repeated request establishes an overcharge. The buyer's judgment of delivery comes from the feed. The ledger establishes the debit. Refunds and net losses are unknown.

## Why put a key in the payment?

Only 112 of the 6,914 reported usable responses fit the [32-byte inline route](DELIVERY.md). A seller can instead send the encrypted bytes first. The payment carries a fixed-size release value for files up to 32 MiB. The browser demo uses a real 38,661-byte report. An offline size test encrypts, opens and byte-compares fresh random buffers matching the [published response lengths](parcel-sizes.json.gz). All 6,914 round trips matched, totaling 243,466,429 bytes. The largest buffer was 25,433,797 bytes. The source provides lengths, not the customers' original payloads.

1. The seller encrypts the public file with a fresh AES-256-GCM key. It signs two quotes that bind the file digest, encrypted bytes, amount, buyer, seller, expiration and the same buyer sequence. Each specifies a different worker key. The buyer stores the packet before signing.
2. Each payment requires the buyer, its worker and a [Stellar HashX opening](https://developers.stellar.org/docs/learn/fundamentals/transactions/signatures-multisig). The seller adds the 64-byte opening, made of 32 random bytes followed by the file key. The transaction memo commits to the signed quote.
3. Only one transaction can consume that buyer sequence. In the recorded test, the first settled in ledger 6,558,223. Submitting the backup afterwards returned `tx_bad_seq` before inclusion. It has no separate ledger receipt. The [archive](parcel-records.js) contains both signed envelopes and the rejection response. The verifier also checks the buyer's history.
4. A replacement process derives the two transaction hashes from the packet. It finds the settled transaction, verifies the signatures and commitment, opens the local copy and checks its length and digest. An unavailable receipt stops recovery. The reader cannot submit a payment.

## Matched Testnet fees

SoroFence operated buyer, seller and both workers with disposable accounts. The direct control and the file order were separately authorized purchases with the same buyer, seller, first worker, price, asset and report digest. The backup used a different key for the file order. These are two sequential trials and a late retry. The [separate Soroban race](../trials/agent-pair/README.md) tests concurrent calls.

| Step | Test USDC paid | Charged stroops |
|---|---:|---:|
| Direct control, buyer and one worker | 0.001 | 100 |
| File delivery, buyer and first worker | 0.001 | 100 |
| Late backup and read-only recovery | 0 | 0 |

[Buyer setup](https://horizon-testnet.stellar.org/transactions/4488be48d44d2455fde8b90ab47815e4df4bc6de8fb5615e575a68702d46b745) and [seller setup](https://horizon-testnet.stellar.org/transactions/a77a3f58df46eaaece8fba1ae7755ebfa958c13c5a2c3b4f766cb5b6ab07ba4d) together cost 300 stroops. Both settled orders used a single payment operation. File recovery added zero network fee here. Storage, integration, account reserves and labor are separate. [Compare recorded operating costs](BUYER_CHECK.md#operating-costs).

## Reproduce from a clean checkout

Install the [console requirements](../SUBMISSION_CHECKLIST.md#2-independent-verification-commands) and Node.js 22.12 or newer. Output paths must be new. The first command checks the archive offline and saves only the prepayment packet. The second process uses that packet and Horizon alone.

```sh
python scripts/verify-parcel.py --export-order buyer-packet.json
python scripts/verify-parcel.py --packet buyer-packet.json --live --save exceptions.csv
python scripts/verify-parcel.py --live --base
```

Expected SHA-256 of the recovered CSV is `b1d76af1b1ced1875859b840166614508ff4b5ed41e228f9f33701597ce953a5`. The last command checks four Stellar receipts, the buyer account history and 291 public Base receipts. Public providers can rate-limit requests or expire history. To repeat the data reduction, download the [source export](https://settled.tools/data/scout-purchases.csv) and run `python scripts/verify-parcel.py --source scout-purchases.csv`. The tool compares the dated window to the saved history, lengths and file.

## Choosing a route

Use this route when the seller can prepare a public file before payment and the buyer can reserve one sequence for it. Keep the encrypted copy. Anyone with that copy can open it once the key is broadcast, even if inclusion later fails. The signed digest identifies the bytes the seller offered. It does not establish their quality. A buyer signing a fresh order at a new sequence authorizes another payment. Keep the [vault](../trials/agent-pair/README.md) for policy checks across independent submissions, or the [Rail402 collector](MERCHANT.md) for sellers that deliver ordinary HTTP responses.
