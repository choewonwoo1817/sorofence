# When does a purchase need its own permission?

A research desk approves a market report. The same vendor offers an archive for the same price. A payment ID can identify a repeated request, but it cannot tell the buyer which first purchase the desk approved without an order record. SoroFence puts that record in a Soroban grant.

[Start a fresh Testnet run](https://choewonwoo1817.github.io/sorofence/live.html) · [Watch the minute](assets/order-demo.mp4) · [Try the cost calculator](https://choewonwoo1817.github.io/sorofence/#field)

[One signed order for two cities](BUYER_CHECK.md#one-approval-two-cities) tests the same price and payee on two Rail402 URLs. The runner settled the approved Seoul request once. Its eight Testnet records are separate from the trials below. [Two Stellar Mainnet debits](BUYER_CHECK.md#what-two-stellar-debits-tell-us) illustrate the buyer’s risk when HTTP and settlement disagree.

## Buyer desk

[Check 27 transactions in the browser](https://choewonwoo1817.github.io/sorofence/#desk) or download the [signed records](desk.json.gz). One smart account paid an external API and owned a separate report vault. Both used the same agent key. The budget, account and vault all referenced one registry.

| Decision | What settled on Stellar Testnet |
|---|---|
| Fund a session | A [16-bit BN254 budget proof](https://horizon-testnet.stellar.org/transactions/aac97b7225e29151954d6e95083fd29f6fcf265f699f4d4d3001e9b41f71f18f/operations) released 0.001 test USDC. The [same request](https://horizon-testnet.stellar.org/transactions/83b61119d60affc86ca221039498e6816de32921d03e87c38230b8b67477e057/operations) released zero. The funding ceiling was hidden. The release amount and session limits were public. |
| Buy a quote | A [passkey signature](https://horizon-testnet.stellar.org/transactions/283d497e7b9faafdb5e8752cf13864ddec9a59aac5a3ec4e00b9918fda8138b8/operations) authorized a 15-minute session capped at 0.001 test USDC for Mooring. The agent made [one direct x402 transfer](https://horizon-testnet.stellar.org/transactions/2008b414f2f689f8f0a89d6cb636570513011f6e297851f8c2d55b60af7caaa2/operations) from the account. The buyer observed HTTP 402, then HTTP 200 and 106 bytes. Horizon proves payment. The HTTP observations come from the buyer. |
| Buy a report | A [second signature](https://horizon-testnet.stellar.org/transactions/d5c968ab1ba21c268edf8693adfd0e66d758a8c29d3c0d648d1231cc064e58c1/operations) approved Market intel. The vault paid [zero for Archive](https://horizon-testnet.stellar.org/transactions/5aee12c6c10e7fd3c1e606f1cb830bb3a09bcb7e860770fdbe58783c8977326e/operations), [1.5 test XLM for Market intel](https://horizon-testnet.stellar.org/transactions/869b7d093e468417d73ebebfae58b6d79e8bdf01a23be5f3713905a9b3151141/operations) and [zero on retry](https://horizon-testnet.stellar.org/transactions/73afd10e897a801392dbf5b273b47625b93ae0a9a8f0a792ba7af500375103cb/operations). The intent check applies to the capability call. The vault also supports ordinary spending under a separate agent policy. |
| Stop a seller | The [first vote](https://horizon-testnet.stellar.org/transactions/ab8b761b7fec74d291d7bc40ac3f6f65a286c064602879a01dd967a30db1817b/operations) left the report seller active. The [second vote](https://horizon-testnet.stellar.org/transactions/b61a7b938fdaf42d7772bc778d7e62f42d5774588bad7f7d744c3a31f2a4dde8/operations) blocked it. In the [next ledger](https://horizon-testnet.stellar.org/transactions/78c28c014fb36dcc58d56417c051f9722a86e20d2ca1536d02fe84b7e65e6c34/operations) an ordinary 1.5 XLM request returned reason 25, with 1.5 XLM still available. Both voters and the report seller were disposable fixtures. The votes did not target Mooring. |

The recorded run used Chrome’s virtual CTAP2 authenticator at `https://localhost` and a disposable setup key. From ledger 6541433 to 6541461, setup through refusal took 140 seconds. Budget release to refusal took 60 seconds (6541449 to 6541461). These are ledger timestamps from one run. The private release cost 0.0351373 test XLM, session registration 0.1670446 and sponsored settlement 0.0827831. Setup and the report path cost extra.

The browser compares the signed envelopes, ledgers and transaction results to Horizon. With Node.js 22.12+ and the console requirements, run `python3 scripts/verify-checkout.py` to verify signatures, contract bindings, the budget proof, order hashes, decisions and transfers offline. Add `--live` to check Horizon too. The [fresh XLM session](https://choewonwoo1817.github.io/sorofence/live.html#session) creates a different account and uses a test seller.

## Direct session

A buyer can approve repeat purchases from a known seller once, then reserve separate approval for a specific report. Choose this route only if paying any qualifying request to the approved seller is acceptable. A token transfer specifies a payee and amount. It does not specify the HTTP product.

**One payment from the smart account.** Mooring quoted 0.001 test USDC for a GET. The buyer observed HTTP 402, sent an [exact Stellar x402](https://github.com/x402-foundation/x402/blob/e24ef17d3eb960f0ee165f4abafbc546ae42debd/specs/schemes/exact/scheme_exact_stellar.md) authorization and received HTTP 200 with 120 bytes. On [ledger 6541200](https://horizon-testnet.stellar.org/transactions/4fc7357606dc711b694b9d1c750eccd22e78693a8f7fe2c3c2657cc03b291963/operations) the USDC transfer went straight from the contract account to the seller. A fee sponsor submitted the transaction. There was no intermediary payment account. HTTP status and delivery are buyer observations.

| Stage | What can be checked |
|---|---|
| Provision | The [private budget](https://horizon-testnet.stellar.org/transactions/6cca4877cbed1dc28c22dd0a3675987a795ee769a77c8cb8dfc88d9ff6066734/operations) and [account](https://horizon-testnet.stellar.org/transactions/83ea0ae6610efa36a88ec267a1bfd21f4e2b8a7c98f568d65b044ccf0c6d5089/operations) use a [registry with quorum two](https://horizon-testnet.stellar.org/transactions/63eac527d9489430fb9bc7686db55755e08c7f216766cfb539cb767901961780/operations). Both [the budget](https://horizon-testnet.stellar.org/transactions/5e78292eaccedf3f9c458be4f31e6cfb076ff56e5bc1a9952c30f20e4edb5a37/operations) and [the account](https://horizon-testnet.stellar.org/transactions/20c9126e6f45ea9e68a7f80df66dc2074459266018ac1d0ba8bdaac013ac8f51/operations) registered it. No threat was reported against this seller. |
| Fund | A [16-bit proof](https://horizon-testnet.stellar.org/transactions/9effb5d783e0ec5b48251a43ae440692d5180dce002dfd4e5fa68d432aa98854/operations) released 0.001 test USDC to the smart account. [Replaying it](https://horizon-testnet.stellar.org/transactions/569d3ae4f1c8929a19b73dbc6f2b079386549328060c0e7af9e3dff958c3b508/operations) released zero. The committed ceiling is private. Amounts, account balances and session limits remain public. |
| Authorize | The [session key](https://horizon-testnet.stellar.org/transactions/2c9a1e3664f18f5330d3ee91af565a02695badc203e3537b75927f0fe8a50446/operations) could spend 0.001 test USDC per call and per UTC day at Mooring for up to 15 minutes. The owner used a disposable Ed25519 key in this trial. |
| Settle | The [seller transaction](https://horizon-testnet.stellar.org/transactions/4fc7357606dc711b694b9d1c750eccd22e78693a8f7fe2c3c2657cc03b291963/operations) carries the session signature and a single token transfer. The buyer verified the account, issuer, merchant, amount and signature. Setup and funding were separate. |

[The 13 signed records](session-xdr.json.gz) cover two WASM uploads, three contracts, two registry bindings, deposit, policy, release, replay, session and sale. The budget upload predates the other records. Run `python3 scripts/verify-checkout.py --live` to compare Horizon envelopes and results, or omit `--live` for offline checks. This sale is separate from the four relay purchases totaling 0.062 test USDC. Together with the buyer desk, the two direct payments and four relay payments total 0.064 test USDC across four sellers. Only Mooring was confirmed with the direct route.

**Cost and compatibility.** The private budget release cost 351,624 stroops, replay cost 36,654, session registration cost 1,670,591 and the sponsored settlement cost 828,513. Fees are in test XLM, not USDC. These observations exclude setup and do not establish savings. The account keeps the spend counter and exposes the session signer in the authorization. A separate account event made a facilitator decline a trial, so only the token emits a settlement event.

To run an independent trial, use `python3 scripts/shop-checkout.py --order session-direct --buy-testnet --new-directory output/session-proof` with console requirements and a fresh buyer journal. This explicitly creates disposable Testnet resources and can make one seller purchase. Keep the same journal and replace `--buy-testnet` with `--resume` for read-only receipt recovery. If the seller header is missing, recovery searches the seller’s Horizon operations for a transfer from the exact smart account and checks the session signer against the RPC record. An incomplete history or unavailable record leaves the order unresolved. A direct payment has no relay refund path. Never start a new journal to retry an unresolved order.

## Three external sellers

A buyer approved a quote from Mooring, market data from Nirium and weather from Rail402. Each [order row](approved-orders.csv) fixes one GET, payee, amount and order ID. The [buyer](../scripts/receipts/shop.py) pins the file digest, network and USDC asset, matches the HTTP 402 quote, then hashes the order. The owner signs the grant with that hash. Each seller exposes a public x402 endpoint. We used only their published HTTP interfaces.

Amounts are test USDC. Open a release and a payment in the same row. The recipient of the release is the sender of the payment. The last column counts bytes reopened from the buyer’s temporary file.

| Endpoint | Owner | Wrong item | Release | Retry | Seller received | Bytes |
|---|---|---:|---:|---:|---:|---:|
| [Mooring](https://api.mooring.live/quote) | [Grant](https://horizon-testnet.stellar.org/transactions/31c1684ced906ac3d47f755e4b81fc5bf1077f98612ad98b3b18347c0a5dec8d/operations) | [0](https://horizon-testnet.stellar.org/transactions/7389d9308028bb63ac408e9aef2f08cbc6fb35eaf9694ac9f11de847818463c5/operations) | [0.001](https://horizon-testnet.stellar.org/transactions/2c728b7e6705daad18b1f7fa73060a985f2dfa924da9da81f10851c650d6bb09/operations) | [0](https://horizon-testnet.stellar.org/transactions/32ee9dff36fa3d063ad36b1bcc83d2b26be5017a1711aec51f4c0b8ef26b74e9/operations) | [0.001](https://horizon-testnet.stellar.org/transactions/2ad3724ade8252666a5b639e70671d359c9c806381e4b37de54cc6caadf01adb/operations) | 122 |
| [Nirium](https://nirium-agent.fly.dev/api/v1/premium/market) | [Grant](https://horizon-testnet.stellar.org/transactions/e41c1ecaa70d9470c9a55ea67c19867582b57c3e8fb641006187aaff0d3b6956/operations) | [0](https://horizon-testnet.stellar.org/transactions/9fa788f177f0a043e230d8b5d7fa70403c32ce395ff9d0601b3861f877548eab/operations) | [0.05](https://horizon-testnet.stellar.org/transactions/19c59c845c78b4f649b87796207ed9b6c68a3f91c586967a0b148ecb03b9dc3e/operations) | [0](https://horizon-testnet.stellar.org/transactions/8f9fdc23d54d9005cd38a10c4c899d6d25c7d2911d2fa70f510347c315d58d91/operations) | [0.05](https://horizon-testnet.stellar.org/transactions/2ca2c7eefa3525a6a02c0c2c7b325c9095cf0c4b5c66082fcb297faeb3d78dab/operations) | 1,096 |
| [Rail402](https://demo.rail402.dev/weather) | [Grant](https://horizon-testnet.stellar.org/transactions/b67cc5951e6a6c9c6004e59034b393ba5af7373082ba21a33ce2800bb39620e3/operations) | [0](https://horizon-testnet.stellar.org/transactions/a9a1f958209a129da96c32a685ba1cc1a379ea7d71eb0eb7de8d957a36987a6d/operations) | [0.001](https://horizon-testnet.stellar.org/transactions/a7335ac298d74ce588e1a7f45644fe6dc46148a523cbe92bc21793dc631e0087/operations) | [0](https://horizon-testnet.stellar.org/transactions/113f2842e53efecc9d40a6a9a426d94b4765df5519d155f9a9013aaa872510ff/operations) | [0.001](https://horizon-testnet.stellar.org/transactions/329fc75ae06b948e03bb7b1caca4e00526e9b4b41ead6a6866cd857f75e8ba25/operations) | 57 |

Three fresh vaults released 0.052 test USDC in total. Each had its own owner, agent and disposable payer. The alternate item was a local test input. Only the approved request reached each seller with a payment authorization. The buyer checked the quote again after release. It observed HTTP 200 and matched the saved response digest in all three runs. Seller content and private keys stay out of the [24 transaction records](seller-checkouts.json.gz).

**Trust boundary.** The vault checks the digest supplied by the agent. After release the buyer controls the payer and the second transfer. The two transfers are separate. A buyer that never receives the initial response must reconcile the payment before retrying. Only the [cooperating merchant trial](ORDER_EVIDENCE.md) exercises retrieval from a seller after a lost reply. The ledger proves transfers. Delivery and the file read are buyer observations.

**Work per order.** The three prefilled test rows required three automated owner signatures and no second human decision. Each grant cost 111,692 stroops (0.0111692 test XLM). Each grant ledger closed five seconds after the corresponding agent registration. This interval excludes preparation before registration and measures neither staff time nor the full checkout. The CSV represents a purchasing export, with no enterprise account connected.

Run `python3 scripts/verify-field.py` to check all three orders, the two archived interruption trials, the seller comparison and the loss arithmetic. Add `--live` to compare 24 seller-trial and 16 interruption-trial transactions with Horizon and check the Richmond PDF digest. Setup transactions are outside this count. The [independent Stellar shop example](#follow-the-external-payment) adds 0.01 test USDC, for **0.062 across four endpoints**.

## Interrupted payments

Two separate Mooring orders used disposable Testnet accounts. Both released 0.001 test USDC. They are excluded from the relay and direct purchase totals above.

| Process stopped | What a fresh process found | Result |
|---|---|---|
| After the HTTP response was saved, before checking Horizon | [Vault release](https://horizon-testnet.stellar.org/transactions/ba42a5bd1e1b59344507db581ad5fd193b67376ee261ecbdb089b61f49bdb487/operations) and [payment](https://horizon-testnet.stellar.org/transactions/e09e36b0a95c2c1fd58e114c24e60ed85d23dff05c74fae7298dc18583e5fe45/operations) | Reopened 126 bytes, verified the original payment and exported the receipt without another seller request. |
| After [release](https://horizon-testnet.stellar.org/transactions/4f88c48c2d74d406ddb99903d3726c19abf47aa407b4926d3634cda3930b4963/operations), before dispatch | Full balance still held by the payer | The owner [received the funds back](https://horizon-testnet.stellar.org/transactions/ed40268981d76802d0d5a842e32e1dfbeae66e74c025f5b4e1ff74da5dd01d71/operations) in ledger 6539905 after the cutoff at 6539902. |

[Signed records](recovery-checkouts.json.gz) verify seven vault calls and one final transfer per trial. The interruption point and local read are observations from the test runner. The owner key and payer key were disposable. The signed return goes to the test owner account, not a personal wallet.

**Stopped at deposit.** In a separate run the process exited after [deposit](https://horizon-testnet.stellar.org/transactions/880217fec0c631abc62a708e439500d152b7ee2b774fc101146cc2b4285ef994/operations) and before saving the receipt. A new process used the owner's restricted authorization to [return 0.001 test USDC](https://horizon-testnet.stellar.org/transactions/2df28eeba0d43defc40190cb3d6ad403a6eced4918c61827b6774e31bb29cb05/operations). Compare the reversed addresses, asset issuer and amount. These live links are separate from the archived trials. No seller payment was dispatched.

**Why two steps?** The [Stellar exact scheme](https://raw.githubusercontent.com/x402-foundation/x402/e24ef17d3eb960f0ee165f4abafbc546ae42debd/specs/schemes/exact/scheme_exact_stellar.md) uses one transfer operation. With an external facilitator the vault release and payment settle independently. Before release the buyer prepares a return to the original owner for the exact amount. Its minimum ledger is one beyond the authorization expiry. Returning unspent funds compensates for an interrupted purchase. It does not undo a completed payment or restore a consumed grant. With the [vault-aware merchant](ORDER_EVIDENCE.md), the vault consumes the grant and transfers to the seller in a single call.

## What buyers lost

**API purchases.** [Settled’s scout and the local retry experiment](BUYER_CHECK.md#when-a-paid-request-fails) cover 288 paid requests without a confirmed usable response. Base receipts show 11.456812 USDC debited. The [Dexter example](#a-public-example-of-a-retry) below identifies an actual second charge. Neither source establishes net losses after refunds.

| Source | Amount | What it measures |
|---|---:|---|
| [Dorset Council, Audit and Governance Committee, p. 6](https://moderngov.dorsetcouncil.gov.uk/documents/g5117/Public%20reports%20pack%2009th-Jul-2021%2010.00%20Audit%20and%20Governance%20Committee.pdf?T=10#page=6) | £2,500 | Written off after duplicate payments. The council identified about £1.2 million in duplicates since 2017. |
| [Richmond City Auditor, May 11, 2026, pp. 1, 3–4](https://rva.gov/sites/default/files/2026-05/OCA%202026-09%20Continuous%20Monitoring%20-%20Duplicate%20Payments%205.11.26.pdf) | $141,588.11 | Outstanding at review. Of 50 confirmed duplicates, 27 newly identified payments totaled $151,730.22. Departments reported recovering $10,142.11 of those. Further recovery was possible. |

[Transcribed figures](payment-loss.json) keep currencies separate. The [calculation](../scripts/receipts/field.py) reconciles all eleven Richmond departments. These public accounts show why recoveries matter. They cannot price the risk of a specific API call. A new order approved twice with two valid grants also falls outside the one-grant guarantee. For a pilot, group paid receipts by the buyer’s original order ID, subtract refunds and credits, then compare avoidable losses with grant, integration and review costs.

## A public example of a retry

On May 21, 2026, a [Dexter SDK report](https://github.com/Dexter-DAO/dexter-x402-sdk/blob/06c49daa4db5411a49c26f95e082fbc4be511fc7/FINDINGS-pay-timeout-double-charge-2026-05-21.md) described an x402 purchase followed by a timeout and a second payment. Its Base receipts show the same sending and receiving addresses and two successful USDC transfers of 0.25, [block 46,267,735](https://basescan.org/tx/0x9c2001108c46d8b5a048897e4e604ff7a1b5dbe654089c214226c679b32e09d0) and [block 46,267,744](https://basescan.org/tx/0x8cd421e0246bee1792674c751e187b2ffbda8710e3c8939fa8b69b40f0d8e3ad). We checked these [receipt fields](retry-receipts.json) against Base. The publisher reported no data after paying 0.50 USDC. The second payment added 0.25 USDC. Later refunds are unknown. The report notes changes to timeout handling in the SDK. This third-party test illustrates a failure mode. It does not establish error rates on Stellar, current SDK behavior or customer adoption.

At one public [Stellar API payment address](market-activity.json), four addresses sent 103 transfers in 28 days. One sent 74. Only one sender and amount recurred within five minutes. These transfers cannot establish customer count or mistaken purchases. In one [published catalog](catalog-prices.json), 576 of 592 fixed-price operations shared a price with another operation. That makes price alone ambiguous.

## Compare seller limits, a payment ID and a grant

All three [Testnet vaults](../deploy/payment-identifier.json) share a seller, price, buyer and contract build. The worker asks for an unapproved report A, the approved report B and a retry of B. [Verify the grant and eight spend calls](https://choewonwoo1817.github.io/sorofence/#comparison). The ninth request hits the local cache.

| Control | Seller received | Grant and call fees | Total test XLM |
|---|---:|---:|---:|
| Seller and price limits | 4.5 | 0.0078755 | 4.5078755 |
| Limits and a scoped payment ID | 3 | 0.0065023 | 3.0065023 |
| One approved order | 1.5 | 0.0204501 | 1.5204501 |

The order grant cost 1.4860522 test XLM less than the payment ID including network fees. If the seller returned all 1.5 XLM for A and charged no refund fee, the payment ID would cost 0.0139478 less. [Change that assumption](https://choewonwoo1817.github.io/sorofence/#refund-model) or [compare local exports](BUYER_CHECK.md#compare-two-checkouts). See also [one buyer’s retry and legitimate same-price orders](BUYER_CHECK.md#one-buyer-seven-debits). A separate [external trial](BUYER_CHECK.md#ten-paired-retries) measures repeated settlement on Base.

The [reference cache](ORDER_EVIDENCE.md) implements one retry policy locally. These are controlled inputs. We replayed the three requests against a [local seller database](../scripts/receipts/field.py) using the same buyer order nonce, seller, price and approved SKU. A conditional update consumed the order only for the approved item. Its 0 / 1.5 / 0 result matched the vault. Only the three arms in the table used Testnet. A cooperating seller with that control already covers this scenario. The distinction is where the rule runs. The vault can refuse to release funds before the merchant receives them. Use a payment ID for straightforward retries where the buyer already controls the item.

### Two workers, one grant

Two workers signed separate transactions with different fee payers for the same agent and the same [grant](https://horizon-testnet.stellar.org/transactions/64f305fd6375a92838990f381e5c60c7ec60123221e284c919ae69d55da45e8d/operations). Both calls landed in Testnet ledger **6540102**. Compare the seven identical `parameters` (contract, method and five arguments) on the [first call](https://horizon-testnet.stellar.org/transactions/1c009d178e2129c11f13c30cbe28806e79789c4d3477f32d8417219227797267/operations) and the [second call](https://horizon-testnet.stellar.org/transactions/ff0522a8478acfb473ae30b0336cd7b7a36cabf27ea1c8e04cde840f86a48d22/operations). Both transactions succeeded. Only the first has an `asset_balance_changes` transfer of 1.5 test XLM. The [deposit](https://horizon-testnet.stellar.org/transactions/e61839deb83d755aab035a3b1d517e256299d1ef23668fc122dc8b0e2de40614/operations) was 4.5 test XLM, enough for both.

This standalone run used a simulated seller and one shared vault. A shared database can also serialize claims. Independent vaults issuing separate grants would need their own coordination. The links are live Horizon records, separate from the archived seller trials.

For a [91-day recount and a five-process reservation test](BUYER_CHECK.md#what-we-measured), run `python3 scripts/verify-buyer.py --live`. The worker test counts claims. The two transactions above had different signatures and hashes. In the [three-worker recovery trial](HANDOFF.md), every sender within a run used identical signed bytes.

## Approval work

Start with a research desk that already approves the item, seller and price before an agent buys data. The checkout reads preapproved rows and uses a disposable owner key. A production buyer would need a trusted approval source and signer.

### Catalog check

On December 31, 2026, [Agent402’s public catalog](https://agent402.tools/openapi.json) listed `POST /v1/ipo-report` and `POST /api/seller-dossier` at $0.05 each with a Stellar USDC option. The catalog establishes matching prices. The same-seller comparison above comes from our own Testnet accounts.

Run `python3 scripts/catalog-prices.py` against the saved counts. Of 76 fixed-price operations above one cent, 60 shared a price with another operation. To check both examples, save the public OpenAPI file and run `python3 scripts/catalog-prices.py openapi.json`. The December 31 file had SHA-256 `6fba2644a778d34a297d510ac60ed7c40610bb82e9004da12a98c17c639748aa` and reproduced the December 29 price groups. The live catalog can change.

**Which orders are worth protecting?** In the [December 29 catalog sample](catalog-prices.json), 516 of 592 fixed-price operations cost one US cent or less. That leaves 76 above a cent. These are listed operations, not sales. For low-value retries, first check whether the seller already supports a stable payment ID. A better pilot is a desk with nonrefundable reports, several products at the same price and an existing approval record. The buyer can check the product before the first payment as well as stop a repeat.

The [fee trial](PURCHASE_COST.md) used the same agent, seller, price and contract build for three ordinary purchases. The [verifier](../scripts/order-economics.py) counts signed operations from rounds 1–3, excluding setup and the fourth round with retries. Runner time sums local measurements from preparation through polling. It excludes human review and is not a ledger timestamp.

| Three purchases | Owner grants | Agent payments | Runner time | Testnet fees |
|---|---:|---:|---:|---:|
| Seller and price limits | 0 | 3 | 14.242 s | 0.0077684 XLM |
| Single-use orders | 3 | 3 | 38.172 s | 0.0466791 XLM |

The grant adds 0.0129702 XLM per order on average. The [calculator](https://choewonwoo1817.github.io/sorofence/#field) holds those three grants fixed and varies the human effort. The examples assume a 1.5 XLM unrecovered loss and full prevention.

| Approval workflow | Added review time | Added labor per order | Break-even error rate |
|---|---:|---:|---:|
| Reuse the existing decision | 0 s | 0 XLM | 0.8647% |
| New review each time, 30 s at 12 XLM/hour | 90 s | 0.1 XLM | 7.5313% |

These are modeled thresholds. The example wage, review time and prevention rate are assumptions. Halving prevention doubles both thresholds. Reproduce the two rows offline with `python3 scripts/order-economics.py` and `python3 scripts/order-economics.py --overhead 0.1`.

**A pilot with 1,000 orders.** At the measured average fee premium, grants would add 12.97 XLM. If each avoidable mistake costs 1.5 XLM, preventing eight saves 12 XLM and preventing nine saves 13.5 XLM. Paying for a second review of every order adds another 100 XLM at the example rate, raising the minimum to 76 prevented mistakes. These figures exclude setup, integration and delay costs. The pilot should measure those costs before a rollout.

Required error rate = (extra network fees per order + extra review cost per order) / (loss per error × fraction prevented). For a pilot, match the original approval to the resource delivered and the net charge after refunds. On a later week, compare preventable charges with added fees, staff time, integration cost and delays. Keep the existing workflow if those costs exceed the losses avoided.

## Check a fresh order without a wallet

[Choose a report](https://choewonwoo1817.github.io/sorofence/live.html) and start a run. The default flow uses temporary keys and free Friendbot funds. It creates a policy vault and links to eight Horizon records. The [release](../deploy/release.json) and the [matched trial](../deploy/build.json) share the same policy WASM. Both the [device approval](https://choewonwoo1817.github.io/sorofence/live.html#device) and the [spending session](https://choewonwoo1817.github.io/sorofence/live.html#session) add the release’s `smart_account` WASM. They use 12 and 15 transactions respectively and may save a test credential on the device. Public Testnet availability, the existing WASM and Friendbot are required. The [replay](https://choewonwoo1817.github.io/sorofence/#purchase) stays available if the network resets.

In the [recorded Chrome run](browser-xdr.json.gz) using the [cost trial policy](../deploy/purchase-build.json), the buyer picked Archive. [Market intel](https://horizon-testnet.stellar.org/transactions/392f3248255c4872cc5ac6b94bd3944b5a51945b41de9351890bea51fda2c061/operations) and [the retry](https://horizon-testnet.stellar.org/transactions/5b6b9bdb91ccdb8d2eea4c3ef4156ee385e6014d88125bba4b43947a42d0636d/operations) moved nothing. [Archive](https://horizon-testnet.stellar.org/transactions/d4eab843899d7250902579d4a2caa3295117f5d68f96d8caf6b7d4aef0abe4c9/operations) transferred 1.5 test XLM. The browser trials exercise the contract with a temporary seller. The external checkout below runs separately.

## Follow the external payment

1. Stellar's public [x402 shop](https://stellar.org/x402-demo/api/protected/testnet) quotes 0.01 test USDC. The buyer checks the URL, network, asset, destination and amount and binds these order terms to a grant.
2. The contract rejects another order digest, [releases 0.01 test USDC](https://horizon-testnet.stellar.org/transactions/3c28a5b1aa4784e8bd8a407addd8aff6d4686a12a977f52a31c08041f257fb14/operations) to a disposable payer, then refuses reuse. The alternate order exists only in the local harness.
3. The buyer checks the quote again. The same payer [sends 0.01 test USDC to the shop](https://horizon-testnet.stellar.org/transactions/e43102ea3ea7492ed0e6c5785b9708310840a6634c2b7eb5bcf1610ec791a8ff/operations). The two transactions are separate. The buyer process controls the payer and must be trusted to honor the approved quote after release. The shop receives a standard x402 payment.
4. The client saves the response to a temporary file and reads back 6,851 bytes with a matching digest. This covers downstream retrieval after local receipt. If the initial shop response never arrives, the client stops for reconciliation. The [SoroFence merchant trial](ORDER_EVIDENCE.md) demonstrates retrieval from a cooperating seller after a lost reply.

[Manifest](../deploy/checkout.json) · [Vault XDR](checkout-xdr.json.gz) · [Buyer client](../scripts/shop-checkout.py). The private shop response is omitted. The digests and HTTP outcome are client observations.

## Reproduce

Install [console dependencies](../AGENTS.md#1-run-the-console) and Node.js 22.12+ for the checkout verifier. On Windows, substitute `python` for `python3`. These commands only read records. Omit `--live` for offline operation.

```sh
python3 scripts/verify-checkout.py --live
python3 scripts/verify-orders.py --live
python3 scripts/retry-evidence.py --live
python3 scripts/catalog-prices.py
python3 scripts/order-economics.py --price 1.5 --prevented 0.5
```

## Recover a checkout

Use a private, durable buyer directory. The default is `~/.sorofence/testnet`, independent of the checkout and receipt export paths. For several workers set `SOROFENCE_CHECKOUT_HOME` to the **same existing absolute directory** before the first purchase. It must support atomic hard links and durable writes. The directory contains the private response and restricted return authorizations. Keep it outside public source and export bundles. Independently initialized stores cannot deduplicate each other. Losing the directory loses that protection. Keep prior claims and reconcile any earlier runs before switching machines.

The first and last commands can submit transactions using disposable Testnet accounts. The middle command is read-only on the network. All use the same approved row. Stop the original worker before requesting a return. The last command can withdraw a confirmed deposit before release or return an unspent release after the payment authorization expires.

```sh
python3 scripts/shop-checkout.py --order mooring --buy-testnet --new-directory output/order
python3 scripts/shop-checkout.py --order mooring --resume --new-directory output/order
python3 scripts/shop-checkout.py --order mooring --return-unspent-testnet --new-directory output/order
```

Repeating a purchase with the same journal selects recovery. Before deposit the disposable owner signs one withdrawal of the exact amount back to itself, valid for 17,280 ledgers. A shared journal allows either release or withdrawal. After a withdrawal attempt, recovery checks its recorded transaction with Horizon. If a process stops between recording a hash and broadcasting it, the transaction may remain unconfirmed. Do not issue a second purchase. Earlier journals without this authorization can only report the last setup hash before release. The client never saves signing keys or restarts a partially funded vault. After dispatch a timeout triggers a read of Horizon. A payment without a saved response remains paid with delivery unconfirmed. The seller must supply a missing first response. No seller authorization is ever resent. Exit 0 means the client saved a checked buyer copy or verified a seller-signed response. Exit 2 indicates no completed purchase export, including a successful return. A storage or verification error stops the run.

## Recover a missing seller response

The checkout reserves the order before funding. It records the hash of the exact authorization before dispatch. The facilitator can rebuild the fee envelope. The authorization inside it must still match. The buyer stores the HTTP response and its digest in one durable record, so interruption while extracting the private copy does not require another seller request.

When the ledger confirms payment but the service response is missing or visibly erroneous, `--resume` saves a private `redelivery-request`. It contains the order ID, intent digest, payer, merchant, network-specific domain and transaction hash. Send only this reference to the seller through an authenticated support channel. It cannot authorize payment or establish the requester's identity.

A cooperating seller authenticates the buyer independently, looks up the original order and successful payment in its own records, and uses [sign_delivery](../scripts/receipts/fulfillment.py) with its Stellar Testnet recipient key and stored response. Return the JSON packet to the buyer privately. The buyer can import it without submitting another payment.

```sh
python3 scripts/shop-checkout.py --order mooring --resume --accept-delivery private/delivery.json --new-directory output/order
```

The buyer verifies the seller signature over the original reference, content length and SHA-256 digest, then saves the bytes as `seller-response` in the private journal. The import leaves the public export directory untouched. It cannot create an HTTP 200 observation or replace a prior signed answer. Repeating `--resume` rechecks the saved package. The same flow works with `--order session-direct`.

The [offline exercise](../tests/python/test_fulfillment.py) uses archived payments for the buyer flow and an ephemeral seller for the signature exchange. The external sellers in the payment records have not demonstrated support for this adapter. A seller can still withhold the response. A valid signature establishes who supplied those bytes. Buyers must still assess service quality.

The browser bundle is the unmodified [Stellar SDK](assets/stellar-license.txt) from the root npm lockfile. Its bytes are checked against the installed dependency and the page's integrity attribute in [CI](../tests/js/browser-trial.test.mjs).
