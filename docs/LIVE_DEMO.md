# SoroFence x402 payments on Stellar Testnet

The tables record a 1.5 test XLM payment on 2026-12-22 at 16:38:58 UTC using the vault’s `spend` method. A local merchant requested payment, verified the transfer and rejected both retries. The HTTP results are local observations. The [Testnet transaction](https://horizon-testnet.stellar.org/transactions/2c7e89fa261ea499dab8736dd5ba35ec56f7178b77809cad775ae2940f44d506/operations) shows the transfer.

**Read-only check.** Install the [console requirements](../console/requirements.txt). Run `python3 scripts/verify-capability-payment.py` offline to check a [separate six-transaction order](../deploy/x402-capability-proof.json) that used `spend_with_capability`. Add `--horizon` for public transaction reads or `--live` for the additional RPC checks. These commands never sign or pay.

**New Testnet payment.** [Running the demo](#create-a-new-testnet-payment) creates fresh accounts and a vault. The command submits transactions even when no flags are supplied. On Windows, use `python` in place of `python3`.

## Run summary

| Item | Value |
| --- | --- |
| Network | `testnet` |
| Contract | `CA7ZEE7TDFKETMC2ZCOMG2TBURPOTEEVSFZPAMRH76E35AUAGZDN2FHU` |
| WASM sha256 | `c7c195fa26c061cc75122be2d093b35639d3b7f5ef10a482922edb72e17a6312` (18310 bytes) |
| x402 resource | `market-intel` (`/x402/market-intel`) · 1.5 XLM |
| Agent address | `GD6N6RCC3BFOQLYW67LXXZBXEOBT5NTZVPXTFFXF6MNVICK5FXTSNVJA` |
| Merchant address | `GBVG2AG5HATPIASKG3W42PGEGFARI22X3HLICGAOKRYNE6NW3ERGZTGV` |
| Total elapsed | **41111.2 ms** |
| Secret-like strings in output | **0** |

## Recorded HTTP responses

| Step | HTTP status | Code |
| --- | ---: | --- |
| GET resource (no payment) | 402 | `PAYMENT-SIGNATURE header is required` |
| GET resource (PAYMENT-SIGNATURE) | 200 | `settled` |
| replay same PAYMENT-SIGNATURE | 402 | `nonce_already_used` |
| fresh 402 nonce + same tx hash | 402 | `tx_already_redeemed` |

## Testnet transactions

| # | Kind | Ledger | Transaction | Explorer |
| ---: | --- | ---: | --- | --- |
| 1 | upload | 6386772 | `f412c748d8d6ce19aa3fe8fae10a9fff3ad37182c4e537e4cb82f46384713648` | [stellar.expert](https://stellar.expert/explorer/testnet/tx/f412c748d8d6ce19aa3fe8fae10a9fff3ad37182c4e537e4cb82f46384713648) |
| 2 | create | 6386773 | `1e3e5d9fb8077bc7f3a02edd0cf71019f018bfc93beaf6a7bdb4e9ac917db7ce` | [stellar.expert](https://stellar.expert/explorer/testnet/tx/1e3e5d9fb8077bc7f3a02edd0cf71019f018bfc93beaf6a7bdb4e9ac917db7ce) |
| 3 | deposit | 6386774 | `6ed634d52020ae20e1a3a323b2368e5549635d0aecddc18bc5fa9bb3cf4b056b` | [stellar.expert](https://stellar.expert/explorer/testnet/tx/6ed634d52020ae20e1a3a323b2368e5549635d0aecddc18bc5fa9bb3cf4b056b) |
| 4 | register | 6386775 | `18e470f718266e8957d6b3e1418ef9cc625301911ce5450211402015eb84cb81` | [stellar.expert](https://stellar.expert/explorer/testnet/tx/18e470f718266e8957d6b3e1418ef9cc625301911ce5450211402015eb84cb81) |
| 5 | spend | 6386776 | `2c7e89fa261ea499dab8736dd5ba35ec56f7178b77809cad775ae2940f44d506` | [stellar.expert](https://stellar.expert/explorer/testnet/tx/2c7e89fa261ea499dab8736dd5ba35ec56f7178b77809cad775ae2940f44d506) |

## Step trace

| Step | Result | Detail |
| --- | --- | --- |
| Ephemeral testnet wallets | PASS | 3 keypairs generated in memory and funded by Friendbot |
| Deploy SoroFence policy vault | PASS | contract CA7ZEE7TDFKETMC2ZCOMG2TBURPOTEEVSFZPAMRH76E35AUAGZDN2FHU |
| Deposit and register agent policy | PASS | vault funded 20 XLM · agent per-tx 1.5 XLM · allowlist [merchant] |
| HTTP 402 PAYMENT-REQUIRED | PASS | 402 · nonce bebe75c4b2f2… · 1.5 XLM → merchant-data-api · expires_at 1797957833 |
| On-chain preview_spend | PASS | approved · spent_today 15000000 · daily_remaining 15000000 |
| On-chain spend(agent, merchant, amount) | PASS | tx 2c7e89fa261ea499… · ledger 6386776 · approved |
| HTTP 200 OK — verified settlement | PASS | 200 · settled tx 2c7e89fa261ea499… · ledger 6386776 · 9/9 verification checks ok |
| Replay the same payment proof | PASS | 402 nonce_already_used |
| Fresh 402 nonce, same redeemed tx hash | PASS | 402 tx_already_redeemed |

## Settlement verification checks (from the merchant's 200 OK response)

| Check | OK | Detail |
| --- | --- | --- |
| `requirement_echo` | yes | payload.accepted matches the 402 requirement |
| `tx_status` | yes | SUCCESS in ledger 6386776 (created_at 1797957537) |
| `tx_time` | yes | tx created_at 1797957537 inside challenge window 1797957473..1797957893 (±60s skew) |
| `policy_event` | yes | SpendApproved from CA7ZEE…DN2FHU |
| `merchant` | yes | event merchant GBVG2A…RGZTGV matches requirement payTo GBVG2A…RGZTGV |
| `amount` | yes | event amount 1.5 XLM vs requirement 1.5 XLM |
| `asset` | yes | requirement asset CDLZFC…HGCYSC vs vault token CDLZFC…HGCYSC |
| `agent` | yes | payload agent GD6N6R…TSNVJA vs event agent GD6N6R…TSNVJA |
| `outcome` | yes | SpendApproved — funds moved from the vault to the merchant |

The time window in this table is the recorded merchant response. The [current verifier](../x402_demo/verifier.py) rejects transactions closed before the challenge was issued. Its 60-second tolerance applies only after expiry.

## Create a new Testnet payment

From the repository root, install the [console dependencies](../AGENTS.md#1-run-the-console) and build the contract with Stellar CLI. Choose **one** purchase command per run. The script funds temporary accounts through Friendbot, uploads `orbitguard_policy.wasm`, creates and funds a vault, registers the agent and buys the report. Private keys stay in memory. Each run generates new contract and transaction IDs.

```bash
# Local build
stellar contract build

# New Testnet purchase with a regular policy. The output file must be new.
python3 scripts/demo-live-x402.py --write-doc .data/live-x402.md
```

For a new purchase bound to a single-use permission, replace the last command with `python3 scripts/demo-live-x402.py --capability`. To inspect arguments without creating any transactions, use `python3 scripts/demo-live-x402.py --help`.

## MCP `mode="live_testnet"` opt-in verification

The same live flow is available to an MCP agent through `orbitguard_pay_x402` with
`mode="live_testnet"`. It is refused unless the environment sets
`SOROFENCE_ALLOW_LIVE_TESTNET=1` (the default remains `dry_run`). One real opt-in run
was executed on 2026-12-23 (KST) through `McpToolService.pay_x402`:

| Item | Value |
| --- | --- |
| Result | `ok: true` · `mode: live_testnet` · `signed: true` · `funds_moved: 1.5 XLM` |
| Contract | `CAJ2LRQLVHWU2RKDJXZZOGPKM7GEYMTEYMCNGLOHCPF3FWTABVHI6FHH` |
| Settlement tx | `a74d37c22487ff4d92ca494c3a586c8f62daa826860febf7dacc1bf31fe3429b` (ledger 6386794) |
| Explorer | <https://stellar.expert/explorer/testnet/tx/a74d37c22487ff4d92ca494c3a586c8f62daa826860febf7dacc1bf31fe3429b> |
| HTTP trace | `402 → 200 (settled) → 402 nonce_already_used → 402 tx_already_redeemed` |
| Verification checks | 9/9 ok |
| Elapsed | 38,247.7 ms |
| Secret-like strings in result | 0 |

Without `SOROFENCE_ALLOW_LIVE_TESTNET=1` the tool returns `live_testnet_disabled`
before touching RPC or generating any key (covered by unit tests). A deny-scenario
resource or a price above `max_amount_xlm` is also refused before any network work.
