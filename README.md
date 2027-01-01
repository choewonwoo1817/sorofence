# SoroFence

**Two agents can sign. Only one payment reaches the seller.**

A research team approves a high-value API report. If the first agent stops responding, a backup can sign with its own key. Both use the same single-use Stellar grant for that report, so the team needs no shared order database. A new grant authorizes another purchase.

[**Check both signatures**](https://choewonwoo1817.github.io/sorofence/pair.html) · [Watch 60 seconds](https://choewonwoo1817.github.io/sorofence/pair.html#film) · [Try a Testnet order](https://choewonwoo1817.github.io/sorofence/live.html) · [한국어](README.ko.md)

In Stellar Testnet ledger **6,554,093**, both calls succeeded. The seller received **1.5 test XLM once**. The vault also refused a different report at the same price. [Ten signed transactions and costs](trials/agent-pair/README.md)

## What does the approval cover?

In a [separate trial](https://choewonwoo1817.github.io/sorofence/#comparison), one agent requested report A, bought the approved report B and retried B.

| Stellar Testnet · same agent, seller and price | Different order A | Approved order B | Retry B | Seller total |
|---|---:|---:|---:|---:|
| Seller and amount limits | 1.5 | 1.5 | 1.5 | 4.5 XLM |
| Limits plus a payment-ID cache | 1.5 | 1.5 | 0 | 3 XLM |
| SoroFence single-use permission | 0 | 1.5 | 0 | 1.5 XLM |

The grant binds the order to its seller, spending limit and expiry. If every worker can use the same trusted database, a shared order check can cost less. [Compare four payment routes](https://choewonwoo1817.github.io/sorofence/#costs) · [Cost of a second payout](docs/NET_COST.md#who-bears-a-second-payout)

Run `./verify.sh` with the [console dependencies](SUBMISSION_CHECKLIST.md#2-independent-verification-commands) and Node.js 22.12+. It checks the two signatures and replays 84 pairs of same-price orders first. All 18 checks run offline. [Windows commands](#offline-purchase-checks)

## How the buyer desk works

**[Check all 27 transactions](docs/FIELD_TRIAL.md#buyer-desk)** in one Stellar Testnet run. A private BN254 budget funded one smart account. Its agent paid Mooring 0.001 test USDC directly via x402. A separate passkey approval paid for one report. Two votes stopped the next payment to the test report seller.

```mermaid
flowchart LR
    A[Buyer] -->|Passkey for a session| B[Smart account]
    B -->|Passkey for one report| C[Order vault]
    D[Private budget] -->|Fund| B
    B -->|Direct x402| E[API seller]
    C -->|Single-use order| F[Report seller]
    B -. checks .-> G[Shared registry]
    D -. checks .-> G
    C -. checks .-> G
```

The [buyer desk](https://choewonwoo1817.github.io/sorofence/#desk) compares signed records with Horizon. The replay used a virtual authenticator, two test voters and a disposable report seller. The fresh browser session uses test XLM. Session limits are public. Order matching applies to the capability call. Ordinary spending follows the agent’s policy.

**[Try a session](https://choewonwoo1817.github.io/sorofence/live.html#session)** on Stellar Testnet. One approval covers two 0.01 XLM lookups. For a 1.5 XLM report, the vault checks the approved order hash. The wrong report and the retry both pay zero. [15 signed transactions](docs/BATCH_TRIAL.md#spending-session) show the two approvals.

**[Trace a separate external payment](docs/FIELD_TRIAL.md#direct-session)** from a smart account to Mooring. A private BN254 budget funded the account. Its session key paid 0.001 test USDC in one x402 settlement. Both contracts checked the same registry. Four separate [relay purchases](docs/FIELD_TRIAL.md#three-external-sellers) paid another 0.062 test USDC across Stellar, Mooring, Nirium and Rail402.

<details>
<summary>Inspect the order check and reproduce the three payouts</summary>

Choose either report. The browser creates a fresh vault with free Testnet funds. No wallet is required. To sign the order yourself, select **Use a device passkey**. [Check the recorded signature and private-budget comparison](docs/BATCH_TRIAL.md).

A [local seller check](docs/FIELD_TRIAL.md#compare-seller-limits-a-payment-id-and-a-grant) with an approved product and a single-use order ID tied the vault. The buyer can enforce the same rule across sellers that lack this feature.

To check the table without starting a new order, [select **Verify grant and 8 calls**](https://choewonwoo1817.github.io/sorofence/#comparison). The browser checks the owner grant, payment arguments and seller receipts directly against Horizon.

Open **Compare the two order hashes** during a run. Only the resource changes. The [single-use payment call](docs/RESEARCH_BASIS.md#where-the-order-is-checked) checks the digest and records use in the same transaction as the transfer. The buyer links the digest to the request. The demo uses a test seller and sample reports.

</details>

## Recover a payment or a file

[Find the payment from the grant](https://choewonwoo1817.github.io/sorofence/#race) · In this [receipt lookup](docs/HANDOFF.md#recover-from-the-grant), one agent uses two fee payers and loses both replies. Horizon identifies the transaction that paid the seller. [Recover Rail402 replies and compare signer fees](docs/MERCHANT.md)

[**Recover a paid file without the seller**](https://choewonwoo1817.github.io/sorofence/parcel.html) · Reopen a 38,661-byte reconciliation report after a worker exits. The buyer saved encrypted bytes before payment. Two separately signed attempts paid the seller once. The file payment and a direct control each cost 100 stroops on Stellar Testnet.

[The report](docs/PARCEL.md) matches 291 purchases with no confirmed delivery to 11.506812 USDC in public Base debits. These are one automated buyer’s observations before refunds. SoroFence ran the separate Stellar trial with a cooperating test seller. [Inline reports](docs/DELIVERY.md) · [Check purchase history](docs/delivery.html#watch)

- [**Recover after a crash**](https://choewonwoo1817.github.io/sorofence/#handoff) · Three workers submitted the same signed transaction without a shared database. A fourth recovered the receipt. The [network fee](docs/HANDOFF.md) matched a shared SQLite claim at 62,021 stroops.
- [**Check an external purchase**](https://choewonwoo1817.github.io/sorofence/#weather) · Rail402 quoted Seoul and Istanbul at the same price. A signed test order funded only Seoul. The seller received 0.001 test USDC once.
- [**Testnet simulation**](https://choewonwoo1817.github.io/sorofence/live.html#desk) · Four deployed contracts provide the current state for a read-only check of a two-vote seller block.

## Is it worth the extra approval?

**After a timeout**, the [issuer](docs/HANDOFF.md#issue-one-payment-per-order) can reopen the original payment by order ID. For an external checkout, the buyer can [reconcile a missing response](docs/FIELD_TRIAL.md#recover-a-missing-seller-response) and verify a cooperating seller’s signed copy without paying again.

**Order reconciliation.** Run `python3 -I -S scripts/order_audit.py --example` with Python 3.10+. The [offline check](docs/BUYER_CHECK.md) distinguishes two observations of one transfer from two payments. It flags unconfirmed delivery and orders paid outside approval without uploading a file or connecting a wallet.

**Would it pay off?** For 1,000 orders at the measured Testnet fees, a desk would need to prevent nine losses of 1.5 XLM each to cover the extra fees. Adding a 30-second review at 12 XLM per hour raises that to 76. [Change the assumptions](https://choewonwoo1817.github.io/sorofence/#field) or [check the calculation](docs/FIELD_TRIAL.md#approval-work).

<details>
<summary>Public payment records, local replays and refund assumptions</summary>

**[A buyer paid twice in 18 seconds.](docs/BUYER_CHECK.md#one-buyer-seven-debits)** The same reviewer bought two different items at equal prices 24 seconds apart. A [30-second rule](https://choewonwoo1817.github.io/sorofence/#retry-window) would hold both second payments. Replaying seven public Base transfers locally with one grant per order held only the 0.001656 USDC retry. The first payment stayed in the total.

**[Shared database costs](docs/NET_COST.md)** Five high-dollar vendor errors totaling $416,599.27 were fully recovered. In the local replay, a shared database that checked the order and recipient matched the grant. In the separate Testnet trial, SoroFence cost 0.0139478 XLM more than the payment ID at full refund and 0.0153210 more than a modeled order database at equal overhead. [Change the costs](https://choewonwoo1817.github.io/sorofence/#refund-model).

**Ten orders, twenty transfers.** In an [external Base experiment](docs/BUYER_CHECK.md#ten-paired-retries), a control settled twice per order. A buyer-side gate settled once. The local SoroFence replay also refused all ten retries. The comparison counts gross payments.

**When the API says payment failed.** [A buyer reported an unrefunded 0.02 USDC charge](docs/BUYER_CHECK.md#what-two-stellar-debits-tell-us) during a vendor-funded Stellar Mainnet test. The ledger shows two debits 167 seconds apart. Delivery and refunds come from the buyer’s account of the incident.

**Paid requests with no confirmed response.** [Settled’s scout](docs/BUYER_CHECK.md#when-a-paid-request-fails) flagged 288 of 7,134 Base purchases, with gross debits of 11.456812 USDC. The local replay refused one simulated retry per case and accepted all 288 separately approved repeats.

**Order size and frequency.** In [91 days](docs/BUYER_CHECK.md#what-we-measured), 478 of 545 transfers to two API payment addresses were at most 0.01 USDC. A 15-minute session could group 63 pairs by timing. One sender accounted for 57 pairs. In [one public catalog](docs/FIELD_TRIAL.md#catalog-check), an IPO report and a seller dossier each cost $0.05.

</details>

## Start without a wallet

```bash
python3 scripts/run-demo.py
```

Run from the extracted folder or repository root with Python 3.10 or newer. On Windows, use `python` in place of `python3`.

Open [the local console](http://127.0.0.1:8787). The first run may download Python packages into `.venv-demo`. The UI is included. No signing or deployment is required. Add `--check` to test readiness without opening a port.

### Research API purchases

In one [public API catalog](docs/PURCHASE_COST.md#when-the-extra-check-is-worth-paying-for), 576 of 592 fixed-price Stellar USDC operations shared a price with another operation. A research team that already approves individual purchases can bind that approval to a specific report. Each grant requires an owner signature.

The [local budget replay](docs/BUDGET_TRIAL.md) compares manual reviews per 100 requests and delays to essential jobs across two weeks. The [x402 example](x402_demo/example_paid_app.py) exposes two paid API routes.

The [four recorded purchases](#how-many-api-purchases-would-a-lower-cap-hold) illustrate the effect of a daily cap. The command `python3 -m console.budget --agent agent-research --per-tx 5 --daily 8 10 --details` lists each decision.

![Recorded Stellar Testnet votes and the local SDK budget calculator](docs/assets/judge-overview.png)

### Inspect the evidence in the console

[View the recovery trial in Korean](docs/assets/judge-recovery.png)

| View | What to check | Evidence |
| --- | --- | --- |
| Overview → Two-vote block | A second report from A leaves the count at one. B supplies the second vote. C denies payment. | [4 transactions](deploy/registry-quorum-onchain-proof.json), ledgers 6475886–6475889 |
| Overview → Recovery | D first denies payment, the registry clears the signal, then D approves a payment. | [5 transactions](deploy/registry-immune-onchain-proof.json), ledgers 6475638–6475642 |
| Decisions → Recorded | Compare the owner's approved and denied receipts. Transaction success alone does not establish approval. | [13 spend receipts in 22 transactions](deploy/testnet-evidence.json) |
| Decisions → Live | Up to 25 decisions from the recent 9,000-ledger window. An empty window is valid. | Read-only Soroban RPC |

The two trials use separate registries. Recorded data is labeled separately from current RPC responses.

**Reproduce the contracts.** The [release manifest](deploy/release.json) pins all 26 inputs. The [registry trials](docs/DEMO.md) use the [archived build](docs/registry-source.zip). The [session controls](deploy/current-onchain-proof.json), [WebAuthn calls](deploy/current-webauthn-proof.json) and [x402 purchase](deploy/x402-capability-proof.json) use the [payment source archive](docs/payment-source.zip). The [matched fee experiment](deploy/purchase-cost.json) binds the 120-day TTL policy to this archive and the short TTL policy to the [cost trial build](deploy/purchase-build.json) inside the [receipt bundle](docs/verification-records.zip). The [25-transaction trial](docs/BATCH_TRIAL.md) uses the [matched build](deploy/build.json). The [22-transaction trial](docs/CONTRACT_TRIAL.md) uses the [two-term MSM build](deploy/contract-build.json). [Verify the build hashes](AGENTS.md#verify-the-contract-build).

The [52-second console and registry tour](docs/assets/sorofence.mp4) shows both trials and the local SDK calculation across midnight UTC. See the [MCP guide](docs/MCP_INTEGRATION.md), [security model](docs/SECURITY.md) and [evaluation](evaluation/REPORT.md) for integration details and limits.

## How to Run & Verify

On Linux and macOS, `./scripts/run-demo.sh` starts the same Python launcher. The console and the verification commands use the same Python packages. In a second terminal at the repository root, activate `.venv-demo` if the launcher created it. Use `source .venv-demo/bin/activate` in Bash on Linux or macOS, or `.\.venv-demo\Scripts\Activate.ps1` in PowerShell.

### Offline purchase checks

Install the [console dependencies](SUBMISSION_CHECKLIST.md#2-independent-verification-commands) and Node.js 22.12+. Run [`./verify.sh`](verify.sh) in Bash or the same 18 checks below in Windows PowerShell. Stop if a command fails.

```powershell
python trials/agent-pair/verify.py
python trials/agent-pair/market.py
python scripts/verify-wasm.py --current --compare-source
python scripts/verify-checkout.py
python scripts/merchant-desk.py
python scripts/verify-translation.py
python scripts/verify-public-report.py
python scripts/verify-parcel.py
python scripts/verify-contract-trial.py --batch
python scripts/verify-orders.py
python scripts/verify-field.py
python scripts/retry-evidence.py
python scripts/buyer_retry.py
python scripts/vendor_costs.py
python scripts/verify-handoff.py
python -I -S scripts/order_audit.py --example
python -I -S scripts/order_audit.py --compare docs/baseline.csv docs/candidate.csv
python scripts/verify-buyer.py
```

The checkout check covers the [27-record buyer desk](docs/FIELD_TRIAL.md#buyer-desk), the 13-record direct session, four relay payments, the browser order and [eight Rail402 weather records](docs/BUYER_CHECK.md#one-approval-two-cities). The [synthetic order check](docs/BUYER_CHECK.md) flags three of four orders. See [expected results](docs/TEST_RESULTS.md) for the individual trials.

### Additional checks

| Check | Command | Expected with the submitted files |
| --- | --- | --- |
| Local evidence and policy cases | `python3 scripts/verify-submission.py` | 12/12 checks |
| Three matched vaults | `python3 scripts/verify-purchase-cost.py` | 37/37 records. Add `--live` to compare Horizon results. |
| x402 purchase with a short TTL | `python3 scripts/verify-capability-payment.py --optimized` | 6/6 signed transactions. Add `--live` to check consumption and balance. |
| x402 purchase with a 120-day TTL | `python3 scripts/verify-capability-payment.py` | 6/6 signed transactions offline. Add `--live` for Horizon, RPC and vault state. |
| Testnet history | `python3 scripts/verify-submission.py --horizon` | 137 transactions, 8 vault owners and 37 spending decisions |
| Offline verification | `python3 scripts/verify-submission.py --archive` | 13/13 checks using the [Testnet XDR](docs/testnet-history.json.gz) and [owner audit events](deploy/owner-audit-events.json) |
| Contract execution and HTTP payment | `python3 -m redteam --contracts --no-write --check` | 28 scenarios and a capability payment with HTTP 402 → 200 → 402. Requires Cargo. |
| Live verification | `python3 scripts/verify-submission.py --live` | Reads vault owners via RPC and uses Horizon when the batch extends beyond RPC history |
| Owner vault with Node.js 22.12+ | `npm ci --ignore-scripts --no-audit --no-fund` then `node scripts/verify-testnet.mjs` | 24/24 checks with live RPC |

For each of the **37 purchases**, the [receipt verifier](console/spend_receipts.py) encodes the expected return value and ordered contract events, then compares their SHA-256 digest with the operation result. An approval includes a native XLM transfer. A denial includes the policy reason. The [Stellar specification](https://github.com/stellar/stellar-protocol/blob/2f46a44460e3b5bf8cad2c71ac74b1b220e24834/core/cap-0046-02.md) defines this commitment. Use `--horizon` to verify against Stellar Testnet or `--archive` to run the same comparison offline.

Check actual contract events separately with `python3 scripts/verify-registry-events.py --current` and `python3 scripts/verify-registry-events.py --webauthn`. Both require RPC retention.

<details>
<summary>Developer walkthroughs, deployment and policy examples</summary>

### Follow one API purchase

On December 29, 2026, a local HTTP merchant quoted 1.5 XLM for market intelligence. The owner [registered one grant](https://stellar.expert/explorer/testnet/tx/22ab26b7ca792483fd4e2ab272925239e7469ac1e9f6702857530cac05fd8281) in ledger 6506492. The agent [redeemed it](https://stellar.expert/explorer/testnet/tx/61297337db8eba878496e779f21e51a66dd9d5f9db8e4da146fed24e8c37e0eb) in 6506493. The new Stellar Testnet vault transferred 1.5 XLM to the merchant, leaving 18.5 XLM. The merchant returned HTTP 200, then rejected both a reused proof and the same transaction with a fresh nonce. These HTTP outcomes are [recorded locally](deploy/x402-capability-proof.json). Only the signed transactions and contract events are on chain.

Run `python3 scripts/verify-capability-payment.py` to check the [saved XDR](docs/x402-capability-xdr.json.gz) from upload through payment, including signatures, WASM identity, call arguments, grant, transfer and receipt. Use `--live` to compare all six transactions with Horizon and RPC and read the vault configuration, consumption record and balance. If RPC history expires, `--horizon` checks the envelopes and outcomes live and uses saved event metadata. The six transactions are separate from the 137-transaction inventory. No verification mode signs or deploys anything.

The [execution check](redteam/execution.py) requests market intelligence for 1.5 XLM. The merchant binds the price, resource, recipient and fresh challenge nonce to one intent. The [Soroban test host](contracts/orbitguard-policy/tests/settlement.rs) registers, previews and consumes that grant. The HTTP verifier decodes the emitted XDR and checks the grant ID, intent and ledger before releasing the report. A second spend moves no tokens and a reused HTTP proof gets 402. Account authorization, RPC transport, transaction metadata and the native asset identity are simulated locally.

To run a separate purchase on Stellar Testnet, build the policy WASM and run `python3 scripts/demo-live-x402.py --capability`. This creates temporary accounts and a vault. The owner signs the grant and the agent signs the purchase.

See [test setup](SUBMISSION_CHECKLIST.md#2-independent-verification-commands) for Rust, Python and JavaScript dependencies and the full test runner.

### Docker alternative

Stop the local launcher before using the same port for Docker.

```bash
docker build -t sorofence .
docker run --rm -p 127.0.0.1:8787:8787 sorofence
```

After building the image, run `python3 scripts/verify-container.py sorofence` to check the default port, an empty `PORT` with a custom fallback, and a hosting provider’s `PORT` override. The script starts and removes four isolated containers in sequence without publishing ports or contacting Testnet.

The launcher rebuilds missing UI assets when Node.js 22.12+ and npm are available.

With Node installed, `npm run console -- --check` runs the same local readiness check on Windows and Linux. `npm run budget -- --details` runs the offline budget comparison. The npm launcher checks the activated Python environment first, then the demo environment when none is active, then the system interpreter.

### Check the decisions behind successful transactions

Run `python3 scripts/verify-registry-events.py` with the console dependencies to check both registry trials. The command reads nine Testnet transaction records. It checks the vote counts **1 → 1 → 2** and the separate recovery sequence. Both of vault D’s transactions succeeded. Only the second emitted a native transfer, **1 XLM** to the same merchant after clearance. The RPC must still retain the transactions.

Run `python3 -m console.spend_events` after installing the console dependencies. It reads the recorded owner ledger range directly from Stellar Testnet using `getEvents`. Expect **13 matched decisions, 5 approved and 8 denied**. A successful transaction can still record a denied purchase.

For the separate [x402 session](deploy/x402-session-evidence.json), run `python3 -m console.spend_events --x402 --json`. Expect 11 matched decisions, 5 approved and 6 denied. The approved total of **11.5 XLM** includes the research agent’s 10 XLM and the outreach agent’s 1.5 XLM. The [budget example](#how-many-api-purchases-would-a-lower-cap-hold) selects only the research agent.

Use `--json` for individual decisions, ledger times and the verification source. The command reads events from RPC while the ledger range is available. For older ledgers it checks each signed transaction and the event commitment in the live Horizon result. A mismatch exits with code 1.

For an offline check, open **Decisions → Recorded** and search for `20:23:20`. The 1 XLM payment in ledger 6475868 was denied because the merchant was outside the allowlist. The UTC time comes from the [saved output of the live comparison](console/owner-spend-events.json). The console only joins times when the complete receipt set matches the owner deployment.

The Bash test runner reports omitted offline stages as `PARTIAL`. With `--require-all` it exits 2 for skipped stages and 1 for failing stages. Without that flag an otherwise successful partial run exits 0. This flag tracks whole stages. Individual pytest skips and the optional live RPC check are separate.

During startup, `/api/health` checks the API process. The deployment probe `/api/ready` also checks the UI entry page, referenced JavaScript and CSS, and local policy parity. It returns 503 when these checks fail. Live RPC availability is shown separately in the console.

The console runs 26 shared cases through Python at startup. It displays the saved deployment result separately. Rust tests run independently. Check `/api/parity` for failures and restart after restoring `shared/parity_vectors.json` if cases are missing or invalid.

For development, install the test dependencies with `python3 -m pip install -r console/requirements.txt` in an active virtual environment. For a standalone install in a new environment, run `python3 -m pip install -r console/runtime.txt -r console/build-tools.txt`, then `python3 -m pip install --no-build-isolation --no-deps .` and `sorofence-console`. See [dependency review](SUBMISSION_CHECKLIST.md#5-reviewing-dependency-updates). Installed wheels use `~/.sorofence/.data/sorofence.db` unless `SOROFENCE_DB_PATH` is set. A source checkout continues to use `.data/sorofence.db`.

Set `SOROFENCE_DB_PATH` to a writable local path or SQLite file URI. Use `:memory:` for an isolated demo. A named URI such as `file:demo?mode=memory&cache=shared` shares state across connections in one process until the last connection closes. Neither memory mode survives a restart.

### Try the two paid FastAPI routes

After installing the console requirements or the wheel, run `python3 -m x402_demo.example_paid_app --check`. This runs the [example app](x402_demo/example_paid_app.py) in process with an in-memory database. It checks the route URL, Testnet network, XLM asset and decimals, vault, price and payee in the JSON and `PAYMENT-REQUIRED` header. No RPC, wallet or open port is needed.

| Route | Expected initial response | Price |
| --- | --- | --- |
| `/premium` | HTTP 402 | 1.5 XLM |
| `/partner-feed` | HTTP 402 | 1 XLM |

Omit `--check` to serve the recorded-session demo at `http://127.0.0.1:8791`. Try `curl -i http://127.0.0.1:8791/premium`. A 402 asks for payment. The offline check stops before settlement. The [FastAPI dependency](x402_demo/middleware.py) advertises the public route path, including the mount prefix, without the query string. The catalog ID still selects the price.

### What runs locally

- **Attack Arena and Capabilities** demonstrate policy decisions in memory. The browser passkey demonstration is separate from the recorded Testnet transactions.
- In **x402 Lab**, select **Run all** to check 11 [recorded purchases](deploy/x402-session-evidence.json) over RPC without sending a new payment. Expect five settlements and six policy denials. The first scenario also checks two blocked replays. An expected denial can pass the scenario. An unconfirmed payment counts toward neither outcome.
- **Approvals & audit** shows the proposed policy change and estimated spending exposure. Preparing unsigned XDR does not apply a change.
- **MCP server** provides the [client configuration and tool list](docs/MCP_INTEGRATION.md).

### Split one spending limit between two agents

In **Capabilities**, reset the demo and select the active 1.5 XLM grant. Choose **Enable Delegation (depth 2)**, then **Delegate to Sub-Agent** with the default 0.5 XLM. The parent retains 1 XLM. The selected child can now use **Redeem** to spend 0.5 XLM at the data API.

The local worker `agent-data` can pay only this API, up to 1 XLM per payment and 2 XLM per day. Selecting `agent-outreach` instead shows a warning because its policy permits only the email API. The simulation shows that delegation alone cannot change that policy. These accounts exist only in the demo.

</details>

## How many API purchases would a lower cap hold?

In **Overview → Compare recorded purchases**, a research agent has spent 5 XLM of its 8 XLM daily budget. Its next API request costs 5 XLM. Replay the day with a 10 XLM cap to see which decision changes. No funds move.

To run the same comparison offline, use Python 3.10+ from the repository root. No package installation is required.

```bash
python3 -m console.budget --agent agent-research --per-tx 5 --daily 8 10 --details
```

The sample uses four recorded [testnet purchases](deploy/x402-session-evidence.json) in order (1.5, 3, 0.5 and 5 XLM). The other seven rows belong to another agent or did not settle.

| Daily cap | Purchases approved in simulation | Purchases held | Held amount |
| --- | --- | --- | --- |
| 8 XLM | 3 of 4 | 1 | 5 XLM |
| 10 XLM | 4 of 4 | 0 | 0 XLM |

The last purchase must fit in full. Holding it leaves 3 XLM unused at the lower cap. These figures describe a hypothetical policy on one day of testnet activity.

A higher daily cap can approve an early purchase and leave less for later jobs. The [four-payment example](docs/BUDGET_TRIAL.md#when-raising-the-cap-reduces-the-approval-count) shows why raising the cap from 6 to 7 XLM reduces approvals from three to two. Use `--details` to see which records changed.

[Estimate review workload](docs/BUDGET_TRIAL.md#compare-operator-workload) with optional `manual_review` and `essential` labels. Compare reviews per 100 purchases and the share of essential purchases held. In the four-purchase synthetic example, the 7 XLM cap keeps the review count unchanged but puts two essential purchases that were automatic into review. At 6 XLM both go through. Use `--details` to see which essential purchases enter or leave review. [Test the chosen cap on later purchases](docs/BUDGET_TRIAL.md#check-a-later-period) in the same file with `--from-date` and `--before-date` (UTC).

In **Approvals & audit**, choose **verified** for the purchase history or **All** to include denied and unverified records. Both exports include every page of the selected filter.

[Local CSV comparison](docs/BUDGET_TRIAL.md) or pass the console's CSV audit export with `--csv receipts.csv`. Add `--json` for a machine-readable report. No wallet is involved.

For a single cap and a labeled CSV, [export a pilot summary](docs/BUDGET_TRIAL.md#export-a-pilot-summary) with `--pilot-summary`. It reports review counts and essential holds without including purchase records, names, dates or amounts.

[Freeze a cap and test it on later purchases](docs/BUDGET_TRIAL.md#freeze-a-cap-and-test-it-on-later-purchases) with `--validate-from`. In the synthetic trial, a 6 XLM cap reduces modeled reviews on both days but delays an essential job on day two. The command keeps the chosen cap fixed and makes no policy changes.

## Try two spending decisions offline

In Overview, use **The same payment across midnight** to adjust the daily cap and compare the last second of a UTC day with the first second of the next. The browser runs the calculation locally using the SDK.

Run `node packages/sorofence-sdk/examples/pilot.mjs` to compare the same four synthetic purchases with the SDK. No package installation is needed. Add `--json` to inspect each decision.

The [Node SDK quickstart](packages/sorofence-sdk/README.md) compares a payment at the daily limit with one a single stroop over it. Run `node --test packages/sorofence-sdk/test/policy.test.mjs` from the repository root to compare the SDK against all 26 shared policy cases. No wallet, RPC endpoint or dependency installation is required for this test.

## Architecture

### Follow one order through the policy contract

1. The [owner registers a grant](contracts/orbitguard-policy/src/capability.rs#L14) for an agent, seller, token, amount ceiling, expiry and order digest.
2. The [agent presents the order](contracts/orbitguard-policy/src/settlement.rs#L381). The [decision rules](contracts/orbitguard-policy/src/policy.rs#L362) determine whether it can spend the grant. The basic [seller and price check](contracts/orbitguard-policy/src/settlement.rs#L30) takes no order digest.
3. The [checkout verifier](scripts/verify-checkout.py) reads the signed calls and token movements for both the browser order and the external checkout. Run `python3 scripts/verify-checkout.py` offline with Node.js 22.12+ installed.

The [basic browser order](https://choewonwoo1817.github.io/sorofence/live.html) uses a single policy vault. In the [27-transaction buyer desk](docs/FIELD_TRIAL.md#buyer-desk), a private budget funds the smart account. The account pays for a lookup directly and owns the report vault. The budget, account and vault share a registry.

### How the registry affects a payment

A reporting vault records a signal. A subscribing vault checks the registry when it processes a payment. The two trials below use different registries and different thresholds.

```mermaid
flowchart TD
  subgraph two["Two votes required · L6475886–6475889"]
    A["Policy vault A"] -->|"Two reports, one vote"| R2["Registry · 2 of 2"]
    B["Policy vault B"] -->|"Second vote"| R2
    C["ZK vault C"] -->|"Checks merchant"| R2
    C --> D["Payment denied"]
  end
  subgraph one["One vote required · L6475638–6475642"]
    S["Policy vault A"] -->|"Reports"| R1["Registry · 1 of 1"]
    Z["ZK vault B"] -->|"Checks and denies"| R1
    P["Policy vault D"] -->|"Checks and denies"| R1
    G["Governance"] -->|"Clears report"| R1
    P --> F["Approves after clearance"]
  end
```

[Two-vote receipts](deploy/registry-quorum-onchain-proof.json) · [Recovery receipts](deploy/registry-immune-onchain-proof.json). In the recovery trial, C was a smart account tested separately in simulation. The submitted transactions shown above do not include that simulation.

### What the four contracts do

| Contract | Responsibility |
| --- | --- |
| [SoroFence policy](contracts/orbitguard-policy/src/) | Applies merchant rules, spending limits and single-use capabilities. A policy denial can return a successful transaction with an `approved: false` receipt. |
| [SoroFenceImmuneRegistry](contracts/sorofence-immune-registry/src/lib.rs) | Counts distinct reporting vaults and exposes the block decision to subscribers. |
| [SoroFenceZKBudget](contracts/sorofence-zk-budget/src/lib.rs) | Checks a proof against a committed daily budget. One native MSM verifies either a 12-bit or a 16-bit proof. |
| [SoroFenceSmartAccount](contracts/sorofence-smart-account/src/lib.rs) | Supports owner authentication and limited session keys for token transfers. Once a session key spends, its token stays fixed until midnight UTC. Updating limits preserves that day’s spend, even if the key was revoked and renewed. |

The [research notes](docs/RESEARCH_BASIS.md) describe prior work on intent-bound capabilities and single-use payments.

## Testnet verification scope

The [direct payment](docs/FIELD_TRIAL.md#direct-session) and [two-level browser flow](docs/BATCH_TRIAL.md#spending-session) have 13 and 15 records respectively. They are separate from the historical vault inventory below.

<details>
<summary>Inspect individual vaults, archived transactions and contract IDs</summary>

The [Python verifier](console/verification.py) checks the status and ledger number of **137 distinct transactions** and compares **8 vault owners** through `get_config`. It expects 136 successful transactions and [one failed policy change](https://stellar.expert/explorer/testnet/tx/d13a972110768c02d788b46541243e8b1979ce092eb0681b7b8a64bfd31253d4) by a non-owner. Transaction status alone does not establish the cause of failure or whether a payment was approved. The two smart account funding transactions are in ledgers 6456271 and 6465190.

| Evidence file | Transactions | Vault owners |
| --- | ---: | ---: |
| [Owner deployment](deploy/testnet-evidence.json) | 22 | 1 |
| [Independent vault](deploy/rehearsal-evidence.json) | 22 | 1 |
| [x402 session](deploy/x402-session-evidence.json) | 19 | 1 |
| [Policy checks](deploy/redteam-testnet-rehearsal.json) | 11 | 1 |
| [Pause and resume](deploy/owner-xdr-rehearsal.json) | 4 | 1 |
| [Budget delegation](deploy/capability-onchain-benchmark.json) (1 deployment + 15 steps) | 16 | 1 |
| [Quarantine and sessions](deploy/canary-onchain-proof.json) | 15 | 1 |
| [Co-signatures and passkeys](deploy/passkey-onchain-proof.json) | 12 | 1 |
| [Private budget](deploy/private-budget-onchain-proof.json) | 7 | 0 |
| [Payment recovery](deploy/registry-immune-onchain-proof.json) | 5 | 0 |
| [Two-vote block](deploy/registry-quorum-onchain-proof.json) | 4 | 0 |
| **Total** | **137** | **8** |

For a separate read-only check, run `npm run verify:owner-xdr` after the root Node install. It compares the [pause and resume receipts](deploy/owner-xdr-rehearsal.json) with the signed Testnet transactions at ledgers 6385649 and 6385650. It checks the source, vault, method, boolean argument, transaction hash, ledger and unsigned XDR digest. Horizon supplies the signed envelopes.

### Recorded deployments

The [WebAuthn trial](scripts/verify-passkey-onchain.mjs) uses a software-generated P-256 key to verify signatures on chain. The console also offers browser passkey signing. The policy stores a Merkle root for the allowlist and identifies the recipient of each payment.

The [owner vault](deploy/testnet-evidence.json) is ready to verify with `node scripts/verify-testnet.mjs`. Each independent trial uses temporary Testnet accounts. To deploy a separate vault, run `node scripts/deploy-testnet.mjs --help`. Reports go to a new directory under `output/`.

| Trial | Contract on Stellar Expert | Recorded result |
| --- | --- | --- |
| Owner | [CAY3NGCD…YPP7](https://stellar.expert/explorer/testnet/contract/CAY3NGCDVHNE5CS76ZJ5WW5AHGRTD6LN27J36QYKLMG6MJOFELQBYPP7) | Five approvals and eight denials in 22 transactions. |
| Payment recovery | [CDSRYQ2F…KGZK](https://stellar.expert/explorer/testnet/contract/CDSRYQ2FWO6UB74E5E2VMNP63DAP472T7AKAM62TVNNFOYD3VT7KKGZK) | B denied one ledger after A reported. D denied before clearance and approved afterward. The separate C simulation returned `InvalidAction`. |
| Two-vote block | [CAPRC6AH…OJAU](https://stellar.expert/explorer/testnet/contract/CAPRC6AHC2MMACOKPH4EVF22FK57ZNGXFHX6K6VAWUM6HQHR44NSOJAU) | Two reports from A counted once. B confirmed and C denied payment. |
| Private budget | [CAABG4WB…HXI4](https://stellar.expert/explorer/testnet/contract/CAABG4WBOM3A6EHOLWWDPOXX33IV4JKQWP6JVSCPAYIOQ65F6AL2HXI4) | Approved 4, 5 and 1 XLM against a 10 XLM budget. |
| Merchant allowlist | [CBKOS7NL…PXQY](https://stellar.expert/explorer/testnet/contract/CBKOS7NL7KKKOFIISJDCRQRYWOB72YE5JNCTPE7JEL7WUS5MOUJ2PXQY) | Merkle membership and co-signed payments. |
| Passkey account | [CCIAICHZ…TNXI](https://stellar.expert/explorer/testnet/contract/CCIAICHZ3P6YV7MOYJLAZXAHNQLMLGJ6ZRNAHBBBPRZURJOWRYNUTNXI) | Software-generated P-256 assertion, session key transfer, emergency pause and 2 rejected simulations. |
| Canary grant | [CAOSXHX3…IPDM](https://stellar.expert/explorer/testnet/contract/CAOSXHX3SOGVPYQZ4X5D75NJCYUBB4M3WNSTM5ZNVAGPYRHXCNCWIPDM) | Canary activation, then a separate denial in the next ledger. |
| Session account | [CCBNJI7O…74J4](https://stellar.expert/explorer/testnet/contract/CCBNJI7O25UBOVUVFMNJ6WVQ7PQJFFB2NIUBXFU5AKQMPWFGLBNN74J4) | Session key grant, 1.5 XLM transfer and 2 rejected simulations. |
| Delegation | [CDDMOONH…RGVS](https://stellar.expert/explorer/testnet/contract/CDDMOONHA5R22VTQUYWDT3VVQEF7BXZZEJ5DMJC4ZHOIGMAN4VIARGVS) | Delegation, parent revocation and automatic quarantine. |

**Recorded Stellar Testnet fees and instruction budgets**

Charged fees come from transaction results. Instruction counts are the declared budgets from signed envelopes, except for the delegation trial, which uses simulation estimates.

The [matched 12-bit comparison](docs/BATCH_TRIAL.md) reduced the verification budget by **73.9%**. Verification and payment are separate calls. The 12-bit payment cost 39.8488 test XLM in fees to transfer 4 test XLM on ledger 6518033. The 73.9% figure measures the instruction budget for verification alone. The 5 XLM payment below is a separate trial.

| Operation | Outcome | Measured Fee | Instruction budget | Testnet Tx |
| --- | --- | ---: | ---: | --- |
| Proof verification (12-bit, individual checks) | Valid | 39,576 stroops (`0.0040 XLM`) | 87,741,985 | [`335fa98c…`](https://stellar.expert/explorer/testnet/tx/335fa98cb990e6c8e50123263cb007ae6a3a3a4c68840d83910e6f921d2305f7) |
| Proof verification (12-bit, single MSM) | Valid | 20,127 stroops (`0.0020 XLM`) | 22,910,021 | [`354cc9db…`](https://stellar.expert/explorer/testnet/tx/354cc9db3b98118f03cacbab8d32acd6b577d87bff86776bf59903d7ba18a38c) |
| Payment (12-bit, single MSM) | 4 test XLM paid | 398,487,528 stroops (`39.8488 XLM`) | 24,001,359 | [`a23213ec…`](https://stellar.expert/explorer/testnet/tx/a23213ec89d3af81030aa834bc1b07da015b1033e84da0630b8579fae89d95a2) |
| Proof verification (16-bit, single MSM) | Valid | 25,710 stroops (`0.0026 XLM`) | 29,086,568 | [`9d918d88…`](https://stellar.expert/explorer/testnet/tx/9d918d88499f5c22927fc21c006b3c831e4ab0472b57eda04679e7dc5e043377) |
| Payment (16-bit, single MSM) | 4 test XLM paid | 1,080,161 stroops (`0.1080 XLM`) | 30,271,364 | [`3bfe443a…`](https://stellar.expert/explorer/testnet/tx/3bfe443a9e4a2c89ecfbe8a76957a0bae5998cef35cc048ddeac12dcf55d0d77) |
| `SoroFenceZKBudget::spend_with_zk_proof` (separate 12-bit trial) | `APPROVED` (5.0 XLM, hidden 10.0) | **289,723 stroops (`0.0290 XLM`)** | 88,639,911 | [`974e7b97…`](https://stellar.expert/explorer/testnet/tx/974e7b97eb922bdb523ea3ffc2fb6720daa98f8af1690e2018925a5a57bcf4c5) |
| `SoroFenceZKBudget::spend_with_zk_proof` (over-budget) | `DENIED:ZkProofInvalid` (0 XLM) | **31,392 stroops (`0.0031 XLM`)** | 10,016,064 | [`8c7c2b2a…`](https://stellar.expert/explorer/testnet/tx/8c7c2b2aabed88f899e2216d872fcbca4974b79296820adfa742cb2640d696ee) |
| `SoroFenceZKBudget::spend_with_zk_proof` (off-curve G1) | `DENIED:ZkProofInvalid` (0 traps) | **29,418 stroops (`0.0029 XLM`)** | 3,434,399 | [`dea5de52…`](https://stellar.expert/explorer/testnet/tx/dea5de52f42a4b8083467f1c43033798660bb7230f280a8eba5dfcd309e43188) |
| `spend_with_capability` (Canary hit) | `DENIED:CanaryTriggered` (0 XLM) | 602,318 stroops (`0.0602 XLM`) | 2,155,959 | [`ad91fa6c…`](https://stellar.expert/explorer/testnet/tx/ad91fa6c52af99a3874b9147c87a7687c3cde2202300926020947b8d71699e7c) |
| `spend_with_capability` (frozen real cap) | `DENIED:AgentQuarantined` | **9,953 stroops (`0.0010 XLM`)** | 1,881,225 | [`a10baa6f…`](https://stellar.expert/explorer/testnet/tx/a10baa6ffa128c886e25c1c5ad1f68e41bd68082626364409dd8543be83e31e0) |
| `SoroFenceSmartAccount::__check_auth` (`transfer`) | `AUTHORIZED` (1.5 XLM SAC) | 360,526 stroops (`0.0361 XLM`) | 1,868,432 | [`56a818a1…`](https://stellar.expert/explorer/testnet/tx/56a818a1c82e6b4a3ffb1a15d19d6a0e8f50738134cff0e63f379aaed6fca035) |
| `spend` (probe #2 auto-quarantine) | `AUTO-QUARANTINED` | **8,063 stroops (`0.0008 XLM`)** | 1,287,921 | [`41b69275…`](https://stellar.expert/explorer/testnet/tx/41b692758759fd98c8fd498011d3606b415bc9e6dbc511e51a13ee0ad2758669) |
| `spend_with_capability` (after root revoke) | `DENIED:CapabilityParentRevoked` | **8,464 stroops (`0.0008 XLM`)** | 1,553,631 | [`0372e5ba…`](https://stellar.expert/explorer/testnet/tx/0372e5bafe78844b3615a92f53411b217648367cadef01d79ef79fddc67fab98) |

---

</details>

## Purchase evidence

[Compare the calls](https://choewonwoo1817.github.io/sorofence/#comparison) · [Recover a lost reply](https://choewonwoo1817.github.io/sorofence/#purchase)

The local ID cache recognizes a retry. The grant also checks the first order. [19 Testnet records](deploy/payment-identifier.json) · [Seller-side recovery](deploy/order-delivery.json)

**Why use an order grant?** In a [published x402 incident](docs/FIELD_TRIAL.md#a-public-example-of-a-retry), a client retried after a timeout. The Base receipts show two 0.25 USDC transfers nine blocks apart. For ordinary retries, a payment ID may suffice. For a research desk that approves a specific purchase, the first order matters too.

**Does it work with another shop?** A Testnet vault [funded a disposable payer](deploy/checkout.json) after checking the order digest. The buyer rechecked Stellar’s quote, paid its public demo 0.01 test USDC and reopened the saved response. [Follow both transactions and the trust boundary](docs/FIELD_TRIAL.md#follow-the-external-payment).

**Cost per order.** For three ordinary purchases, issuing and using each permission cost **0.0466791 XLM in total** versus 0.6688126 XLM with the same controls and longer storage lifetimes. Basic payments cost 0.0077684 XLM. The [matched Testnet trial](docs/PURCHASE_COST.md) excludes setup. [Calculate the break-even rate](https://choewonwoo1817.github.io/sorofence/#field) for different approval costs.

At one public API provider's advertised Stellar address, [103 USDC transfers over 28 days](docs/ORDER_EVIDENCE.md#where-order-approval-is-worth-testing) included one repeat of a sender and amount within five minutes. The count groups transfers by address, amount and time.

The [source and receipts archive](docs/verification-records.zip) includes the cost trial inputs and the payment and registry snapshots. Run `python3 scripts/verify-records.py` to check the archive digest, inputs and receipts.

## Integration and evaluation

- [TypeScript SDK](packages/sorofence-sdk/README.md) and [Python example](docs/FRAMEWORK.md#run-the-intent-example) for constructing payment intents.
- [MCP integration](docs/MCP_INTEGRATION.md) exposes ten tools over stdio.
- [FastAPI routes](x402_demo/example_paid_app.py) and [x402 guide](docs/LIVE_DEMO.md) for payment challenges and receipts.
- [GuardLint](guardlint/README.md) checks Soroban source against 20 rules. The [composite action](action.yml) defaults to local reports and a job summary. [Review permissions and pin the action](guardlint/README.md#github-action) before use.
- [Comparative evaluation](evaluation/REPORT.md) covers ten selected attack classes and twelve benign tasks. SoroFence blocked ten and rejected none of the twelve benign cases.
- [Recorded results](redteam/README.md) cover 27 locally executed scenarios, one recorded registry trial and six separate Testnet cases.

## Verification commands and recorded results

See [test results and recorded evidence](docs/TEST_RESULTS.md) for CI coverage, skipped tests and the difference between a transaction and a payment decision. The [verification guide](AGENTS.md#3-full-test-suites) lists the full suite commands.

For the JavaScript helpers, SDK and console UI, run these commands from the repository root with Node.js 22.12+ and npm.

```bash
npm ci --ignore-scripts
npm run test:js
npm run ui:install
npm run test:ui
npm run ui:build
```

The UI tests read the committed x402 session and installed font assets. Run `ui:install` before testing or building the console.

## References & License

- [x402 HTTP Transport](https://github.com/x402-foundation/x402/blob/e24ef17d3eb960f0ee165f4abafbc546ae42debd/specs/transports-v2/http.md) · [Stellar x402 `exact` Scheme](https://github.com/x402-foundation/x402/blob/e24ef17d3eb960f0ee165f4abafbc546ae42debd/specs/schemes/exact/scheme_exact_stellar.md) · [Stellar Agentic Payments Docs](https://developers.stellar.org/docs/build/agentic-payments/x402)
- [Model Context Protocol (2025-06-18)](https://modelcontextprotocol.io/specification/2025-06-18) · [Stellar Smart Contract Security](https://skills.stellar.org/skills/stellar-smart-contracts/security.md) · [Research Basis](docs/RESEARCH_BASIS.md)
- **MIT License** — see [`LICENSE`](LICENSE).
- [Third-party notices for the bundled console](console/ui/dist/assets/third-party-notices.txt)

[Event requirements](RULES.md)
