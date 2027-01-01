# SoroFence quickstart

[Choose a report on Testnet](https://choewonwoo1817.github.io/sorofence/live.html) · [Watch 60 seconds](https://choewonwoo1817.github.io/sorofence/#film) · [External checkout, retry receipts and costs](docs/FIELD_TRIAL.md)

After installing the console requirements and Node.js 22.12+, run `./verify.sh` from the repository root for the offline purchase checks. The [27 buyer desk records](docs/FIELD_TRIAL.md#buyer-desk), [13 direct session records](docs/FIELD_TRIAL.md#direct-session) and [15 browser records](docs/BATCH_TRIAL.md#spending-session) are separate from the four relay purchases and the 137 historical vault transactions.

[Recover a paid file](docs/PARCEL.md) with `python scripts/verify-parcel.py`. The offline check opens the buyer’s copy and exercises 6,914 recorded response lengths. Add `--live --base` for read-only Stellar and Base receipt checks.

[Check a buyer’s order log](docs/BUYER_CHECK.md) with `python3 -I -S scripts/order_audit.py --example` (Python 3.10+, no packages). Expect three orders to review out of four synthetic orders. After installing console requirements, run `python3 scripts/verify-buyer.py` to compare shared and independent reservations. Add `--live` to recount two Mainnet recipients and read four Testnet offers without paying.

Run `python3 scripts/verify-field.py` for the three approved seller orders, interrupted purchases and loss arithmetic. Add `--live` to check the source PDF and Testnet receipts.

After installing the console requirements and Node.js 22.12+, run `python3 scripts/verify-checkout.py`, `python3 scripts/retry-evidence.py` and `python3 scripts/order-economics.py` for offline checks. The checkout includes eight separate Rail402 weather records and a signed example approval. Retry evidence covers public Base and Stellar receipts including 32 transfers from an external experiment. Use `python3 -I -S scripts/order_audit.py --compare docs/baseline.csv docs/candidate.csv` for a synthetic refund and review-cost comparison. Add `--live` to either of the first two commands to query public receipts. For the separate [buyer report](docs/BUYER_CHECK.md#one-buyer-seven-debits), run `python3 scripts/buyer_retry.py` or add `--live` for seven receipts and block times. The browser run creates new disposable Testnet accounts only when started explicitly.

[Demo walkthrough](docs/DEMO.md) · [Test results](docs/TEST_RESULTS.md) · [Testnet records](README.md#testnet-verification-scope)

Run `python3 scripts/verify-handoff.py` for [three-worker recovery](docs/HANDOFF.md). Add `--live` to check 13 transactions, three seller transfers and fees on Horizon. Both commands are read-only.

Compare [high-dollar vendor recoveries and checkout costs](docs/NET_COST.md) with `python3 scripts/vendor_costs.py`. The dollar and Testnet scenarios use separate units.

## 1. Run the console

```bash
./scripts/run-demo.sh          # Serves FastAPI + React SPA at http://127.0.0.1:8787
```

On Windows, start the console with `python scripts/run-demo.py` and substitute `python` for `python3` below. Add `--check` for a no-port check with a temporary in-memory database. The launcher reuses a compatible Python 3.10+ environment or installs console requirements in `.venv-demo`. If created, activate it in the verification terminal using `source .venv-demo/bin/activate` on Linux/macOS or `.venv-demo\Scripts\Activate.ps1` in PowerShell. To install test dependencies manually, use `python3 -m pip install -r console/requirements.txt`.

Docker alternative:

```bash
docker build -t sorofence . && docker run --rm -p 127.0.0.1:8787:8787 sorofence
```

After building the image, run `python3 scripts/verify-container.py sorofence` to check the default port, an empty `PORT` with a custom fallback, and a hosting provider’s `PORT` override. The script starts and removes four isolated containers in sequence without publishing ports or contacting Testnet.

Run `curl --fail http://127.0.0.1:8787/api/ready` to confirm UI assets and local parity. The response includes `"status":"ready"`. The process health endpoint remains at `/api/health`.

## 2. On-chain and offline verification

[Order verification](docs/ORDER_EVIDENCE.md) covers the three-policy trial (19 transactions), recovery after a dropped HTTP response (6 transactions) and a separate external Testnet USDC payment. Run `python3 scripts/verify-orders.py` offline or add `--live`. Run `python3 scripts/market-activity.py --live --quote` to reproduce the public transfer count and compare the advertised recipient. Both checks are read-only.

Run `python3 scripts/verify-purchase-cost.py` with the console dependencies to verify [three matched vaults](docs/PURCHASE_COST.md) and recompute the fee table from 37 signed Testnet transactions. Add `--live` for Horizon. Run `python3 scripts/verify-capability-payment.py --optimized` for six separate x402 transactions with the same short TTL policy. Add `--live` for current vault state. These 43 transactions are separate from the owner inventory and the 120-day TTL payment.

Run `python3 scripts/verify-capability-payment.py` to check the [separate 1.5 XLM purchase](deploy/x402-capability-proof.json) offline. The verifier checks six signed transactions including the owner grant, agent redemption and native transfer. Add `--live` for Horizon, RPC events and vault state, or `--horizon` for live transactions with saved event metadata. The six payment transactions are separate from the 137 listed vault transactions.

Run `python3 scripts/verify-submission.py --horizon` for live Testnet records, or `python3 scripts/verify-submission.py --archive` for offline verification. Both check 137 transaction envelopes and results, 8 vault owners and the return values and ordered event commitments of 37 purchases.

For `verify-submission.py`, `--live` selects Horizon for the complete transaction set when the earliest ledger predates RPC history. The eight vault owners are read directly from RPC.

Run `python3 -m redteam --contracts --no-write --check` with Cargo to execute the co-signature replay, two-vote registry recovery and x402 capability payment locally. This command does not deploy or sign a Testnet transaction.

```bash
python3 scripts/verify-submission.py                    # 12 offline checks
python3 scripts/verify-registry-events.py --account-archive  # Offline, five account calls, Node.js 22.12+
python3 scripts/verify-records.py                            # Offline, source and receipt bundle
# Owner vault, Node.js >=22.12
npm ci --ignore-scripts --no-audit --no-fund
node scripts/verify-testnet.mjs
```

For the Node verifier, install the console requirements for historical receipt verification. Add `--horizon` to check the full owner batch through Horizon. The verifier uses this path automatically when RPC history expires. It still uses RPC for current state and parity checks.

The owner vault verifier checks ledger numbers and spend totals. With `--no-parity`, it reports PARTIAL even when the remaining checks pass.

Run `npm run verify:owner-xdr` to check both Testnet pause and resume calls against the signed envelopes from Horizon. The optional `--deploy-testnet` flag creates a separate vault and submits transactions with a temporary key.

Run `python3 scripts/verify-registry-events.py` for a read-only comparison of the two registry trials. Expect 4/4 for the two-vote trial and 5/5 for recovery. It decodes operation events including the 1 XLM transfer after clearance. This requires console dependencies and Testnet RPC retention.

Run `python3 -m console.spend_events --json` to inspect 5 approvals and 8 denials for the owner vault. The output identifies RPC events or Horizon result XDR as the verification source.

For the independent deployment trial, run `python3 -m console.spend_events --rehearsal --json`. It also has 5 approvals and 8 denials. Check the contract ID to distinguish it from the owner vault.

Use `python3 -m console.spend_events --x402 --json` for the separate x402 session. It joins the recorded HTTP outcomes and receipt timestamps to Testnet spend events by transaction hash. Expect 11 matches, 5 approvals totaling 11.5 XLM and 6 denials. The default command checks only the owner vault.

The Testnet generators create new transactions when explicitly enabled with `--deploy-testnet`. The commands above read existing transactions.

### Verify the contract build

The two `--current` flags refer to different builds. `verify-wasm.py --current` reads 26 inputs from this checkout. `verify-registry-events.py --current` checks five deployed instances from the separate [13-input session build](deploy/current-onchain-proof.json).

| Build | Inputs | Reproduction source |
|---|---:|---|
| [Release](deploy/release.json) · short ZK storage windows | 26 | Repository files |
| [Matched proof trial](deploy/build.json) · [25 transactions](docs/BATCH_TRIAL.md) | 26 | Same inputs with the [recorded budget](docs/batch-budget.rs.gz) and [account](docs/batch-account.rs.gz) sources |
| [Two-term MSM](deploy/contract-build.json) · [22 transactions](docs/CONTRACT_TRIAL.md) | 21 | [Trial archive](docs/contract-trial-source.zip) |
| [Short TTL](deploy/purchase-build.json) · matched purchase costs | 13 | [Receipt bundle](docs/verification-records.zip) |
| 120-day TTL · payment, session and WebAuthn | 13 | [Payment archive](docs/payment-source.zip) |
| Registry · two votes and recovery | 13 | [Registry archive](docs/registry-source.zip) |

```bash
python3 scripts/verify-wasm.py --current --compare-source  # 26/26 exact inputs, offline
python3 scripts/verify-wasm.py --trial --compare-source    # 21/21 two-term MSM inputs
python3 scripts/verify-contract-trial.py --batch --live     # 25 transactions, requires Node
python3 scripts/verify-wasm.py --purchase --compare-source # 13/13 cost trial inputs
python3 scripts/verify-contract-trial.py --live             # 22 Horizon records, requires Node
python3 scripts/verify-wasm.py --payment --compare-source  # 13/13 120-day TTL inputs, offline
python3 scripts/verify-wasm.py --payment --rebuild         # payment archive, 4/4 hashes
python3 scripts/verify-registry-events.py --current       # 5 recovery steps, 5 deployed hashes, 2 session transfers
python3 scripts/verify-wasm.py --current --rebuild         # clean temporary build; expect 4/4 hashes
```

The [WebAuthn test](deploy/current-webauthn-proof.json) uses the Policy and SmartAccount WASM files from the payment archive. Run `python3 scripts/verify-registry-events.py --webauthn` to re-read 12 transaction statuses/ledgers, five account invocations and signer variants, the 1.5 XLM transfer, and both deployed hashes. Software generated the WebAuthn assertions. Both rejected requests ran in simulation.

Use the contract IDs listed in each report. All verification commands above are read-only.

### Rebuild the registry trial contracts

Run `python3 scripts/verify-wasm.py --compare-source` with Python 3.10+ to compare the 13 archived paths byte for byte with this checkout. The command works offline without Git or Rust. It reports differences as `CHANGED` and exits 0 when the comparison completes. A missing input or invalid snapshot returns 2. New paths outside the snapshot are excluded.

The [registry trial snapshot](docs/registry-source.zip) contains the Cargo workspace for the two-vote and recovery trials. With Python 3.10+, Rustup and Stellar CLI 30.1.0 on Linux or WSL, run from the repository root:

```bash
rustup toolchain install 1.101.0 --profile minimal --target wasm32v1-none
python3 scripts/verify-wasm.py --rebuild
```

The verifier checks the archive digest, builds the 13 inputs in a temporary directory and compares all four WASM files by size and SHA-256. Expect `4/4`. Use `python3 scripts/verify-wasm.py --dir PATH_TO_WASMS` to check existing artifacts.

## 3. Full Test Suites

For a Bash run that signals missing offline stages to automation, follow the [dependency setup](SUBMISSION_CHECKLIST.md#2-independent-verification-commands) and use `./scripts/test-all.sh --require-all`. The runner exits 1 on failure or 2 when only skipped offline stages prevent a complete run. This does not force optional live tests or individual skipped cases to run.

```bash
# Current contracts require Rust >=1.91.0 (soroban-sdk 30.1.0) and the wasm32v1-none target.
# Rust contracts (4 Soroban contracts, including BN254, WebAuthn P-256, Immune Registry, 2,000-step fuzzer)
cargo test --locked --workspace
stellar contract build

# GuardLint (20 AST/semantic rules OG001–OG020; all 4 SoroFence contracts must score Grade A / 0 findings)
(cd guardlint && python3 -m guardlint scan ../contracts/orbitguard-policy/src ../contracts/sorofence-smart-account/src/lib.rs ../contracts/sorofence-zk-budget/src/lib.rs ../contracts/sorofence-immune-registry/src/lib.rs --fail-on low --no-color)

# Python suites (Core, BN254 ZK, GuardLint, Console, x402, MCP 10 tools, 27 local checks + 1 record check, A/B/C Eval)
python3 -m pytest -q tests/python redteam/tests orbitguard_mcp/tests
(cd guardlint && python3 -m pytest -q)
(cd console && python3 -m pytest -q)

# JS helpers + @sorofence/sdk TypeScript/JS SDK
npm ci --ignore-scripts --no-audit --no-fund
node --test tests/js/*.test.mjs packages/sorofence-sdk/test/*.test.mjs
(cd packages/sorofence-sdk && npm ci --ignore-scripts && npm run typecheck)
python3 scripts/verify-sdk.py  # install tarball in a temporary project and compare Python receipts

# Console React/TypeScript build
(cd console/ui && npm ci --ignore-scripts && npm test && npm run build)
```

## 4. Environment Variables (All Optional — Zero Secrets Required)

- `SOROFENCE_RPC_URL` — overrides the MCP server’s Testnet RPC endpoint. The console uses `https://soroban-testnet.stellar.org` independently. Setting this variable does not put the console offline.
- `SOROFENCE_DB_PATH` — optional SQLite WAL path for persistent x402 replay registry & escalation queue
- `SOROFENCE_API_TOKEN` — optional shared bearer/`X-API-Token` protecting write requests under `/api/` and forced refreshes via `GET /api/live/*?refresh=1`
- `SOROFENCE_EXTRA_RPC_URLS` — optional comma-separated secondary Soroban RPC endpoints for x402 settlement cross-checks

## 5. Key Deployed Stellar Testnet Contracts (Protocol 30)

- **Owner vault (`OrbitGuardPolicy`, `deploy/testnet-evidence.json`):** see `contract_id` in `deploy/testnet-evidence.json`
- **Shared merchant registry (`SoroFenceImmuneRegistry`):** `CDSRYQ2FWO6UB74E5E2VMNP63DAP472T7AKAM62TVNNFOYD3VT7KKGZK` ([receipts](deploy/registry-immune-onchain-proof.json))
- **Two-vote threshold:** [receipts](deploy/registry-quorum-onchain-proof.json)
- **Private budget (`SoroFenceZKBudget`):** `CAABG4WBOM3A6EHOLWWDPOXX33IV4JKQWP6JVSCPAYIOQ65F6AL2HXI4` ([receipts](deploy/private-budget-onchain-proof.json))
- **Merchant allowlist and co-signatures (`OrbitGuardPolicy`):** `CBKOS7NL7KKKOFIISJDCRQRYWOB72YE5JNCTPE7JEL7WUS5MOUJ2PXQY` ([receipts](deploy/passkey-onchain-proof.json))
- **Passkey account (`SoroFenceSmartAccount`):** `CCIAICHZ3P6YV7MOYJLAZXAHNQLMLGJ6ZRNAHBBBPRZURJOWRYNUTNXI` ([receipts](deploy/passkey-onchain-proof.json))
