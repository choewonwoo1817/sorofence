# SoroFence verification and deployment guide

[Start the console](README.md#start-without-a-wallet) · [Follow the demo](docs/DEMO.md) · [Recorded results](docs/TEST_RESULTS.md) · [Stellar Hacks project overview](RULES.md)

After installing the console requirements and Node.js 22.12+, run `./verify.sh` from the repository root for the offline purchase checks. The [27 buyer desk records](docs/FIELD_TRIAL.md#buyer-desk), [13 direct session records](docs/FIELD_TRIAL.md#direct-session) and [15 browser records](docs/BATCH_TRIAL.md#spending-session) are separate from the four relay purchases and the 137 historical vault transactions.

Run `python scripts/verify-handoff.py` to check 13 shutdown-trial transactions and the [four records for two separately signed calls](docs/HANDOFF.md#recover-from-the-grant). Add `--live` to compare them with Horizon. The [browser lookup](https://choewonwoo1817.github.io/sorofence/#race) finds the calls from the grant.

[Recover a paid file](docs/PARCEL.md) with `python scripts/verify-parcel.py`. The offline check opens the buyer’s copy and exercises 6,914 recorded response lengths. Add `--live --base` for read-only Stellar and Base receipt checks.

[Check a buyer’s order log](docs/BUYER_CHECK.md) with `python3 -I -S scripts/order_audit.py --example` (Python 3.10+, no packages). Expect three orders to review out of four synthetic orders. After installing console requirements, run `python3 scripts/verify-buyer.py` to compare shared and independent reservations. Add `--live` to recount two Mainnet recipients and read four Testnet offers without paying.

Use the checks below to inspect the submitted vault without signing. Section 4 covers optional new deployments.

## 1. Evidence Separation & Secret Hygiene

- The [owner vault](deploy/testnet-evidence.json) and the [independent vault](deploy/rehearsal-evidence.json) have distinct contract addresses. Section 2 verifies both.
  - The submitted owner vault is `DEPLOYED` at `CAY3NGCDVHNE5CS76ZJ5WW5AHGRTD6LN27J36QYKLMG6MJOFELQBYPP7`. Its 22 transactions include 13 payment decisions.
- The [transaction inventory](README.md#testnet-verification-scope) separates the owner vault from temporary Testnet deployments. The [two-vote](deploy/registry-quorum-onchain-proof.json) and [recovery](deploy/registry-immune-onchain-proof.json) trials use different registries.
- [Contract builds and receipts](#7-contract-builds-and-receipts) link source hashes to Testnet transactions.
- Keep wallet files outside the checkout. The offline evidence check covers selected patterns and files only.

## 2. Independent Verification Commands

The live check covers 137 transactions across 11 deployment files and reads eight vault owners. The inventory includes four owner-XDR transactions and 11 red-team transactions, including one expected failure. A successful transaction can still record a denied purchase. Use `--horizon` or `--archive` to check the 37 purchase decisions separately.

Rebuild the [registry trial contracts](AGENTS.md#rebuild-the-registry-trial-contracts) or [check the repository build](AGENTS.md#verify-the-contract-build).

```bash
# In a Python 3.10+ virtual environment, install the Python dependencies first.
python3 -m pip install -r console/requirements.txt -r console/build-tools.txt

# 1. Compare owners for 8 vaults and check the status and ledger of 137 transactions.
python3 scripts/verify-submission.py --horizon       # Live Horizon envelopes and results, RPC owners
python3 scripts/verify-submission.py --archive       # Offline saved XDR and owner observations
# Offline source, account, cost and order checks
python3 scripts/verify-records.py
python3 scripts/verify-registry-events.py --account-archive
python3 scripts/verify-purchase-cost.py
python3 trials/agent-pair/verify.py
python3 trials/agent-pair/market.py
python3 scripts/verify-orders.py
python3 scripts/verify-checkout.py
python3 scripts/merchant-desk.py
python3 scripts/verify-translation.py
python3 scripts/verify-public-report.py
python3 scripts/verify-parcel.py
python3 scripts/verify-field.py
python3 -I -S scripts/order_audit.py --example
python3 -I -S scripts/order_audit.py --compare docs/baseline.csv docs/candidate.csv
python3 scripts/verify-buyer.py
python3 scripts/verify-contract-trial.py
python3 scripts/verify-contract-trial.py --batch
python3 scripts/verify-wasm.py --trial --compare-source
python3 scripts/verify-wasm.py --current --compare-source
python3 scripts/verify-wasm.py --purchase --compare-source
python3 scripts/retry-evidence.py
python3 scripts/buyer_retry.py
python3 scripts/vendor_costs.py
python3 scripts/verify-handoff.py
python3 scripts/order-economics.py

python3 scripts/verify-capability-payment.py         # 120-day TTL, 6 transactions
python3 scripts/verify-capability-payment.py --optimized # Short TTL, 6 separate transactions
python3 scripts/verify-capability-payment.py --live  # Horizon, RPC events, consumed grant and vault balance
python3 -m redteam --contracts --no-write --check    # Native contract execution and HTTP settlement, requires Cargo
python3 scripts/verify-submission.py --live          # Stellar RPC with Horizon history for older ledgers

# Also compare 13 decisions against getEvents, including denial reasons.
python3 -m console.spend_events
# Independently verify the 13 rehearsal decisions.
python3 -m console.spend_events --rehearsal
# The separate x402 session contains 11 events and 11.5 XLM in approved payments.
python3 -m console.spend_events --x402

# 2. Verify owner vault directly over Soroban RPC
# From the repository root with Node.js >=22.12
npm ci --ignore-scripts --no-audit --no-fund
node scripts/verify-testnet.mjs                      # Expected: 24/24 checks passed — VERIFIED
node scripts/verify-testnet.mjs --horizon            # Same calls using Horizon history
python3 scripts/verify-orders.py --live              # Seller receipts and transfer events
python3 scripts/verify-checkout.py --live            # Browser, vault, external payments and 8 weather records

# 3. Run GuardLint (20 rules OG001–OG020) on all 4 production contracts
(cd guardlint && python3 -m guardlint scan ../contracts/orbitguard-policy/src ../contracts/sorofence-smart-account/src/lib.rs ../contracts/sorofence-zk-budget/src/lib.rs ../contracts/sorofence-immune-registry/src/lib.rs --fail-on low --no-color)

# 4. Use Bash and Rust with cargo. Keep the root npm dependencies from step 2.
# The suite includes npm run test:js and the display tests from npm run test:ui.
npm ci --prefix packages/sorofence-sdk --ignore-scripts
npm ci --ignore-scripts --prefix console/ui
./scripts/test-all.sh --require-all  # 1 for failure, 2 for skipped offline stages
```

## 3. Running or Hosting the Live Console

### Local One-Command Start

```bash
# Windows users can run python scripts/run-demo.py
./scripts/run-demo.sh          # → http://127.0.0.1:8787
```

### Docker

```bash
docker build -t sorofence .
docker run --rm -p 127.0.0.1:8787:8787 sorofence    # → http://127.0.0.1:8787 (/api/ready returns HTTP 200)
```

### Render Free-Tier Blueprint (`render.yaml`)

1. Open <https://dashboard.render.com> → **New +** → **Blueprint** → select `choewonwoo1817/sorofence` → **Apply**.
2. No secrets or environment variables are required (the console holds zero private keys and reads public Stellar Testnet RPC).
3. Verify `GET https://<service>.onrender.com/api/ready` returns HTTP 200 with `"status":"ready"`.

## 4. Regenerating Visuals & On-Chain Proofs

- **Verify the submitted owner vault** with `node scripts/verify-testnet.mjs`. No wallet or deployment is required.
- For a **separate Testnet deployment**, build the policy WASM and run `node scripts/deploy-testnet.mjs --help` to see the three modes. Only `--deploy-testnet` plus one mode starts a run. Use `--rehearsal` for temporary in-memory accounts. Owner runs require `--keys-file` with an existing Testnet wallet file outside the repository or `--from-env` with all eight roles. Keep wallet material private. Each run funds accounts, deploys a contract and submits transactions. Reports default to a new folder under `output/`. Pass the printed report path to `node scripts/verify-testnet.mjs --evidence <path>` to verify that run.
- `python3 scripts/verify-submission.py --archive` checks 137 recorded transactions and 37 payment decisions offline. Use `--horizon` for live Testnet records.
- For the submitted x402 purchases, run `python3 -m console.spend_events --x402` without signing. To create a **new** 11-scenario Testnet session, build the policy WASM, install the console and root Node dependencies, then run `npm run x402:session -- --deploy-testnet`. This funds temporary accounts, deploys a vault and submits transactions. The local merchant uses port 8799 and an in-memory database. The report goes to `output/testnet-<run>/x402-session-evidence.json`. The submitted session stays unchanged.
- The six `scripts/verify-*-onchain.mjs` generators deploy fresh contracts and submit transactions with temporary Testnet accounts. They require `--deploy-testnet` and save each run under `output/testnet-*/`, keeping the submitted receipts intact. For example, after building the contracts, run `node scripts/verify-passkey-onchain.mjs --deploy-testnet`. The capability generator accepts an optional WASM path after the flag.
- [Watch the one-minute order demo](https://choewonwoo1817.github.io/sorofence/#film). The [52-second console and registry tour](docs/assets/sorofence.mp4) covers a separate set of receipts and local SDK calculations.
- To rebuild the console and registry tour, use a separate Python environment and an existing Chrome installation. Run `python3 -m pip install -r console/video-tools.txt`, then `python3 scripts/build-judge-video.py --chrome --out preview.mp4`. The capture uses local data. Browser and font versions can change the rendered pixels. Watching the submitted video requires none of these packages.

## 5. Reviewing dependency updates

CI runs `python3 -I scripts/check-locks.py` on Python 3.11+ before installing project dependencies. On Python 3.10, first install `console/requirements.txt` in a virtual environment for the pinned `tomli` parser. It checks Python wheel options and digest formats, npm manifest versions and registry URLs, and Cargo workspace membership and registry checksum formats in both the checkout and the registry source archive. Package managers check downloaded bytes during installation. Review the publisher and release separately when accepting new hashes.

After installing UI dependencies, run `npm test` in `console/ui`. The asset tests compare the shipped license notices with the installed packages and match each font subset to its family, Unicode range and file contents. This includes fonts embedded in the stylesheet. CI also rebuilds the UI and compares all files with the submitted bundle.

The demo installer reads `console/requirements.txt`, which includes the runtime lock and test dependencies. Docker installs only `console/runtime.txt`. The build jobs also use `console/build-tools.txt`. These files and the optional video lock require exact versions, wheel distributions and SHA-256 hashes. Existing compatible Python environments are reused. For an isolated reproduction, use a fresh virtual environment.

To update the Python locks deliberately, use a trusted installation of uv (generated with 0.11.7). From the repository root in Bash, write candidate files outside the checkout first.

```bash
out=$(mktemp -d)
lock() {
  uv pip compile "$1" --python-version 3.10 --universal --generate-hashes --only-binary :all: --no-header --no-annotate
}
lock pyproject.toml > "$out/runtime.txt"
printf '%s\n' 'pytest>=8' 'pyyaml>=6.0' 'tomli>=2; python_version < "3.11"' | lock - > "$out/requirements.txt"
printf '%s\n' 'setuptools>=77' 'wheel' 'tree-sitter>=0.25' 'tree-sitter-rust>=0.24' 'ruff>=0.6' | lock - > "$out/build-tools.txt"
```

For the optional video tools, use the same uv options with `--no-emit-package typing-extensions` because the runtime lock already provides it. Compile `playwright`, `imageio-ffmpeg`, `greenlet` and `pyee` with the versions under review. For all four lockfiles, keep only SHA-256 hashes for non-yanked wheels from the corresponding PyPI release metadata. Check the new lock in a separate environment and render a preview.

Review new versions, package origins and hashes. Replace only the package records in the corresponding files. Preserve the option lines and the runtime include. Test all three together in a clean environment using section 2. Build release wheels from a fresh checkout or extracted source ZIP using `python3 -m pip wheel --no-build-isolation --no-deps .` after installing the locked tools. An existing `build/lib` can retain obsolete UI bundles across rebuilds. CI compares the installed wheel’s entire `console/ui/dist` directory with the source build, including extra files.

For npm, pin direct versions in each manifest, review each lockfile change and use `npm ci --ignore-scripts` before the explicit build. Verify each action commit in the original publisher repository and the image index digest in the official Docker registry before updating pins. Checkouts do not retain Git credentials. Only the main-branch report publication job requests permission to upload security events.

The root manifest overrides Stellar SDK's Axios dependency to `1.22.0` for [GHSA-6746-99mh-37fc](https://github.com/advisories/GHSA-6746-99mh-37fc) and [GHSA-26pv-57r2-4g6r](https://github.com/advisories/GHSA-26pv-57r2-4g6r). The UI manifest overrides Varial SDK's semver dependency to `7.8.6` for [GHSA-rfgr-cjwv-66j6](https://github.com/advisories/GHSA-rfgr-cjwv-66j6). Both upstream releases pin older versions. Reconsider these scoped overrides when upgrading the parent SDKs, and rerun the SDK and UI checks. Run `npm audit` in the root, `console/ui` and `packages/sorofence-sdk` for current advisory results.

The native test host uses [curve25519-dalek 4.1.4](https://docs.rs/crate/curve25519-dalek/4.1.4). The lock check verifies the selected crate checksums.

The dependency inventory includes `crypto-bigint 0.5.5` ([RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)) and the unmaintained `chrono 0.4.46` and `paste 1.0.15` crates ([chrono](https://rustsec.org/advisories/RUSTSEC-2026-0543.html), [paste](https://rustsec.org/advisories/RUSTSEC-2024-0436.html)). Soroban SDK 30.1.0 / native host 30.0.1 still require the older compatible elliptic-curve and interpreter dependencies. There is no compatible crypto-bigint 0.5 backport or parent update at verification time; forcing the fixed major release would require an upstream migration. `chrono` is lockfile-only and not selected even by `cargo tree --locked --target all -i chrono`. None of these four named crates appear in the WASM normal/build dependency graph. This is not a clean Cargo audit. Native test keys remain disposable. Preserve the registry build archive and review compatible upstream updates when published.

## 6. Smart-account authorization diagnostics

The recorded Org C simulation returned `Auth, InvalidAction`. The local integration test checks the exact contract response at the two-vote threshold.

Run the current smart-account/registry integration regression without signing or RPC:

```bash
cargo test --locked -p sorofence-smart-account session_authorization_tracks_registry_quorum_and_clearance
```

One vote permits the session payment. The second triggers `ImmuneBlocked`. Clearing the report allows the next payment.

## 7. Contract builds and receipts

Use the [build inventory](AGENTS.md#verify-the-contract-build) to select the inputs for each receipt set. These checks run offline with the console dependencies and Node.js 22.12+.

| Build | Reproduction check |
| --- | --- |
| [Release](deploy/release.json) | `python3 scripts/verify-wasm.py --current --compare-source` checks 26 repository inputs. `python3 scripts/verify-checkout.py` checks the buyer desk and direct session using this build. |
| [Matched proof trial](deploy/build.json) | `python3 scripts/verify-contract-trial.py --batch` checks 25 transactions and reconstructs 26 input hashes using the archived [budget](docs/batch-budget.rs.gz) and [account](docs/batch-account.rs.gz) sources. |
| [Two-term MSM trial](deploy/contract-build.json) | `python3 scripts/verify-wasm.py --trial --compare-source` checks 21 [archived inputs](docs/contract-trial-source.zip). `python3 scripts/verify-contract-trial.py` checks 22 transactions. |

[Registry decisions](deploy/current-onchain-proof.json) bind 13 source and build inputs to four WASM hashes. The exact inputs are in the [payment archive](docs/payment-source.zip). For the separate [cost comparison](docs/PURCHASE_COST.md), verify the short TTL and 120-day TTL builds, respectively, with `python3 scripts/verify-wasm.py --purchase --compare-source` and `python3 scripts/verify-wasm.py --payment --compare-source`. Run `python3 scripts/verify-registry-events.py --current` to check the five contract instances and seven transactions.

[WebAuthn](deploy/current-webauthn-proof.json) records 12 transactions and software-generated P-256 assertions. Run `python3 scripts/verify-registry-events.py --webauthn` to check contract calls, signer types and ledger numbers.

[API purchase](deploy/x402-capability-proof.json) links the HTTP challenge to the owner grant and agent payment. Run `python3 scripts/verify-capability-payment.py --live` to verify the six transactions and the remaining 18.5 XLM.
