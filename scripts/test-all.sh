#!/usr/bin/env bash
# Run the SoroFence test suites and scan all four contracts with GuardLint.
# Usage: ./scripts/test-all.sh [--require-all]
# Set ORBITGUARD_LIVE_TESTS=1 to also run the real Stellar testnet RPC check.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

REQUIRE_ALL=0
if [[ $# == 1 && "$1" == "--require-all" ]]; then
  REQUIRE_ALL=1
elif [[ $# != 0 ]]; then
  echo "Usage: $0 [--require-all]" >&2
  exit 64
fi

FAIL=0
SKIPPED=0
step() {
  local name="$1"; shift
  echo ""
  echo "=== ${name} ==="
  if "$@"; then
    echo "PASS: ${name}"
  else
    echo "FAIL: ${name}"
    FAIL=1
  fi
}

# 1. GuardLint unit tests
step "guardlint tests (pytest)" bash -c 'cd guardlint && python3 -m pytest -q'

# 1a. SoroFence core framework tests (intent commitment + capability state machine)
step "framework core tests (pytest)" python3 -m pytest -q tests/python

# 1b. Python lint (ruff) when available
if python3 -m ruff --version >/dev/null 2>&1; then
  step "python lint (ruff)" python3 -m ruff check .
else
  echo ""
  SKIPPED=$((SKIPPED + 1))
  echo "SKIP: python lint — ruff is not installed (pip install ruff)"
fi

# 2. GuardLint must report all 4 SoroFence contracts as clean (0 findings at/above low)
step "guardlint scan: all 4 SoroFence contracts are clean" bash -c 'cd guardlint && python3 -m guardlint scan ../contracts/orbitguard-policy/src ../contracts/sorofence-smart-account/src/lib.rs ../contracts/sorofence-zk-budget/src/lib.rs ../contracts/sorofence-immune-registry/src/lib.rs --fail-on low --no-color'

# 3. GuardLint must flag the vulnerable fixture (exit 1 at --fail-on high)
echo ""
echo "=== guardlint scan: vulnerable fixture is flagged (expected exit 1) ==="
if (cd guardlint && python3 -m guardlint scan tests/fixtures/vulnerable_vault/src/lib.rs --fail-on high --no-color >/dev/null); then
  echo "FAIL: vulnerable fixture was not flagged"; FAIL=1
elif [ "$?" -eq 1 ]; then
  echo "PASS: vulnerable fixture flagged"
else
  echo "FAIL: fixture check could not run"; FAIL=1
fi

# 4. Console + preflight + x402 + live-RPC (fake) + owner-control tests
step "console tests (pytest)" env ORBITGUARD_LIVE_TESTS=0 bash -c 'cd console && python3 -m pytest -q'

# 4a. SoroFence MCP server tests (units + real stdio JSON-RPC round trip)
step "orbitguard_mcp tests (pytest)" python3 -m pytest -q orbitguard_mcp/tests

# 4a2. Red-team harness tests + regression check (deterministic fixtures, no network)
step "redteam tests (pytest)" python3 -m pytest -q redteam/tests
step "redteam harness (--check: no bypassed scenario)" python3 -m redteam --no-write --check

# 4a3. Independent offline verification of the committed evidence files
step "evidence verification (offline)" python3 scripts/verify-submission.py
step "archived Stellar receipts" python3 scripts/verify-submission.py --archive
step "signed capability payment" python3 scripts/verify-capability-payment.py
step "optimized HTTP payment" python3 scripts/verify-capability-payment.py --optimized
step "matched purchase costs" python3 scripts/verify-purchase-cost.py
step "shop, payment ID and recovery" python3 scripts/verify-orders.py
step "public losses and seller comparison" python3 scripts/verify-field.py
step "reconcile sample orders" python3 -I -S scripts/order_audit.py --example
step "compare sample orders" python3 -I -S scripts/order_audit.py --compare docs/baseline.csv docs/candidate.csv
step "buyer evidence and reservations" python3 scripts/verify-buyer.py
if command -v node >/dev/null 2>&1; then
  step "browser and external checkout" python3 scripts/verify-checkout.py
  step "account receipts" python3 scripts/verify-registry-events.py --account-archive
  step "passkey and private budget trial" python3 scripts/verify-contract-trial.py
  step "batched 12/16-bit budget payments" python3 scripts/verify-contract-trial.py --batch
else
  echo "SKIP: checkout, account and both passkey trials require Node.js"
  SKIPPED=$((SKIPPED + 4))
fi
step "two-term MSM build inputs" python3 scripts/verify-wasm.py --trial --compare-source
step "cost trial build inputs" python3 scripts/verify-wasm.py --purchase --compare-source
step "source and receipt bundle" python3 scripts/verify-records.py
step "independent retry receipts" python3 scripts/retry-evidence.py
step "reported buyer retry" python3 scripts/buyer_retry.py
step "vendor recoveries and net checkout cost" python3 scripts/vendor_costs.py
step "signed order recovery and network fees" python3 scripts/verify-handoff.py
step "matched fees and break-even" python3 scripts/order-economics.py
step "control build inputs" python3 scripts/verify-wasm.py --payment --compare-source
step "contract source digests" python3 scripts/verify-wasm.py --current --compare-source
step "dependency locks" python3 scripts/check-locks.py

# 4b. Optional real testnet RPC check
if [ "${ORBITGUARD_LIVE_TESTS:-0}" = "1" ]; then
  step "live testnet RPC test" bash -c 'cd console && ORBITGUARD_LIVE_TESTS=1 python3 -m pytest -q tests/test_live_rpc.py -k test_live_testnet'
else
  echo ""
  echo "SKIP: live testnet RPC test — set ORBITGUARD_LIVE_TESTS=1 to run against soroban-testnet.stellar.org"
fi

# 5. JS helper + @sorofence/sdk tests (needs `npm ci` once for helpers)
if command -v node >/dev/null 2>&1 && [ -d node_modules/@stellar/stellar-sdk ]; then
  step "js + sdk tests (node --test)" node --test tests/js/*.test.mjs packages/sorofence-sdk/test/*.test.mjs
elif command -v node >/dev/null 2>&1; then
  SKIPPED=$((SKIPPED + 1))
  echo "SKIP: JS helpers — run npm ci in the repository root"
  step "sdk tests (node --test)" node --test packages/sorofence-sdk/test/*.test.mjs
else
  echo ""
  SKIPPED=$((SKIPPED + 1))
  echo "SKIP: js tests — install Node.js and run \`npm ci\` first"
fi

# Run the strict SDK consumer test with its own lockfile and compiler.
if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 && [ -x packages/sorofence-sdk/node_modules/.bin/tsc ]; then
  step "sdk consumer (strict TypeScript)" npm --prefix packages/sorofence-sdk run typecheck
else
  SKIPPED=$((SKIPPED + 1))
  echo "SKIP: SDK typecheck — run npm ci --prefix packages/sorofence-sdk"
fi

# The display tests import TypeScript directly with Node >=22.12, without Vite.
if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 && [ -d console/ui/node_modules ]; then
  step "console UI formatting and translations" npm run test:ui
else
  SKIPPED=$((SKIPPED + 1))
  echo "SKIP: console UI tests — install Node.js >=22.12 and run npm run ui:install"
fi

# 5b. React console UI type-check + production build (needs `cd console/ui && npm ci` once)
if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 && [ -x console/ui/node_modules/.bin/vite ] && [ -x console/ui/node_modules/.bin/tsc ]; then
  step "console UI typecheck + build (npm run build)" bash -c 'cd console/ui && npm run build'
else
  echo ""
  SKIPPED=$((SKIPPED + 1))
  echo "SKIP: console UI build — run \`cd console/ui && npm ci\` first"
fi

# 6. Rust contract tests. Linking the soroban-sdk testutils host needs ~4 GB RAM;
#    on a memory-capped machine rustc aborts with an OOM, so skip with an explicit
#    reason when the process data limit is below 4 GB (GitHub Actions' `contract`
#    job runs `cargo test --locked --workspace` on ubuntu-latest).
if command -v cargo >/dev/null 2>&1; then
  DATA_LIMIT_KB="$(ulimit -d 2>/dev/null || echo unlimited)"
  if [ "${DATA_LIMIT_KB}" != "unlimited" ] && [ "${DATA_LIMIT_KB}" -lt 4194304 ] 2>/dev/null; then
    echo ""
    SKIPPED=$((SKIPPED + 1))
    echo "SKIP: contract tests (cargo test) — process data limit is ${DATA_LIMIT_KB} KB (< 4 GB needed by soroban-sdk testutils)"
    echo "      CI contract job runs: cargo test --locked --workspace + stellar contract build"
  else
    step "contract tests (cargo test)" cargo test --locked --workspace --quiet
  fi
else
  echo ""
  SKIPPED=$((SKIPPED + 1))
  echo "SKIP: contract tests — cargo not installed"
fi

echo ""
if [ "${FAIL}" -eq 0 ] && [ "$SKIPPED" -gt 0 ]; then
  echo "PARTIAL: $SKIPPED offline checks skipped"
  if [ "$REQUIRE_ALL" -eq 1 ]; then
    exit 2
  fi
elif [ "${FAIL}" -eq 0 ]; then
  echo "ALL OFFLINE SUITES PASSED"
else
  echo "SOME SUITES FAILED"
fi
exit "${FAIL}"
