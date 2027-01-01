#!/usr/bin/env sh
# Offline purchase evidence. Use an environment with the console requirements and Node.js.
set -eu
cd "$(dirname "$0")"
python=python3
if ! "$python" -c "import stellar_sdk" 2>/dev/null; then
  python=python
fi
"$python" -c "import stellar_sdk" || { echo "Install console/requirements.txt first." >&2; exit 1; }
command -v node >/dev/null || { echo "Node.js 22.12+ is required." >&2; exit 1; }
"$python" trials/agent-pair/verify.py
"$python" trials/agent-pair/market.py
"$python" scripts/verify-wasm.py --current --compare-source
"$python" scripts/verify-checkout.py
"$python" scripts/merchant-desk.py
"$python" scripts/verify-translation.py
"$python" scripts/verify-public-report.py
"$python" scripts/verify-parcel.py
"$python" scripts/verify-contract-trial.py --batch
"$python" scripts/verify-orders.py
"$python" scripts/verify-field.py
"$python" scripts/retry-evidence.py
"$python" scripts/buyer_retry.py
"$python" scripts/vendor_costs.py
"$python" scripts/verify-handoff.py
"$python" -I -S scripts/order_audit.py --example
"$python" -I -S scripts/order_audit.py --compare docs/baseline.csv docs/candidate.csv
"$python" scripts/verify-buyer.py
