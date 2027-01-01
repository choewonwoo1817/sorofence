#!/usr/bin/env python3
"""One-command, independent verification of SoroFence's committed evidence.

Usage:
    python3 scripts/verify-submission.py            # offline checks (no network)
    python3 scripts/verify-submission.py --live     # + re-read 137 transactions and 8 vault configs from Stellar Testnet
    python3 scripts/verify-submission.py --horizon  # + Horizon history and RPC owners
    python3 scripts/verify-submission.py --json     # machine-readable report

Exit code 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from console.verification import verify  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--live", action="store_true", help="read Testnet records via RPC and use Horizon for batches outside RPC history")
    source.add_argument("--horizon", action="store_true", help="read transactions from Testnet Horizon and owners from RPC")
    source.add_argument("--archive", action="store_true", help="check the saved Horizon snapshot offline")
    parser.add_argument("--json", action="store_true", help="print the full JSON report")
    args = parser.parse_args(argv)

    report = verify(ROOT, live=args.live, horizon=args.horizon, archived=args.archive)
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        # Redirected Windows streams can use a legacy code page. Keep the
        # result readable and preserve the verification exit status.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="backslashreplace")
        width = max(len(check["id"]) for check in report["checks"])
        for check in report["checks"]:
            status = "PASS" if check["ok"] else "FAIL"
            print(f"[{status}] {check['id']:<{width}}  {check['detail']}")
        summary = report["summary"]
        print(f"\n{summary['passed']}/{summary['total']} checks passed - {'VERIFIED' if report['ok'] else 'FAILED'}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
