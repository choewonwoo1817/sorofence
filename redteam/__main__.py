"""CLI: python3 -m redteam [--out-dir DIR] [--check] [--markdown] [--no-write]"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .harness import RESULTS_DIR, report_markdown, run_all, write_results


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(prog="python3 -m redteam", description="SoroFence red-team harness")
    parser.add_argument("--out-dir", default=str(RESULTS_DIR), help="directory for latest.json / latest.md")
    parser.add_argument("--no-write", action="store_true", help="run only; do not write result files")
    parser.add_argument("--contracts", action="store_true", help="also require native RT-25/28 and x402 HTTP settlement")
    parser.add_argument("--markdown", action="store_true", help="print the markdown matrix instead of JSON")
    parser.add_argument("--check", action="store_true", help="exit 1 when any scenario is partial or bypassed")
    args = parser.parse_args(argv)

    report = run_all()
    if args.contracts:
        from .execution import attach

        attach(report)
    if not args.no_write:
        json_path, md_path = write_results(report, Path(args.out_dir))
        print(f"wrote {json_path} and {md_path}", file=sys.stderr)
    if args.markdown:
        print(report_markdown(report), end="")
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.check and report["summary"]["regression"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
