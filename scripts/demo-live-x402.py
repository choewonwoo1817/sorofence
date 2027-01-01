#!/usr/bin/env python3
"""Run a SoroFence x402 purchase on Stellar Testnet.

    npm run x402:live -- --help
    npm run x402:live -- --write-doc .data/live-x402.md

Runs the complete paid-request lifecycle against real Stellar Testnet state
with ephemeral in-memory keys (Friendbot testnet XLM only, discarded on return):

    HTTP 402 PAYMENT-REQUIRED -> on-chain preview_spend -> signed spend() tx
    on Stellar Testnet -> PAYMENT-SIGNATURE -> HTTP 200 OK verified receipt
    -> replay same proof -> 402 nonce_already_used
    -> fresh nonce + same tx -> 402 tx_already_redeemed

No private key is logged, written to disk or returned. Exit code 0 when every
step passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from x402_demo.live_testnet import (  # noqa: E402
    DEFAULT_WASM,
    LiveDemoError,
    find_secret_like,
    render_markdown,
    run_live_testnet_demo,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--resource", default="market-intel", help="x402 catalog resource id (default: market-intel)")
    parser.add_argument("--capability", action="store_true", help="register and spend a nonce-bound Testnet capability")
    parser.add_argument("--wasm", default=str(DEFAULT_WASM), help="compiled orbitguard_policy.wasm path")
    parser.add_argument("--write-doc", default=None, metavar="PATH", help="create a new Markdown report (e.g. .data/live-x402.md)")
    parser.add_argument("--json-out", default=None, metavar="PATH", help="create a new JSON report at this path")
    parser.add_argument("--recover-delivery", action="store_true", help="drop and retrieve the paid response")
    args = parser.parse_args(argv)

    # Check requested files before the first network operation.
    doc_path = ROOT / args.write_doc if args.write_doc is not None else None
    out_path = ROOT / args.json_out if args.json_out is not None else None
    try:
        files = [Path(args.wasm).resolve()]
        for path in (doc_path, out_path):
            if path is None:
                continue
            resolved = path.resolve()
            if resolved.exists() or path.is_symlink():
                parser.error("Choose a new output path. Existing files are never replaced.")
            if any(parent.exists() and not parent.is_dir() for parent in resolved.parents):
                parser.error(f"Output parent must be a directory: {path}")
            for other in files:
                if resolved == other:
                    parser.error("WASM, Markdown and JSON must use distinct files")
                if other in resolved.parents or resolved in other.parents:
                    parser.error("A file cannot also be an output directory")
            files.append(resolved)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.error(f"Invalid output path: {exc}")

    collected: list[str] = []

    def log(line: str) -> None:
        collected.append(line)
        print(line, flush=True)

    try:
        result = run_live_testnet_demo(args.resource, wasm_path=args.wasm, log=log, capability=args.capability,
                                        recover_delivery=args.recover_delivery)
    except LiveDemoError as exc:
        print(f"ERROR [{exc.code}] {exc.detail}", file=sys.stderr)
        return 1

    print("")
    print("=== summary ===")
    print(f"contract        {result['contract_id']}")
    print(f"resource        {result['resource']['id']} · {result['resource']['amount_xlm']} XLM")
    print(f"settlement tx   {result['settlement_tx']['hash']} (ledger {result['settlement_tx']['ledger']})")
    for row in result["http"]:
        print(f"HTTP {row['status']}  {row['step']}  {row.get('code') or ''}")
    print(f"elapsed         {result['elapsed_ms']} ms")
    print(f"secret scan     {result['secret_scan']['hits']} hit(s)")

    output_blob = json.dumps(result, ensure_ascii=False) + "\n" + "\n".join(collected)
    hits = find_secret_like(output_blob)
    if hits:  # pragma: no cover - defensive
        print(f"ERROR [secret_leak] output contains secret-like patterns: {', '.join(hits)}", file=sys.stderr)
        return 1

    try:
        if doc_path is not None:
            doc_path.parent.mkdir(parents=True, exist_ok=True)
            with doc_path.open("x", encoding="utf-8") as stream:
                stream.write(render_markdown(result))
            print(f"wrote {doc_path}")
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("x", encoding="utf-8") as stream:
                json.dump(result, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
            print(f"wrote {out_path}")
    except OSError as exc:
        print(f"ERROR [output] Demo finished but could not save all results: {exc}", file=sys.stderr)
        return 1

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
