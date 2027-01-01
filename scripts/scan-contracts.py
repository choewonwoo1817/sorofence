"""Scan the four workspace contracts without requiring a POSIX shell."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "guardlint"))

from guardlint.cli import main  # noqa: E402

if __name__ == "__main__":
    contracts = ["orbitguard-policy", "sorofence-smart-account", "sorofence-zk-budget", "sorofence-immune-registry"]
    raise SystemExit(main(["scan", *(str(ROOT / "contracts" / name / "src") for name in contracts),
                           "--no-color", *sys.argv[1:]]))
