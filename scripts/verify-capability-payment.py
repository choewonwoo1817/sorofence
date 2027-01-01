"""Verify the separate x402 market-intel purchase. Read only, no wallet required."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts.payment import main  # noqa: E402

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"Payment verification failed: {type(exc).__name__}: {exc}")
