"""Offline by default. Verify the external shop, matched payments and lost-response delivery."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts.orders import main  # noqa: E402

if __name__ == "__main__":
    main()
