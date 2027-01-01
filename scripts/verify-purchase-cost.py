"""Verify the three matched Testnet arms. Offline by default. Never signs."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts.cost import main  # noqa: E402

if __name__ == "__main__":
    main()
