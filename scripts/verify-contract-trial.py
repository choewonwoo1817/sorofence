"""Verify the browser approval and matched ZK transactions from signed Stellar Testnet XDR."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts.trial import main  # noqa: E402

if __name__ == "__main__":
    main()
