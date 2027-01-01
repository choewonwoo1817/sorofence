"""Verify the order grant, relay funding, external purchase and recorded buyer digest."""
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts.checkout import main  # noqa: E402

if __name__ == "__main__":
    if not shutil.which("node") and not {"-h", "--help"}.intersection(sys.argv[1:]):
        sys.exit("Checkout verification requires Node.js 22.12+ for WebAuthn signatures.")
    main()
