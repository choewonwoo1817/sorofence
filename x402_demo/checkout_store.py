"""Private Testnet state for the issuer and the external checkout runner."""
import os
from pathlib import Path


def checkout_home():
    shared = os.getenv("SOROFENCE_CHECKOUT_HOME")
    if shared is None:
        home = Path.home() / ".sorofence" / "testnet"
        home.mkdir(parents=True, mode=0o700, exist_ok=True)
    else:
        home = Path(shared)
        if not home.is_absolute() or not home.is_dir():
            raise ValueError("Shared checkout directory unavailable")
    return home
