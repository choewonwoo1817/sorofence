"""pytest bootstrap: make the project root and guardlint importable from console tests."""

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
for path in (ROOT, ROOT / "guardlint"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


@pytest.fixture(autouse=True)
def isolate_console_settings(monkeypatch):
    for name in tuple(os.environ):
        if name.startswith(("SOROFENCE_", "ORBITGUARD_")) and not name.endswith("_LIVE_TESTS"):
            monkeypatch.delenv(name)
