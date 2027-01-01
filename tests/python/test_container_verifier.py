"""Container checks fail clearly and always clean up isolated containers."""

import json
import runpy
from pathlib import Path

import pytest


@pytest.mark.parametrize("health", [None, {}, {"Status": "healthy"}])
def test_missing_healthcheck_and_success_both_remove_container(health, monkeypatch):
    script = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/verify-container.py"))
    calls = []

    def docker(*args):
        calls.append(args)
        if args[0] == "run":
            return "isolated-test-container"
        if args[0] == "inspect":
            return json.dumps({"Running": True, "Health": health})
        return "ok"

    monkeypatch.setitem(script["check"].__globals__, "docker", docker)
    if health and health.get("Status") == "healthy":
        script["check"]("test-image", "8787")
    else:
        with pytest.raises(RuntimeError, match="HEALTHCHECK"):
            script["check"]("test-image", "8787")
    assert calls[-1] == ("rm", "--force", "isolated-test-container")
