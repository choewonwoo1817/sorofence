"""Exercise the packaged console without publishing ports or contacting Testnet."""

from __future__ import annotations

import argparse
import json
import subprocess
import time

# This runs inside the final image with only its own Python and runtime assets.
PROBE = """
import json
import os
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

port = sys.argv[1]
base = "http://127.0.0.1:" + port

def get(path):
    with urlopen(base + path, timeout=8) as response:
        return json.load(response)

if os.getuid() == 0:
    raise SystemExit("Expected a non-root console process")
with urlopen(base + "/", timeout=8) as response:
    if b'id="root"' not in response.read():
        raise SystemExit("Missing React root")
dist = Path("console/ui/dist")
for asset in dist.rglob("*"):
    if asset.is_file():
        url = base + "/" + asset.relative_to(dist).as_posix()
        with urlopen(url, timeout=8) as response:
            if response.read() != asset.read_bytes():
                raise SystemExit(f"Unexpected response for {asset}")
ready = get("/api/ready")
if ready["status"] != "ready" or not all(ready["checks"].values()):
    raise SystemExit("Readiness check failed")
try:
    get("/x402/market-intel")
except HTTPError as response:
    if response.code != 402 or not json.load(response).get("accepts"):
        raise SystemExit("Missing x402 payment challenge")
else:
    raise SystemExit("Expected HTTP 402")
state = get("/api/state")
if not state["parity"]["ready"] or state["parity"]["passed"] != 26:
    raise SystemExit("Incomplete startup policy checks")
for name, count in [("quorum_timeline", 4), ("recovery_timeline", 5)]:
    if len(state[name]["steps"]) != count:
        raise SystemExit("Incomplete " + name)
rows = get("/api/audit/export?format=json")["receipts"]
if len(rows) != 11:
    raise SystemExit("Expected 11 recorded receipts")
print(f"Port {port} ready, uid {os.getuid()}, 26 policy cases, 9 trial steps, 11 receipts")
"""


def docker(*args: str) -> str:
    return subprocess.check_output(["docker", *args], text=True, timeout=60).strip()


def check(image: str, port: str, *env: str) -> None:
    container = docker("run", "--pull=never", "--network=none", "--health-interval=2s", "-d", *env, image)
    try:
        deadline = time.monotonic() + 60
        while True:
            state = json.loads(docker("inspect", "--format", "{{json .State}}", container))
            if not state["Running"]:
                raise RuntimeError(f"Console exited with status {state['ExitCode']}")
            health = state.get("Health")
            if not isinstance(health, dict) or not health.get("Status"):
                raise RuntimeError("Image has no usable HEALTHCHECK")
            if health["Status"] == "healthy":
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Image health check did not pass for port {port}")
            time.sleep(1)
        print(docker("exec", container, "python", "-c", PROBE, port), flush=True)
        print(docker("exec", container, "python", "-m", "x402_demo.example_paid_app", "--check"))
    finally:
        docker("rm", "--force", container)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", default="sorofence", help="Already built local image tag or ID")
    image = parser.parse_args().image
    check(image, "8787")
    check(image, "8788", "-e", "PORT=", "-e", "ORBITGUARD_PORT=8788")
    check(image, "8789", "-e", "SOROFENCE_PORT=8789", "-e", "ORBITGUARD_PORT=8788")
    check(image, "10000", "-e", "PORT=10000", "-e", "ORBITGUARD_PORT=8788")
