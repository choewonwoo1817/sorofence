"""Start the source checkout without modifying the active Python environment."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
from importlib import import_module
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "console" / "ui"
sys.path.insert(0, str(ROOT))

from console.readiness import ui_ready  # noqa: E402
from sorofence_core.settings import setting  # noqa: E402


def supports_runtime() -> bool:
    """Keep successfully imported modules for the check or server."""
    def release(name: str) -> tuple[int, ...]:
        return tuple(int(n) for n in version(name).split(".")[:2])

    try:
        if not (release("fastapi") >= (0, 110) and release("httpx") >= (0, 27)
                and release("uvicorn") >= (0, 29) and (17, 1) <= release("stellar-sdk") < (18, 0)):
            return False
        for name in ("fastapi", "httpx", "stellar_sdk", "uvicorn"):
            import_module(name)
    except (ImportError, ValueError, OSError, RuntimeError) as exc:
        print(f"Demo dependencies unavailable in {sys.executable}: {exc}", file=sys.stderr)
        return False
    return True


def use_demo_environment(*, check: bool, stage: str | None) -> int:
    """Retry only in the checkout's environment, installing at most once."""
    directory = ROOT / ".venv-demo"
    python = directory / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if stage == "installed":
        raise SystemExit("The .venv-demo interpreter cannot import the required runtime packages.")
    if not python.is_file():
        subprocess.run([sys.executable, "-m", "venv", directory], check=True)
        stage = "local"
    if stage == "local" or Path(sys.prefix) == directory:
        print("Installing demo dependencies in .venv-demo", file=sys.stderr)
        subprocess.run([python, "-m", "pip", "install", "-r", ROOT / "console/requirements.txt"],
                       stdout=sys.stderr, check=True)
        stage = "installed"
    cmd = [str(python), str(Path(__file__).resolve()), "--_runtime", stage or "local"]
    if check:
        cmd.append("--check")
    if os.name == "nt":
        return subprocess.call(cmd, cwd=ROOT)
    os.execv(cmd[0], cmd)


async def check_startup() -> None:
    import httpx

    from console.app import create_app

    app = create_app(db_path=":memory:")

    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://localhost") as client,
    ):
        ready = await client.get("/api/ready")
        ready.raise_for_status()
        (await client.get("/")).raise_for_status()
        print(json.dumps(ready.json()))


def ensure_ui() -> None:
    if setting("REBUILD_UI") != "1" and ui_ready(UI / "dist"):
        return
    npm = shutil.which("npm")
    if not npm:
        raise SystemExit("UI build required. Install Node.js 22.12+ with npm or restore console/ui/dist.")
    if not (UI / "node_modules").is_dir():
        subprocess.run([npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=UI, stdout=sys.stderr, check=True)
    subprocess.run([npm, "run", "build"], cwd=UI, stdout=sys.stderr, check=True)
    if not ui_ready(UI / "dist"):
        raise SystemExit("The UI build did not produce a usable entry page and assets.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check local startup without opening a port.")
    parser.add_argument("--_runtime", choices=("local", "installed"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.version_info < (3, 10):  # noqa: UP036 - runs before the package is installed
        parser.error("Python 3.10 or newer is required")
    port = setting("PORT", "8787")
    if not port.isascii() or not port.isdecimal() or len(port) > 5 or not 1 <= int(port) <= 65535:
        parser.error("SOROFENCE_PORT must be an integer from 1 to 65535")
    os.chdir(ROOT)
    if not args._runtime:
        ensure_ui()
    if args.check:
        previous = os.environ.get("SOROFENCE_DB_PATH")
        try:
            os.environ["SOROFENCE_DB_PATH"] = ":memory:"
            if not supports_runtime():
                return use_demo_environment(check=True, stage=args._runtime)
            asyncio.run(check_startup())
            return 0
        finally:
            if previous is None:
                os.environ.pop("SOROFENCE_DB_PATH", None)
            else:
                os.environ["SOROFENCE_DB_PATH"] = previous
    if not supports_runtime():
        return use_demo_environment(check=False, stage=args._runtime)

    from console.app import main as serve

    host = setting("HOST", "127.0.0.1")
    print(f"SoroFence Console at http://{host}:{port} (Ctrl+C to stop)", flush=True)
    serve()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        raise SystemExit(exc.returncode) from None
    except KeyboardInterrupt:
        raise SystemExit(130) from None
