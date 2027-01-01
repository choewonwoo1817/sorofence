"""Example FastAPI app with two paid endpoints using SoroFence x402.

Run it from the repository root (the default guard loads
``deploy/x402-session-evidence.json``)::

    python3 -m x402_demo.example_paid_app --check  # offline, no port or persistent database
    python3 -m x402_demo.example_paid_app
    curl -i http://127.0.0.1:8791/premium          # 402 + PAYMENT-REQUIRED challenge
    curl -i http://127.0.0.1:8791/partner-feed     # 402 + PAYMENT-REQUIRED challenge

Wire your own app with three lines::

    from x402_demo.middleware import OrbitGuardX402
    guard = OrbitGuardX402.from_evidence()
    guard.install(app)

    @app.get("/premium")
    def premium(payment: dict = Depends(guard.paid("market-intel"))):
        return {"paid": True, "payment": payment}
"""

from __future__ import annotations

import argparse
import asyncio
import json
from contextlib import ExitStack, asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI

from .middleware import OrbitGuardX402
from .protocol import HEADER_REQUIRED, decode_header
from .registry import X402State

DEFAULT_PORT = 8791


def create_app(guard: OrbitGuardX402 | None = None) -> FastAPI:
    active_guard = guard or OrbitGuardX402.from_evidence()

    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            if guard is None:
                active_guard.service.close()

    app = FastAPI(title="SoroFence paid endpoint example", version="1.0.0", lifespan=lifespan)
    active_guard.install(app)
    premium_dependency = Depends(active_guard.paid("market-intel"))
    partner_dependency = Depends(active_guard.paid("partner-feed"))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/premium")
    def premium(payment: dict[str, Any] = premium_dependency) -> dict[str, Any]:
        return {"paid": True, "resource": "market-intel", "payment": payment}

    @app.get("/partner-feed")
    def partner_feed(payment: dict[str, Any] = partner_dependency) -> dict[str, Any]:
        return {"paid": True, "resource": "partner-feed", "payment": payment}

    return app


async def check_routes() -> list[dict[str, Any]]:
    """Check both 402 responses in process, without submitting payment proofs."""
    import httpx

    results = []
    with X402State(db_path=":memory:") as state, ExitStack() as resources:
        guard = OrbitGuardX402.from_evidence(state=state)
        resources.callback(guard.service.close)
        transport = httpx.ASGITransport(app=create_app(guard))
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{DEFAULT_PORT}") as client:
            (await client.get("/health")).raise_for_status()
            for path, resource in (("/premium", "market-intel"), ("/partner-feed", "partner-feed")):
                response = await client.get(path)
                if response.status_code != 402 or HEADER_REQUIRED not in response.headers:
                    raise RuntimeError(f"{path} did not return an x402 challenge")
                body = response.json()
                challenge = decode_header(response.headers[HEADER_REQUIRED])
                bound = guard.service.resource(resource)
                offers = challenge.get("accepts")
                if not isinstance(offers, list) or len(offers) != 1:
                    raise RuntimeError(f"{path} must offer one Testnet price")
                offer = offers[0]
                extra = offer["extra"]
                if (
                    bound is None
                    or challenge["x402Version"] != 2
                    or offer["network"] != "stellar:testnet"
                    or offer["scheme"] != "exact"
                    or offer["asset"] != guard.service.config.token
                    or extra["assetSymbol"] != "XLM"
                    or extra["assetDecimals"] != 7
                    or extra["contract_id"] != guard.service.config.contract_id
                    or extra["merchant_id"] != bound.spec.merchant_id
                    or challenge["resource"]["url"] != str(response.request.url)
                    or any(body.get(key) != value for key, value in challenge.items())
                    or offer["amount"] != bound.spec.amount
                    or offer["payTo"] != bound.merchant_address
                ):
                    raise RuntimeError(f"{path} returned inconsistent payment details")
                results.append({"path": path, "status": response.status_code, "amount_xlm": bound.spec.amount_xlm})
    return results


def main() -> None:  # pragma: no cover - manual example server
    parser = argparse.ArgumentParser(description="Run the FastAPI paid-route example")
    parser.add_argument("--check", action="store_true", help="Check the challenge URLs and prices without paying.")
    if parser.parse_args().check:
        print(json.dumps({"mode": "offline", "challenges": asyncio.run(check_routes())}))
        return

    import uvicorn

    uvicorn.run(create_app(), host="127.0.0.1", port=DEFAULT_PORT, reload=False)


if __name__ == "__main__":  # pragma: no cover
    main()
