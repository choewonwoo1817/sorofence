"""FastAPI dependency for SoroFence x402 payment checks.

Set up a merchant that verifies payments through the SoroFence policy vault::

    from x402_demo.middleware import OrbitGuardX402
    guard = OrbitGuardX402.from_evidence()      # loads the catalog + deployment evidence
    guard.install(app)                          # returns the exact 402/403 wire responses

Then attach the dependency to a route. The paid dependency returns the verified
payment receipt body on ``200 OK``; otherwise it raises :class:`PaymentRequiredError`
which ``install`` converts into the same ``JSONResponse`` (status, ``PAYMENT-REQUIRED`` /
``PAYMENT-RESPONSE`` headers and JSON body) that ``MerchantService`` produced::

    @app.get("/premium")
    def premium(payment: dict = Depends(guard.paid("market-intel"))):
        return {"paid": True, "payment": payment}

The challenge URL uses the mounted request path and omits query parameters.
The default evidence-backed configuration uses the recorded session clock.
For a current-time merchant, provide an X402State with a real clock.

The guard never signs or holds keys. It reads the payment proof from the
x402 ``PAYMENT-SIGNATURE`` header or an accepted alias. The verifier checks
the transaction and its settlement events on Stellar Testnet via Soroban RPC.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from .catalog import X402Config
from .clock import evidence_replay_clock
from .merchant import MerchantResponse, MerchantService
from .registry import X402State
from .rpc import SorobanRpcClient
from .validation import validate_resource_id


class X402ConfigurationError(RuntimeError):
    """The guard could not be wired: missing deployment evidence or unknown resource."""


class PaymentRequiredError(Exception):
    """Carries the non-200 :class:`MerchantResponse` raised by a paid dependency."""

    def __init__(self, response: MerchantResponse):
        super().__init__(response.code)
        self.response = response


class OrbitGuardX402:
    """Wraps a :class:`MerchantService` as a reusable FastAPI dependency factory."""

    def __init__(self, service: MerchantService):
        self.service = service

    # -- construction -----------------------------------------------------

    @classmethod
    def from_config(
        cls,
        config: X402Config,
        *,
        rpc: SorobanRpcClient | None = None,
        state: X402State | None = None,
    ) -> OrbitGuardX402:
        if state is None:
            # Demo/replay default: challenges follow the recorded evidence timeline so
            # recorded settlement proofs pass the verifier's challenge-window check.
            state = X402State(clock=evidence_replay_clock(config.evidence, rpc=rpc))
        return cls(MerchantService(config, rpc=rpc, state=state))

    @classmethod
    def from_evidence(
        cls,
        path: str | Path | None = None,
        *,
        source: str = "x402-session",
        rpc: SorobanRpcClient | None = None,
        state: X402State | None = None,
    ) -> OrbitGuardX402:
        """Load the merchant config from ``deploy/x402-session-evidence.json`` (or a given path)."""
        if path is not None:
            config = X402Config.from_path(Path(path), source=source)
        else:
            config = X402Config.load_default()
        if config is None:
            raise X402ConfigurationError(
                "expected deployed Testnet XLM evidence with a valid vault and merchant accounts"
            )
        return cls.from_config(config, rpc=rpc, state=state)

    # -- wiring -----------------------------------------------------------

    def paid(self, resource_id: str) -> Callable[[Request], dict[str, Any]]:
        """Return a FastAPI dependency that gates the route behind ``resource_id``.

        Validates the resource id and confirms it exists in the catalog at wiring
        time so a typo fails at startup instead of on the first paid request.
        """
        validate_resource_id(resource_id)
        bound = self.service.resource(resource_id)
        if bound is None:
            raise X402ConfigurationError(f"unknown x402 resource: {resource_id}")
        if not bound.merchant_address:
            raise X402ConfigurationError(f"no configured merchant for {resource_id}")

        def require_payment(request: Request, http_response: Response = None) -> dict[str, Any]:  # type: ignore[assignment]
            response = self.service.handle_request(resource_id, request)
            if response.status == 200:
                if http_response is not None:
                    for k, v in response.headers.items():
                        http_response.headers[k] = v
                return response.body
            raise PaymentRequiredError(response)

        require_payment.__name__ = f"orbitguard_paid_{resource_id.replace('-', '_')}"
        return require_payment

    def install(self, app: FastAPI) -> OrbitGuardX402:
        """Register the payment exception handler and expose the guard on ``app.state``."""

        @app.exception_handler(PaymentRequiredError)
        async def _payment_required_handler(_request: Request, exc: PaymentRequiredError) -> JSONResponse:
            response = exc.response
            return JSONResponse(status_code=response.status, content=response.body, headers=response.headers)

        app.state.orbitguard_x402 = self
        return self


__all__ = ["OrbitGuardX402", "PaymentRequiredError", "X402ConfigurationError"]
