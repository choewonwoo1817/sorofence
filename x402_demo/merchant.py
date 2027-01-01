"""x402 merchant service: HTTP 402 challenge -> on-chain settlement -> 200/403.

``MerchantService.handle`` is transport-independent so the FastAPI router, the
demo agent CLI and the tests all run the same decision path. The FastAPI router
``build_x402_router`` mounts every priced resource at ``/x402/<resource-id>``.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from sorofence_core.intent import intent_for_x402

from .catalog import BoundResource, X402Config, resource_payload
from .protocol import (
    ALLOW_HEADERS,
    EXPOSE_HEADERS,
    HEADER_REQUIRED,
    HEADER_RESPONSE,
    LEGACY_RESPONSE,
    X402_VERSION,
    ProtocolError,
    build_payment_required,
    build_requirement,
    build_settlement_response,
    encode_header,
    extract_payment_proof,
)
from .registry import DEFAULT_TTL_SECONDS, ChallengeCapacityError, ClientQuotaError, ReplayError, X402State
from .rpc import SorobanRpcClient
from .storage import default_db_path
from .validation import MAX_RESOURCE_KEY_CHARS
from .verifier import SettlementVerifier

logger = logging.getLogger(__name__)


def capability_terms(resource: str, merchant: str, amount: int, nonce: str) -> dict[str, str]:
    """Derive a unique grant from the trusted purchase terms and challenge nonce."""
    intent = intent_for_x402(
        resource_id=resource, merchant=merchant, amount_base_units=amount, task_id=nonce,
    ).commitment_hex()
    cap_id = hashlib.sha256(b"SoroFence.x402.cap.v1" + bytes.fromhex(intent)).hexdigest()
    return {"intent_hash": intent, "cap_id": cap_id}


@dataclass
class MerchantResponse:
    status: int
    headers: dict[str, str]
    body: dict[str, Any]
    code: str


class MerchantService:
    def __init__(
        self,
        config: X402Config,
        *,
        rpc: SorobanRpcClient | None = None,
        state: X402State | None = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        clock=time.time,
        on_denied: Callable[[dict[str, Any]], Any] | None = None,
        db_path: str | None = None,
        extra_rpcs: list[SorobanRpcClient] | None = None,
        require_capability: bool = False,
    ):
        self.config = config
        self.require_capability = require_capability
        self.rpc = rpc or SorobanRpcClient(config.rpc_url)
        self.state = state or X402State(
            ttl_seconds=ttl_seconds,
            clock=clock,
            db_path=db_path if db_path is not None else default_db_path(),
        )
        # extra_rpcs enables the multi-RPC cross-check (status/ledger/created_at
        # must agree across endpoints); when None, SOROFENCE_EXTRA_RPC_URLS is read.
        self.verifier = SettlementVerifier(config, self.rpc, extra_rpcs=extra_rpcs)
        # Optional observer called with the denial context whenever the on-chain
        # policy denies a settlement (SpendDenied). The console wires this to its
        # owner approval queue; a failing observer never changes the HTTP answer.
        self.on_denied = on_denied

    def close(self) -> None:
        self.state.close()
        self.rpc.close()
        for rpc in self.verifier.extra_rpcs:
            rpc.close()

    def _notify_denied(self, denial: dict[str, Any]) -> None:
        if self.on_denied is None:
            return
        try:
            self.on_denied(denial)
        except Exception:  # noqa: BLE001 - observer failure must not alter the payment response
            logger.exception("x402 on_denied observer failed for resource %s", denial.get("resource_id"))

    # -- helpers ----------------------------------------------------------

    def resource(self, key: str) -> BoundResource | None:
        if not isinstance(key, str) or len(key) > MAX_RESOURCE_KEY_CHARS:
            return None
        if key in self.config.by_id:
            return self.config.by_id[key]
        if not key.startswith("/"):
            key = "/x402/" + key
        return self.config.by_path.get(key)

    def _base_headers(self) -> dict[str, str]:
        return {
            "Cache-Control": "no-store",
            "Access-Control-Expose-Headers": EXPOSE_HEADERS,
        }

    def _error(
        self,
        *,
        status: int,
        code: str,
        detail: str,
        error_reason: str | None = None,
        payer: str | None = None,
        transaction: str = "",
        extra: dict[str, Any] | None = None,
        payment_response: bool = False,
    ) -> MerchantResponse:
        headers = self._base_headers()
        body: dict[str, Any] = {
            "x402Version": X402_VERSION,
            "error": code,
            "errorReason": error_reason or code,
            "detail": detail,
        }
        if extra:
            body.update(extra)
        if payment_response:
            settlement = build_settlement_response(
                success=False,
                transaction=transaction,
                payer=payer,
                error_reason=error_reason or code,
            )
            encoded = encode_header(settlement)
            headers[HEADER_RESPONSE] = encoded
            headers[LEGACY_RESPONSE] = encoded
            body["settlement"] = settlement
        return MerchantResponse(status=status, headers=headers, body=body, code=code)

    # -- main entry point -------------------------------------------------

    def handle_request(self, resource_key: str, request: Request) -> MerchantResponse:
        """Advertise the mounted HTTP route, independent of the catalog's default path."""
        # ASGI raw_path retains percent-encoded path segments and excludes the query.
        raw = request.scope.get("raw_path")
        path = raw.decode("ascii") if raw and raw.isascii() else quote(request.scope["path"], safe="/")
        # Compare decoded ASGI paths so equivalent percent encodings match.
        # Preserve the original spelling when the proxy forwarded the prefix.
        prefix = request.scope.get("app_root_path", request.scope.get("root_path", "")).rstrip("/")
        decoded = request.scope["path"]
        if prefix and decoded != prefix and not decoded.startswith(prefix + "/"):
            path = quote(prefix, safe="/") + path
        return self.handle(
            resource_key,
            headers=dict(request.headers),
            resource_url=str(request.base_url.replace(path=path, query="", fragment="")),
            method=request.method,
            client=request.client.host if request.client else "unknown",
        )

    def handle(
        self,
        resource_key: str,
        *,
        headers: Mapping[str, str] | None = None,
        base_url: str = "http://127.0.0.1:8787",
        resource_url: str | None = None,
        method: str = "GET",
        client: str | None = None,
    ) -> MerchantResponse:
        bound = self.resource(resource_key)
        if bound is None:
            return self._error(status=404, code="unknown_resource", detail=f"no such x402 resource: {resource_key}")
        spec = bound.spec
        in_headers = dict(headers or {})

        # Parse any payment proof header first so malformed input is a 400.
        try:
            proof = extract_payment_proof(in_headers)
        except ProtocolError as exc:
            return self._error(status=400, code=exc.code, detail=exc.detail)

        if resource_url is None:
            resource_url = base_url.rstrip("/") + spec.path

        # No payment presented -> 402 challenge.
        if proof is None:
            if not bound.merchant_address or not self.config.contract_id:
                return self._error(
                    status=503,
                    code="merchant_not_configured",
                    detail="deployment evidence has no contract_id or merchant address",
                )

            commitment = next((v for k, v in in_headers.items() if k.lower() == "x-delivery-commitment"), None)
            if commitment is not None and not re.fullmatch("[0-9a-f]{64}", commitment):
                return self._error(status=400, code="invalid_commitment", detail="Expected a SHA-256 digest")

            def make_requirement(nonce: str, expires_at: int) -> dict[str, Any]:
                requirement = build_requirement(
                    amount=spec.amount,
                    pay_to=bound.merchant_address,
                    contract_id=self.config.contract_id or "",
                    nonce=nonce,
                    expires_at=expires_at,
                    merchant_id=spec.merchant_id,
                    max_timeout_seconds=self.state.ttl_seconds,
                )
                if self.require_capability:
                    requirement["extra"]["soroban_method"] = "spend_with_capability(agent, merchant, amount, cap_id, intent_hash)"
                    requirement["extra"].update(capability_terms(
                        spec.id, bound.merchant_address, int(spec.amount), nonce,
                    ))
                if commitment:
                    requirement["extra"]["delivery_commitment"] = commitment
                return requirement

            try:
                record = self.state.issue(spec.id, make_requirement, client=client, delivery_commitment=commitment)
            except ReplayError as exc:
                return self._error(status=409, code=exc.code, detail=exc.detail)
            except ClientQuotaError as exc:
                response = self._error(status=429, code="client_quota", detail="Too many open payment requests")
                response.headers["Retry-After"] = str(exc.retry_after)
                return response
            except ChallengeCapacityError as exc:
                response = self._error(status=503, code="challenge_capacity",
                                       detail="Payment requests are temporarily full; existing payment challenges remain valid")
                response.headers["Retry-After"] = str(exc.retry_after)
                return response
            requirement = record["requirement"]
            payment_required = build_payment_required(
                resource_url=resource_url,
                resource_id=spec.id,
                description=spec.description,
                requirement=requirement,
            )
            body = dict(payment_required)
            extra = requirement["extra"]
            body["payment"] = {
                "scheme": requirement["scheme"],
                "network": requirement["network"],
                "contract_id": extra["contract_id"],
                "asset": requirement["asset"],
                "merchant": requirement["payTo"],
                "merchant_id": extra["merchant_id"],
                "amount": requirement["amount"],
                "amount_xlm": spec.amount_xlm,
                "nonce": extra["nonce"],
                "expires_at": extra["expires_at"],
            }
            out_headers = self._base_headers()
            out_headers[HEADER_REQUIRED] = encode_header(payment_required)
            return MerchantResponse(status=402, headers=out_headers, body=body, code="payment_required")

        # A payment proof is present: check the challenge and replay registry.
        try:
            challenge = self.state.check_challenge(proof.nonce, spec.id)
            self.state.check_tx_unused(proof.tx_hash)
        except ReplayError as exc:
            status = 402
            return self._error(
                status=status,
                code=exc.code,
                error_reason=exc.code,
                detail=exc.detail,
                transaction=proof.tx_hash,
                payment_response=True,
            )

        # Persistent stores can contain quotes issued before strict mode was enabled.
        if self.require_capability:
            terms = capability_terms(spec.id, bound.merchant_address, int(spec.amount), proof.nonce)
            if any(challenge["requirement"]["extra"].get(k) != v for k, v in terms.items()):
                return self._error(status=402, code="intent_mismatch", detail="Request a new capability quote")
        try:
            outcome = self.verifier.verify(proof, challenge, bound)
        except (ProtocolError, TypeError, ValueError, KeyError, AttributeError) as exc:
            return self._error(
                status=400,
                code="invalid_payment_payload",
                error_reason="invalid_payment_payload",
                detail=f"malformed payment proof: {exc}",
            )
        if outcome.ok:
            payer = (outcome.receipt or {}).get("payer")
            settlement = build_settlement_response(success=True, transaction=proof.tx_hash, payer=payer)
            encoded = encode_header(settlement)
            out_headers = self._base_headers()
            out_headers[HEADER_RESPONSE] = encoded
            out_headers[LEGACY_RESPONSE] = encoded
            tx = outcome.tx or {}
            body = {
                "x402Version": X402_VERSION,
                "resource": resource_payload(spec.id),
                "receipt": outcome.receipt,
                "checks": outcome.checks,
                "tx": {
                    "hash": proof.tx_hash,
                    "ledger": tx.get("ledger"),
                    "created_at": tx.get("created_at"),
                    "explorer_url": tx.get("explorer_url"),
                },
                "settlement": settlement,
            }
            try:
                self.state.commit(
                    proof.nonce,
                    proof.tx_hash,
                    resource_id=spec.id,
                    delivery=body,
                    payer=(outcome.receipt or {}).get("payer"),
                    amount=(outcome.receipt or {}).get("amount"),
                )
            except ReplayError as exc:
                return self._error(
                    status=402,
                    code=exc.code,
                    error_reason=exc.code,
                    detail=exc.detail,
                    transaction=proof.tx_hash,
                    payment_response=True,
                    extra={"checks": outcome.checks},
                )
            return MerchantResponse(
                status=200,
                headers=out_headers,
                body=body,
                code="settled",
            )

        tx = outcome.tx or {}
        if outcome.code == "policy_denied" and outcome.denied_reason:
            actual_payer = (outcome.receipt or {}).get("payer") or proof.agent
            self._notify_denied(
                {
                    "source": "x402",
                    "resource_id": spec.id,
                    "agent_id": spec.agent_id,
                    "agent_address": actual_payer or self.config.agent_address(spec.agent_id),
                    "merchant_id": spec.merchant_id,
                    "merchant_address": bound.merchant_address,
                    "merchant_label": spec.title,
                    "amount": int(spec.amount),
                    "amount_xlm": spec.amount_xlm,
                    "reason": outcome.denied_reason,
                    "tx_hash": proof.tx_hash,
                }
            )
        extra: dict[str, Any] = {
            "checks": outcome.checks,
            "receipt": outcome.receipt,
        }
        if outcome.denied_reason:
            extra["reason"] = outcome.denied_reason
        if tx:
            extra["tx"] = {
                "hash": proof.tx_hash,
                "ledger": tx.get("ledger"),
                "created_at": tx.get("created_at"),
                "explorer_url": tx.get("explorer_url"),
            }
        return self._error(
            status=outcome.http_status,
            code=outcome.code,
            error_reason=outcome.error_reason or outcome.code,
            detail=outcome.detail,
            payer=(outcome.receipt or {}).get("payer") if outcome.receipt else None,
            transaction=proof.tx_hash,
            extra=extra,
            payment_response=outcome.code != "rpc_unavailable",
        )


def build_x402_router(service: MerchantService) -> APIRouter:
    router = APIRouter()

    @router.options("/x402/{resource_key}")
    def x402_preflight(resource_key: str):  # noqa: ARG001 - CORS preflight
        return Response(
            status_code=204,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, OPTIONS",
                "Access-Control-Allow-Headers": ALLOW_HEADERS,
                "Access-Control-Expose-Headers": EXPOSE_HEADERS,
                "Access-Control-Max-Age": "600",
            },
        )

    @router.get("/x402/{resource_key}/delivery")
    def recover_delivery(resource_key: str, request: Request):
        bound = service.resource(resource_key)
        body = service.state.recover(
            bound.spec.id, request.headers.get("X-Payment-Nonce", ""), request.headers.get("X-Delivery-Key", "")
        ) if bound else None
        headers = {"Cache-Control": "no-store"}
        if body is None:
            return JSONResponse(status_code=404, content={"error": "delivery_unavailable"}, headers=headers)
        headers[HEADER_RESPONSE] = encode_header(body["settlement"])
        return JSONResponse(content=body, headers=headers)

    @router.api_route("/x402/{resource_key}", methods=["GET"])
    def x402_resource(resource_key: str, request: Request):
        response = service.handle_request(resource_key, request)
        return JSONResponse(status_code=response.status, content=response.body, headers=response.headers)

    return router
