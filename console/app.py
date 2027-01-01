"""SoroFence Console — FastAPI backend.

Serves the React console (``console/ui/dist``) and the JSON API:

  GET  /api/state              recorded/simulated state, evidence summaries, deployments
  POST /api/preflight          off-chain preview using simulation state or recorded Testnet data
  POST /api/reset              reset the simulation runtime
  GET  /api/scan               GuardLint scan of the contract or the vulnerable fixture
  GET  /api/parity             shared Python/Rust parity vectors
  GET  /api/health             liveness probe

  GET  /api/live/status        live Soroban RPC read of a deployed vault
  GET  /api/live/events        live SpendApproved / SpendDenied contract events
  GET  /api/live/agent         one agent's live policy, daily bucket and events
  GET  /api/live/preview       live on-chain preview_spend simulation

  GET  /x402/<resource>        x402 paid resource (402 -> settlement -> 200/403)
  GET  /api/x402/catalog       x402 resources, proof txs, registry stats
  GET  /api/x402/registry      replay registry stats
  POST /api/x402/reset         clear nonces and redeemed tx hashes
  POST /api/x402/demo/run      run an x402 agent scenario and return its step trace

  POST /api/owner/prepare      build unsigned owner-control tx XDR for Freighter
  POST /api/owner/submit       submit the signed owner-control tx to Soroban RPC

  GET  /api/escalations        owner approval queue for policy-denied payments
  POST /api/escalations        submit a payment request; queue it if the policy denies it
  POST /api/escalations/{id}/prepare   build unsigned update_policy XDR for the proposal
  POST /api/escalations/{id}/resolve   mark a prepared escalation resolved (tx hash)
  POST /api/escalations/{id}/dismiss   decline an escalation item
  POST /api/escalations/reset  clear the queue

  GET  /api/audit/receipts     recorded x402 decisions, optionally filtered to verified receipts
  GET  /api/audit/export       JSON / CSV audit export (download)

  GET  /api/redteam            recorded red-team harness results
  POST /api/redteam/run        run the deterministic red-team harness now
  GET  /api/mcp/info           MCP server tool catalog for the integration screen

The console never holds private keys and never signs transactions.
"""

from __future__ import annotations

import copy
import secrets
import sys
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictInt, field_validator

from sorofence_core.settings import setting

CONSOLE_DIR = Path(__file__).resolve().parent
ROOT = CONSOLE_DIR.parent
GUARDLINT_ROOT = ROOT / "guardlint"
if str(GUARDLINT_ROOT) not in sys.path:
    sys.path.insert(0, str(GUARDLINT_ROOT))

from guardlint.rules import RULES  # noqa: E402
from guardlint.scanner import contract_target, scan_contract  # noqa: E402
from sorofence_core.resources import DATA_ROOT  # noqa: E402
from x402_demo.agent import SCENARIOS, DirectTransport, run_scenario  # noqa: E402
from x402_demo.catalog import MERCHANT_ROLE_BY_ID, X402Config  # noqa: E402
from x402_demo.clock import evidence_replay_clock  # noqa: E402
from x402_demo.merchant import MerchantService, build_x402_router  # noqa: E402
from x402_demo.protocol import ALLOW_HEADERS, EXPOSE_HEADERS  # noqa: E402
from x402_demo.storage import default_db_path  # noqa: E402
from x402_demo.validation import (  # noqa: E402
    ValidationError,
    amount_to_units,
    is_valid_account_id,
    normalize_tx_hash,
    validate_contract_id,
    validate_lookup_key,
)

from .audit import ALLOWED_STATUS, list_audit_receipts, receipts_to_csv  # noqa: E402
from .capabilities import CapabilityConsole, CapabilityConsoleError  # noqa: E402
from .demo import ScenarioState, load_scenario  # noqa: E402
from .escalation import EscalationError, EscalationQueue  # noqa: E402
from .evidence import (  # noqa: E402
    decisions_from_evidence,
    default_live_contract,
    historical_trial,
    immune_trial,
    list_deployments,
    load_rehearsal_evidence,
    load_submission_evidence,
    quorum_timeline,
    recorded_report,
    report_for_display,
    state_view_from_evidence,
    summarize_evidence,
)
from .live import LiveRpcService  # noqa: E402
from .owner_actions import OwnerActionError, prepare_owner_tx, submit_signed_tx  # noqa: E402
from .policy_diff import analyze_escalation_item, format_xlm  # noqa: E402
from .preflight import EXPECTED_PARITY_TOTAL, Policy, evaluate_rules, parity_ready, run_parity_vectors  # noqa: E402
from .readiness import ui_ready  # noqa: E402

UI_DIST_DIR = CONSOLE_DIR / "ui" / "dist"
SCAN_TARGETS = {
    "contract": DATA_ROOT / "contracts" / "orbitguard-policy" / "src" / "lib.rs",
    "smart-account": DATA_ROOT / "contracts" / "sorofence-smart-account" / "src" / "lib.rs",
    "zk-budget": DATA_ROOT / "contracts" / "sorofence-zk-budget" / "src" / "lib.rs",
    "immune-registry": DATA_ROOT / "contracts" / "sorofence-immune-registry" / "src" / "lib.rs",
    "vulnerable": DATA_ROOT / "guardlint" / "tests" / "fixtures" / "vulnerable_vault" / "src" / "lib.rs",
}
REDTEAM_RESULTS_PATH = ROOT / "redteam" / "results" / "latest.json"
REDTEAM_LIVE_RESULTS_PATH = ROOT / "redteam" / "results" / "testnet_live.json"

DEFAULT_TOKEN = {
    "symbol": "XLM",
    "decimals": 7,
    "name": "Stellar native asset (via its Stellar Asset Contract)",
    "name_ko": "스텔라 네이티브 자산 (Stellar Asset Contract 경유)",
}
DEFAULT_OWNER = {"id": "owner", "label": "Owner (human)", "label_ko": "소유자(사람)"}


# ---------------------------------------------------------------------------
# Runtimes (simulation vs. a recorded testnet snapshot)
# ---------------------------------------------------------------------------


class SimulationRuntime:
    """Replays the demo scenario through the Python mirror of the contract rules."""

    mode = "simulation"

    def __init__(self, scenario_path: Path | str | None = None):
        self.scenario_path = scenario_path
        self.scenario = load_scenario(scenario_path)
        self.final_state = ScenarioState.from_scenario(self.scenario)
        self.feed = self.final_state.replay()
        self.state: ScenarioState = copy.deepcopy(self.final_state)

    def state_view(self) -> dict[str, Any]:
        return self.state.state_view()

    def decisions(self) -> list[dict[str, Any]]:
        return list(self.feed)

    def preflight(self, agent_id: str, merchant_id: str, amount: int):
        return self.state.preflight(agent_id, merchant_id, amount)

    def reset(self) -> dict[str, Any]:
        self.state = ScenarioState.from_scenario(self.scenario)
        return self.state.state_view()


class TestnetRuntime:
    """Serves the state snapshot recorded by a completed testnet deployment."""

    mode = "testnet"

    def __init__(self, evidence: dict[str, Any]):
        self.evidence = evidence
        self.snapshot = state_view_from_evidence(evidence)
        if self.snapshot is None:
            raise ValueError("deployed evidence has no snapshot")
        self.feed = decisions_from_evidence(evidence)

    def state_view(self) -> dict[str, Any]:
        return self.snapshot

    def decisions(self) -> list[dict[str, Any]]:
        return list(self.feed)

    def preflight(self, agent_id: str, merchant_id: str, amount: int):
        agent: dict[str, Any] | None = None
        for candidate in self.snapshot.get("agents") or []:
            if candidate.get("id") == agent_id or candidate.get("address") == agent_id:
                agent = candidate
                break
        accounts = self.evidence.get("accounts") or {}
        policy = Policy.from_dict(agent["policy"]) if agent else None
        resolved_merchant = merchant_id
        if policy and merchant_id not in policy.allowed_merchants:
            # The deployment snapshot uses aliases, while RPC policies use addresses.
            for alias, role in MERCHANT_ROLE_BY_ID.items():
                address = accounts.get(role)
                if address and merchant_id in (alias, address):
                    resolved_merchant = address if merchant_id == alias else alias
                    break
        spent = int(agent["spent_today"]) if agent else 0
        spent_day = self.snapshot.get("day", 0)
        if agent is not None:
            spent_day = agent.get("day", spent_day)
        return evaluate_rules(
            paused=bool(self.snapshot.get("paused", False)),
            policy=policy,
            spent_day=int(spent_day),
            spent_today=spent,
            vault_balance=int(self.snapshot.get("vault_balance", "0")),
            now=int(self.snapshot.get("now", 0)),
            merchant=resolved_merchant,
            amount=amount,
        )

    def reset(self) -> dict[str, Any]:
        return self.snapshot


# ---------------------------------------------------------------------------
# Application state
# ---------------------------------------------------------------------------


class ConsoleState:
    def __init__(
        self,
        runtime: SimulationRuntime | TestnetRuntime | None = None,
        *,
        x402_service: MerchantService | None = None,
        x402_config: X402Config | None = None,
        live_service: LiveRpcService | None = None,
        db_path: str | None = None,
    ):
        self.lock = threading.RLock()
        self.db_path = db_path if db_path is not None else default_db_path()
        if runtime is not None:
            self.runtime = runtime
        else:
            evidence = load_submission_evidence()
            if evidence.get("status") == "DEPLOYED" and evidence.get("snapshot"):
                self.runtime = TestnetRuntime(evidence)
            else:
                self.runtime = SimulationRuntime()
        self.parity = run_parity_vectors()
        self._scan_cache: dict[str, dict[str, Any]] = {}
        if x402_service is not None:
            self.x402 = x402_service
        else:
            config = x402_config or X402Config.load_default()
            self.x402 = (
                MerchantService(config, db_path=self.db_path, clock=evidence_replay_clock(config.evidence))
                if config is not None
                else None
            )
        self.escalations = EscalationQueue(db_path=self.db_path)
        self.capabilities = CapabilityConsole()
        if self.x402 is not None:
            # Every on-chain policy denial also becomes an owner approval request.
            self.x402.on_denied = self.record_denial_escalation
        self.live = live_service or LiveRpcService()

    def meta(self) -> dict[str, Any]:
        runtime = self.runtime
        if isinstance(runtime, SimulationRuntime):
            scenario = runtime.scenario
            return {
                "title": scenario["title"],
                "title_ko": scenario.get("title_ko", scenario["title"]),
                "token": scenario["token"],
                "owner": scenario["owner"],
            }
        snapshot = runtime.snapshot
        return {
            "title": snapshot.get("title", "SoroFence testnet deployment"),
            "title_ko": snapshot.get("title_ko", "SoroFence 테스트넷 배포"),
            "token": snapshot.get("token", DEFAULT_TOKEN),
            "owner": snapshot.get("owner", DEFAULT_OWNER),
        }

    def scan(self, target: str) -> dict[str, Any]:
        if target not in SCAN_TARGETS:
            raise KeyError(target)
        with self.lock:
            if target in self._scan_cache:
                return self._scan_cache[target]
        path: Path = SCAN_TARGETS[target]
        result = scan_contract(path, DATA_ROOT)
        rel = path.relative_to(DATA_ROOT).as_posix()
        payload = {
            "target": target,
            "file": rel,
            "scan_path": contract_target(path, DATA_ROOT).relative_to(DATA_ROOT).as_posix(),
            "file_count": len(result.files),
            "rule_count": result.rule_count,
            "summary": result.summary(),
            "risk": {"score": result.risk_score(), "grade": result.grade()},
            "findings": [f.to_dict() for f in result.sorted_findings()],
            "rule_catalog": [
                {
                    "id": rule.id,
                    "title": rule.title,
                    "severity": rule.severity.value,
                    "description": rule.description,
                }
                for rule in RULES
            ],
        }
        with self.lock:
            self._scan_cache[target] = payload
        return payload

    # -- escalation queue -------------------------------------------------

    def _evidence_accounts(self, *, source: str = "console") -> dict[str, str]:
        """Account table (role -> address) matching the deployment for ``source``."""
        if source != "x402" and isinstance(self.runtime, TestnetRuntime):
            return dict(self.runtime.evidence.get("accounts") or {})
        # Simulation may use the example aliases for display, without binding a vault.
        return dict(self.x402.config.accounts or {}) if self.x402 is not None else {}

    @staticmethod
    def _merchant_address_of(merchant_id: str, accounts: dict[str, str]) -> str | None:
        if is_valid_account_id(merchant_id):
            return merchant_id
        role = MERCHANT_ROLE_BY_ID.get(merchant_id)
        if role and accounts.get(role):
            return accounts[role]
        return None

    def escalation_context(self, agent_id: str, *, source: str = "console") -> dict[str, Any]:
        """Current policy and daily bucket of an agent, matched to the exact deployment
        for ``source`` (``x402`` uses the x402 vault; ``console`` uses the active runtime vault).

        Merchant ids recorded in evidence snapshots are resolved to Stellar
        account addresses so the proposal is a valid ``update_policy`` call."""
        with self.lock:
            runtime = self.runtime
            contract_id: str | None = None
            if source == "x402":
                if self.x402 is None:
                    return {}
                config = self.x402.config
                snapshot = (config.evidence or {}).get("snapshot")
                if not isinstance(snapshot, dict):
                    return {}
                policy_source = f"{config.source} evidence snapshot"
                contract_id = config.contract_id
            elif isinstance(runtime, TestnetRuntime):
                snapshot = runtime.snapshot
                policy_source = "deployment evidence snapshot"
                contract_id = runtime.evidence.get("contract_id")
            else:
                snapshot = runtime.state_view()
                policy_source = "simulation state"
        accounts = self._evidence_accounts(source=source)
        agent: dict[str, Any] | None = None
        for candidate in snapshot.get("agents") or []:
            if candidate.get("id") == agent_id or candidate.get("address") == agent_id:
                agent = candidate
                break
        policy_raw = (agent or {}).get("policy")
        policy: dict[str, Any] | None = None
        if isinstance(policy_raw, dict):
            merchants = []
            for merchant in policy_raw.get("allowed_merchants") or []:
                merchants.append(self._merchant_address_of(str(merchant), accounts) or str(merchant))
            policy = {
                "active": bool(policy_raw.get("active", True)),
                "per_tx_limit": str(policy_raw.get("per_tx_limit", "0")),
                "daily_limit": str(policy_raw.get("daily_limit", "0")),
                "allowed_merchants": merchants,
                "expires_at": int(policy_raw.get("expires_at", 0)),
            }
        agent_address = (agent or {}).get("address")
        if not is_valid_account_id(agent_address):
            agent_address = None
            if source == "x402" and self.x402 is not None:
                agent_address = self.x402.config.agent_address(agent_id)
            elif self.x402 is not None and not isinstance(self.runtime, TestnetRuntime):
                agent_address = self.x402.config.agent_address(agent_id)
        return {
            "paused": bool(snapshot.get("paused", False)),
            "policy": policy,
            "spent_day": int((agent or {}).get("day", snapshot.get("day", 0)) or 0),
            "spent_today": int(str((agent or {}).get("spent_today", "0")) or 0),
            "now": int(snapshot.get("now", 0) or 0),
            "vault_balance": int(str(snapshot.get("vault_balance", "0")) or 0),
            "agent_address": agent_address,
            "contract_id": contract_id,
            "policy_source": policy_source,
        }

    def record_denial_escalation(self, denial: dict[str, Any]) -> dict[str, Any]:
        """Merchant ``on_denied`` observer: queue a policy denial for owner approval."""
        source = str(denial.get("source") or "x402")
        agent_key = str(denial.get("agent_address") or denial.get("agent_id") or "")
        context = self.escalation_context(agent_key, source=source)
        return self.escalations.create_from_denial(denial, context)

    def submit_payment_request(self, agent_id: str, merchant_id: str, amount: int) -> dict[str, Any]:
        """Evaluate a payment request; queue an escalation when the policy denies it."""
        with self.lock:
            try:
                decision = self.runtime.preflight(agent_id, merchant_id, amount)
                if not decision.approved and decision.error is None:
                    # Keep the same simulation state even if a reset follows this request.
                    context = self.escalation_context(agent_id)
            except (KeyError, ValueError) as exc:
                raise _error(400, "invalid_request", str(exc)) from exc
        result: dict[str, Any] = {"decision": decision.to_dict(), "agent_id": agent_id, "merchant_id": merchant_id, "amount": str(amount)}
        if decision.approved or decision.error is not None:
            result.update({"outcome": "approved" if decision.approved else "invalid", "item": None, "detail": "within policy" if decision.approved else (decision.error or "invalid amount")})
            return result
        accounts = self._evidence_accounts(source="console")
        merchant_address = self._merchant_address_of(merchant_id, accounts)
        denial = {
            "source": "console",
            "resource_id": None,
            "agent_id": agent_id,
            "merchant_id": merchant_id,
            "merchant_address": merchant_address,
            "merchant_label": merchant_id,
            "amount": amount,
            "amount_xlm": format_xlm(amount),
            "reason": decision.reason,
            "tx_hash": None,
        }
        outcome = self.escalations.create_from_denial(denial, context)
        result.update(outcome)
        return result


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class ConsoleRequest(BaseModel):
    @field_validator("*", mode="before")
    @classmethod
    def valid_unicode(cls, value: Any) -> Any:
        # JSON escapes may decode to unpaired surrogates, even in untyped owner parameters.
        pending = [value]
        while pending:
            item = pending.pop()
            if isinstance(item, str):
                item.encode("utf-8")
            elif isinstance(item, dict):
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
        return value


class PreflightRequest(ConsoleRequest):
    agent_id: str
    merchant_id: str
    amount_xlm: str


class ZkProveRequest(ConsoleRequest):
    limit_units: StrictInt = Field(default=100, ge=1, le=65535)
    spent_before_units: StrictInt = Field(default=40, ge=0, le=65535 * 10)
    spend_amount_units: StrictInt = Field(default=50, ge=1, le=65535 * 10)


class DemoRunRequest(ConsoleRequest):
    scenario: str = "normal"
    reset: bool = True


class OwnerPrepareRequest(ConsoleRequest):
    contract_id: str | None = None
    owner: str
    action: str
    params: dict[str, Any] = Field(default_factory=dict)


class OwnerSubmitRequest(ConsoleRequest):
    signed_xdr: str
    expected_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class EscalationRequest(ConsoleRequest):
    agent_id: str = Field(min_length=1, max_length=64)
    merchant_id: str = Field(min_length=1, max_length=64)
    amount_xlm: str = Field(min_length=1, max_length=32)


class EscalationPrepareRequest(ConsoleRequest):
    owner: str = Field(min_length=1, max_length=64)
    contract_id: str | None = Field(default=None, max_length=64)


class EscalationResolveRequest(ConsoleRequest):
    tx_hash: str | None = Field(default=None, max_length=80)
    note: str | None = Field(default=None, max_length=200)


class EscalationDismissRequest(ConsoleRequest):
    note: str | None = Field(default=None, max_length=200)


class CapabilityMintRequest(ConsoleRequest):
    agent_id: str = Field(default="agent-research", min_length=1, max_length=64)
    merchant_id: str = Field(default="merchant-data-api", min_length=1, max_length=64)
    resource: str = Field(default="market-intel", min_length=1, max_length=64)
    task_id: str = Field(default="task-console-001", min_length=1, max_length=64)
    max_amount_xlm: str = Field(default="1.5", min_length=1, max_length=32)
    expiry_offset_ledgers: StrictInt = Field(default=120, ge=1, le=17280)
    label: str | None = Field(default=None, max_length=32)


class CapabilityRedeemRequest(ConsoleRequest):
    amount_xlm: str | None = Field(default=None, max_length=32)
    agent_id: str | None = Field(default=None, max_length=64)
    merchant_id: str | None = Field(default=None, max_length=64)
    attempt_resource: str | None = Field(default=None, max_length=64)
    attempt_max_unit_price_xlm: str | None = Field(default=None, max_length=32)
    intent_hash: str | None = Field(default=None, max_length=64)


class EnableDelegationRequest(ConsoleRequest):
    max_depth: StrictInt = Field(default=2, ge=0, le=3)


class DelegateCapabilityRequest(ConsoleRequest):
    sub_agent_id: str = Field(default="agent-data", min_length=1, max_length=64)
    child_max_amount_xlm: str = Field(default="0.5", min_length=1, max_length=32)
    child_expiry_offset_ledgers: StrictInt | None = Field(default=None, ge=1, le=17280)
    resource: str = Field(default="market-intel", min_length=1, max_length=64)
    task_id: str = Field(default="task-sub-001", min_length=1, max_length=64)
    label: str | None = Field(default=None, max_length=32)


class CircuitBreakerConfigRequest(ConsoleRequest):
    agent_id: str = Field(default="agent-research", min_length=1, max_length=64)
    max_consecutive_denials: StrictInt = Field(default=3, ge=0, le=100)


class CircuitBreakerClearRequest(ConsoleRequest):
    agent_id: str = Field(default="agent-research", min_length=1, max_length=64)


def to_base_units(amount_xlm: str, decimals: int) -> int:
    """Convert a human decimal amount to integer token base units (exact, bounded)."""
    try:
        return amount_to_units(amount_xlm, field="amount_xlm", decimals=decimals, signed=True)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail={"code": exc.code, "detail": exc.detail}) from exc


def _error(status: int, code: str, detail: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "detail": detail})


def _validated_contract(contract_id: str | None) -> str | None:
    """Validate an optional contract_id query value before it reaches Soroban RPC."""
    if contract_id is None or contract_id == "":
        return None
    try:
        return validate_contract_id(contract_id)
    except ValidationError as exc:
        raise _error(400, exc.code, exc.detail) from exc


def _validated_lookup(value: str, field: str) -> str:
    try:
        return validate_lookup_key(value, field=field)
    except ValidationError as exc:
        raise _error(400, exc.code, exc.detail) from exc


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def create_app(
    runtime: SimulationRuntime | TestnetRuntime | None = None,
    *,
    x402_service: MerchantService | None = None,
    x402_config: X402Config | None = None,
    live_service: LiveRpcService | None = None,
    own_merchant: bool = False,
    ui_dist_dir: Path | None = None,
    db_path: str | None = None,
    rehearsal_vault: tuple[str, str] | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app):
        try:
            yield
        finally:
            console.escalations.close()
            if live_service is None:
                console.live.close()
            if (x402_service is None or own_merchant) and console.x402 is not None:
                console.x402.close()

    app = FastAPI(title="SoroFence Console", version="2.0.0", lifespan=lifespan)
    console = ConsoleState(
        runtime=runtime,
        x402_service=x402_service,
        x402_config=x402_config,
        live_service=live_service,
        db_path=db_path,
    )
    app.state.console = console
    dist_dir = Path(ui_dist_dir) if ui_dist_dir is not None else UI_DIST_DIR

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Do not echo the submitted value (including signed XDR) or exception context.
        errors = [{"loc": e["loc"], "type": e["type"], "msg": e["msg"]} for e in exc.errors()]
        try:
            return JSONResponse(status_code=422, content={"detail": errors})
        except UnicodeEncodeError:
            # Invalid Unicode can occur in a field name as well as in a value.
            return JSONResponse(status_code=422, content={"detail": [
                {"loc": ["body"], "type": "string_unicode", "msg": "Expected valid Unicode"}
            ]})

    # Optional API-token protection for state-changing requests. Off by default
    # (local demo); set SOROFENCE_API_TOKEN when the console is exposed and send
    # the token in an `X-API-Token` header or `Authorization: Bearer <token>`.
    @app.middleware("http")
    async def api_token_guard(request: Request, call_next):
        force_read = (request.method == "GET" and request.url.path.startswith("/api/live/")
                      and request.query_params.get("refresh", "").lower() in {"1", "true", "on", "yes", "y", "t"})
        if (force_read or request.method in ("POST", "PUT", "PATCH", "DELETE")) and request.url.path.startswith("/api/"):
            expected = setting("API_TOKEN", "").strip()
            if expected:
                supplied = request.headers.get("x-api-token", "").strip()
                if not supplied:
                    authorization = request.headers.get("authorization", "").strip()
                    if authorization.lower().startswith("bearer "):
                        supplied = authorization[7:].strip()
                if not supplied or not secrets.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                    return JSONResponse(
                        status_code=401,
                        content={
                            "detail": {
                                "code": "unauthorized",
                                "detail": "missing or invalid API token (X-API-Token header or Authorization: Bearer)",
                            }
                        },
                    )
        return await call_next(request)

    # The hosted UI is same-origin. Only the two local console URLs need cross-origin access.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:8787", "http://localhost:8787"],
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=[*ALLOW_HEADERS.split(", "), "Authorization", "X-API-Token", "X-Delivery-Key"],
        expose_headers=[h.strip() for h in EXPOSE_HEADERS.split(",")],
    )

    # ------------------------------------------------------------------ UI

    @app.get("/", include_in_schema=False)
    @app.get("/index.html", include_in_schema=False)
    def index():
        index_file = dist_dir / "index.html"
        if not index_file.exists():
            return JSONResponse(
                status_code=503,
                content={
                    "error": "ui_not_built",
                    "detail": "console/ui/dist is missing; run `npm ci --ignore-scripts && npm run build` in console/ui",
                },
            )
        return FileResponse(index_file)

    assets_mounted = (dist_dir / "assets").is_dir()
    if assets_mounted:
        app.mount("/assets", StaticFiles(directory=dist_dir / "assets"), name="assets")
    if (dist_dir / "favicon.svg").exists():

        @app.get("/favicon.svg", include_in_schema=False)
        def favicon():
            return FileResponse(dist_dir / "favicon.svg")

    # ------------------------------------------------------------------ core API

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        x402 = console.x402
        return {
            "status": "ok",
            "auth_required": bool(setting("API_TOKEN", "").strip()),
            "mode": console.runtime.mode,
            "parity": {"total": console.parity["total"], "passed": console.parity["passed"]},
            "x402": (
                {
                    "source": x402.config.source,
                    "contract_id": x402.config.contract_id,
                    "resources": len(x402.config.resources),
                }
                if x402 is not None
                else None
            ),
            "live_contract_id": default_live_contract(),
        }

    @app.get("/api/ready")
    def ready(response: Response) -> dict[str, Any]:
        checks = {
            "ui": assets_mounted and ui_ready(dist_dir),
            "parity": parity_ready(console.parity),
        }
        available = all(checks.values())
        if not available:
            response.status_code = 503
        return {"status": "ready" if available else "not_ready", "mode": console.runtime.mode, "checks": checks}

    @app.get("/api/state")
    def get_state() -> dict[str, Any]:
        runtime = console.runtime
        meta = console.meta()
        if isinstance(runtime, SimulationRuntime):
            submission = load_submission_evidence()
        else:
            submission = runtime.evidence
        rehearsal = load_rehearsal_evidence()
        parity_info = {
            "total": console.parity["total"],
            "passed": console.parity["passed"],
            "expected": EXPECTED_PARITY_TOTAL,
            "ready": parity_ready(console.parity),
            "source": "shared/parity_vectors.json",
        }
        x402 = console.x402
        return {
            "mode": runtime.mode,
            "title": meta["title"],
            "title_ko": meta["title_ko"],
            "token": meta["token"],
            "owner": meta["owner"],
            "state": runtime.state_view(),
            "decisions": runtime.decisions(),
            "quorum_timeline": quorum_timeline(),
            "recovery_timeline": quorum_timeline(single_report=True),
            "parity": parity_info,
            "evidence": summarize_evidence(submission),
            "rehearsal": summarize_evidence(rehearsal) if rehearsal else {"status": "NONE"},
            "deployments": list_deployments(),
            "default_live_contract": default_live_contract(),
            "x402": (
                {
                    "source": x402.config.source,
                    "contract_id": x402.config.contract_id,
                    "resources": len(x402.config.resources),
                }
                if x402 is not None
                else None
            ),
            "guardlint_targets": sorted(SCAN_TARGETS.keys()),
        }

    @app.post("/api/preflight")
    def preflight(req: PreflightRequest) -> dict[str, Any]:
        decimals = int(console.meta()["token"].get("decimals", 7))
        amount = to_base_units(req.amount_xlm, decimals)
        with console.lock:
            try:
                decision = console.runtime.preflight(req.agent_id, req.merchant_id, amount)
            except (KeyError, ValueError) as exc:
                raise _error(400, "invalid_request", str(exc)) from exc
        return {
            "agent_id": req.agent_id,
            "merchant_id": req.merchant_id,
            "amount": str(amount),
            "amount_xlm": format_xlm(amount, decimals),
            "decision": decision.to_dict(),
            "authority": "off-chain mirror (recorded testnet snapshot)" if console.runtime.mode == "testnet" else "off-chain mirror (simulation)",
        }

    @app.post("/api/reset")
    def reset() -> dict[str, Any]:
        with console.lock:
            state = console.runtime.reset()
        return {"state": state, "mode": console.runtime.mode}

    @app.get("/api/scan")
    def scan(target: str = Query("contract")) -> dict[str, Any]:
        try:
            return console.scan(target)
        except KeyError as exc:
            raise _error(404, "unknown_scan_target", f"unknown scan target: {target} (use {sorted(SCAN_TARGETS)})") from exc

    @app.get("/api/parity")
    def parity() -> dict[str, Any]:
        return {
            "total": console.parity["total"],
            "passed": console.parity["passed"],
            "failed": console.parity["failed"],
        }

    # ------------------------------------------------------------------ live RPC

    @app.get("/api/live/status")
    def live_status(
        contract_id: str | None = Query(None, max_length=64),
        refresh: bool = Query(False),
    ) -> dict[str, Any]:
        return console.live.status(_validated_contract(contract_id), force=refresh)

    @app.get("/api/live/events")
    def live_events(
        contract_id: str | None = Query(None, max_length=64),
        limit: int = Query(25, ge=1, le=100),
        refresh: bool = Query(False),
    ) -> dict[str, Any]:
        return console.live.events(_validated_contract(contract_id), limit=limit, force=refresh)

    @app.get("/api/live/agent")
    def live_agent(
        agent: str = Query(..., max_length=64),
        contract_id: str | None = Query(None, max_length=64),
        refresh: bool = Query(False),
    ) -> dict[str, Any]:
        return console.live.agent(_validated_contract(contract_id), _validated_lookup(agent, "agent"), force=refresh)

    @app.get("/api/live/preview")
    def live_preview(
        agent: str = Query(..., max_length=64),
        merchant: str = Query(..., max_length=64),
        amount_xlm: str = Query(..., max_length=32),
        contract_id: str | None = Query(None, max_length=64),
    ) -> dict[str, Any]:
        return console.live.preview(
            _validated_contract(contract_id),
            _validated_lookup(agent, "agent"),
            _validated_lookup(merchant, "merchant"),
            amount_xlm,
        )

    # ------------------------------------------------------------------ x402

    if console.x402 is not None:
        app.include_router(build_x402_router(console.x402))

    @app.get("/api/x402/catalog")
    def x402_catalog() -> dict[str, Any]:
        service = console.x402
        if service is None:
            return {"available": False, "resources": [], "scenarios": list(SCENARIOS)}
        session = None
        scenarios = (service.config.evidence.get("x402") or {}).get("scenarios") or []
        if scenarios:
            session = {
                "settled": sum(1 for s in scenarios if s.get("http_status") == 200),
                "denied": sum(1 for s in scenarios if s.get("http_status") == 403),
                "replays": sum(len(s.get("replay") or []) for s in scenarios),
                "total": len(scenarios),
            }
        return {
            "available": True,
            **service.config.to_public_dict(),
            "scenarios": list(SCENARIOS),
            "registry": service.state.stats(),
            "session": session,
        }

    @app.get("/api/x402/registry")
    def x402_registry() -> dict[str, Any]:
        service = console.x402
        if service is None:
            return {"available": False}
        return {"available": True, "registry": service.state.stats()}

    @app.post("/api/x402/reset")
    def x402_reset() -> dict[str, Any]:
        service = console.x402
        if service is None:
            raise HTTPException(status_code=503, detail="x402 merchant is not configured")
        service.state.reset()
        return {"ok": True, "registry": service.state.stats()}

    @app.post("/api/x402/demo/run")
    def x402_demo_run(req: DemoRunRequest, request: Request) -> dict[str, Any]:
        service = console.x402
        if service is None:
            raise HTTPException(status_code=503, detail="x402 merchant is not configured (no deployment evidence)")
        if req.scenario not in {s["id"] for s in SCENARIOS}:
            raise HTTPException(status_code=404, detail=f"unknown scenario: {req.scenario}")
        # Replays never reset or populate the live merchant's registry or owner queue.
        with service.state.isolated() as state:
            service = MerchantService(
                service.config, rpc=service.rpc, state=state,
                extra_rpcs=service.verifier.extra_rpcs, require_capability=service.require_capability,
            )
            transport = DirectTransport(service, base_url=str(request.base_url).rstrip("/"))
            try:
                result = run_scenario(
                    transport,
                    service.config,
                    req.scenario,
                    rpc=service.rpc,
                    merchant_service=service,
                    reset_state=req.reset,
                    base_url=str(request.base_url).rstrip("/"),
                )
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            return {"result": result.to_dict(), "registry": service.state.stats()}

    # ------------------------------------------------------------------ owner controls

    @app.post("/api/owner/prepare")
    def owner_prepare(req: OwnerPrepareRequest) -> dict[str, Any]:
        contract_id = req.contract_id or default_live_contract()
        if not contract_id:
            raise _error(503, "no_deployed_contract", "no deployed contract")
        try:
            return prepare_owner_tx(
                contract_id=contract_id,
                owner=req.owner,
                action=req.action,
                params=req.params,
                rpc=console.live.rpc,
                rehearsal_vault=rehearsal_vault,
            )
        except OwnerActionError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/owner/submit")
    def owner_submit(req: OwnerSubmitRequest) -> dict[str, Any]:
        try:
            return submit_signed_tx(
                req.signed_xdr, rpc=console.live.rpc, expected_hash=req.expected_hash,
                rehearsal_vault=rehearsal_vault,
            )
        except OwnerActionError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    # ------------------------------------------------------------------ escalations (owner approval queue)

    @app.get("/api/escalations")
    def escalations_list() -> dict[str, Any]:
        return console.escalations.list_items()

    @app.post("/api/escalations")
    def escalations_submit(req: EscalationRequest) -> dict[str, Any]:
        decimals = int(console.meta()["token"].get("decimals", 7))
        amount = to_base_units(req.amount_xlm, decimals)
        if amount <= 0:
            raise _error(422, "invalid_amount", "amount_xlm must be greater than zero")
        for value, field in ((req.agent_id, "agent_id"), (req.merchant_id, "merchant_id")):
            try:
                validate_lookup_key(value, field=field)
            except ValidationError as exc:
                raise _error(400, exc.code, exc.detail) from exc
        return console.submit_payment_request(req.agent_id, req.merchant_id, amount)

    @app.post("/api/escalations/{item_id}/prepare")
    def escalations_prepare(item_id: str, req: EscalationPrepareRequest) -> dict[str, Any]:
        try:
            item = console.escalations.get(item_id)
        except EscalationError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc
        if item["status"] not in ("open", "prepared"):
            raise _error(409, "escalation_closed", f"escalation item {item_id} is {item['status']}")
        if item.get("analysis_error"):
            raise _error(409, "invalid_policy_snapshot", item["analysis_error"])
        contract_id = item.get("contract_id")
        if not contract_id:
            raise _error(409, "no_deployed_contract", "This request has no deployment. Preview only.")
        if req.contract_id is not None and req.contract_id != contract_id:
            raise _error(409, "contract_mismatch", "The requested vault differs from the recorded proposal.")
        try:
            prepared = prepare_owner_tx(
                contract_id=contract_id,
                owner=req.owner,
                action=item["proposal"]["action"],
                params=item["proposal"]["params"],
                rpc=console.live.rpc,
            )
        except OwnerActionError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc
        prepared_at = int(time.time())
        analysis = analyze_escalation_item(item, now=prepared_at)
        try:
            updated = console.escalations.mark_prepared(
                item_id,
                {
                    "owner": prepared.get("owner"),
                    "contract_id": prepared.get("contract_id"),
                    "method": prepared.get("method"),
                    "summary": prepared.get("summary"),
                    "xdr": prepared.get("xdr"),
                    "prepared_at": prepared_at,
                    "policy_diff": analysis["policy_diff"],
                    "blast_radius": analysis["blast_radius"],
                },
            )
        except EscalationError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc
        return {
            "prepare": prepared,
            "item": updated,
            "policy_diff": analysis["policy_diff"],
            "blast_radius": analysis["blast_radius"],
        }

    @app.post("/api/escalations/{item_id}/resolve")
    def escalations_resolve(item_id: str, req: EscalationResolveRequest) -> dict[str, Any]:
        tx_hash = None
        if req.tx_hash:
            try:
                tx_hash = normalize_tx_hash(req.tx_hash)
            except ValidationError as exc:
                raise _error(400, exc.code, exc.detail) from exc
        try:
            return {"item": console.escalations.resolve(item_id, tx_hash=tx_hash, note=req.note)}
        except EscalationError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/escalations/{item_id}/dismiss")
    def escalations_dismiss(item_id: str, req: EscalationDismissRequest) -> dict[str, Any]:
        try:
            return {"item": console.escalations.dismiss(item_id, note=req.note)}
        except EscalationError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/escalations/reset")
    def escalations_reset() -> dict[str, Any]:
        console.escalations.reset()
        return {"ok": True, **console.escalations.list_items()}

    # ------------------------------------------------------------------ audit receipts

    def audit_status(status: str) -> str:
        if status.lower() not in ALLOWED_STATUS:
            raise _error(400, "invalid_status", "status must be one of " + ", ".join(ALLOWED_STATUS))
        return status.lower()

    @app.get("/api/audit/receipts")
    def audit_receipts(
        status: str = Query("all", max_length=16),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> dict[str, Any]:
        return list_audit_receipts(status=audit_status(status), limit=limit, offset=offset)

    @app.get("/api/audit/export")
    def audit_export(
        format: str = Query("json", max_length=8),
        status: str = Query("all", max_length=16),
    ) -> Response:
        export_format = format.lower()
        if export_format not in ("json", "csv"):
            raise _error(400, "invalid_format", "format must be json or csv")
        status = audit_status(status)
        payload = list_audit_receipts(status=status, limit=None)
        if not payload["available"]:
            raise _error(404, "no_audit_evidence", "no x402 session evidence is available for export")
        suffix = "" if status == "all" else f"-{status}"
        filename = f"sorofence-audit-receipts{suffix}.{export_format}"
        if export_format == "csv":
            body = receipts_to_csv(payload["receipts"])
            return Response(
                content=body,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        return Response(
            content=JSONResponse(content=payload).body,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # ------------------------------------------------------------------ red-team & MCP info

    def _load_live_testnet_results() -> dict[str, Any]:
        return recorded_report(REDTEAM_LIVE_RESULTS_PATH, testnet=True)

    @app.get("/api/redteam")
    def redteam_results() -> dict[str, Any]:
        return {
            **recorded_report(REDTEAM_RESULTS_PATH, testnet=False),
            "live_testnet": _load_live_testnet_results(),
        }

    @app.post("/api/redteam/run")
    def redteam_run() -> dict[str, Any]:
        try:
            from redteam.harness import run_all
        except ImportError as exc:
            raise _error(503, "redteam_unavailable", f"redteam harness is not importable: {exc}") from exc
        report = run_all()
        return {
            "available": True,
            "source": "live run (deterministic fixtures)",
            **report_for_display(report),
            "live_testnet": _load_live_testnet_results(),
        }


    # ------------------------------------------------------------------ Capability lifecycle

    @app.get("/api/capabilities")
    def capabilities_state() -> dict[str, Any]:
        return console.capabilities.state()

    @app.post("/api/capabilities/reset")
    def capabilities_reset() -> dict[str, Any]:
        return {"ok": True, "state": console.capabilities.reset()}

    @app.post("/api/capabilities/mint")
    def capabilities_mint(req: CapabilityMintRequest) -> dict[str, Any]:
        try:
            return console.capabilities.mint(req.model_dump())
        except CapabilityConsoleError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/capabilities/{cap_id}/revoke")
    def capabilities_revoke(cap_id: str) -> dict[str, Any]:
        try:
            return console.capabilities.revoke(cap_id)
        except CapabilityConsoleError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/capabilities/{cap_id}/redeem")
    def capabilities_redeem(cap_id: str, req: CapabilityRedeemRequest) -> dict[str, Any]:
        try:
            return console.capabilities.redeem(cap_id, req.model_dump())
        except CapabilityConsoleError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/capabilities/{cap_id}/enable-delegation")
    def capabilities_enable_delegation(cap_id: str, req: EnableDelegationRequest) -> dict[str, Any]:
        try:
            return console.capabilities.enable_delegation(cap_id, req.max_depth)
        except CapabilityConsoleError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/capabilities/{cap_id}/delegate")
    def capabilities_delegate(cap_id: str, req: DelegateCapabilityRequest) -> dict[str, Any]:
        try:
            return console.capabilities.delegate(cap_id, req.model_dump())
        except CapabilityConsoleError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/circuit-breaker/configure")
    def circuit_breaker_configure(req: CircuitBreakerConfigRequest) -> dict[str, Any]:
        try:
            return console.capabilities.configure_circuit_breaker(req.agent_id, req.max_consecutive_denials)
        except CapabilityConsoleError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/circuit-breaker/clear")
    def circuit_breaker_clear(req: CircuitBreakerClearRequest) -> dict[str, Any]:
        try:
            return console.capabilities.clear_quarantine(req.agent_id)
        except CapabilityConsoleError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.post("/api/capabilities/canary")
    def capabilities_register_canary(req: CapabilityMintRequest) -> dict[str, Any]:
        try:
            return console.capabilities.register_canary(req.model_dump(exclude_unset=True))
        except CapabilityConsoleError as exc:
            raise _error(exc.status, exc.code, exc.detail) from exc

    @app.get("/api/audit-chain/verify")
    def audit_chain_verify() -> dict[str, Any]:
        return console.capabilities.verify_audit_chain_with_tamper_demo()

    @app.get("/api/v10/immune-proof", include_in_schema=False)
    @app.get("/api/evidence/registry")
    def evidence_registry() -> dict[str, Any]:
        return immune_trial()

    @app.get("/api/v9/zk-proof", include_in_schema=False)
    @app.get("/api/evidence/private-budget")
    def evidence_private_budget() -> dict[str, Any]:
        return historical_trial("private-budget-onchain-proof")

    @app.post("/api/v9/zk-prove", include_in_schema=False)
    @app.post("/api/private-budget/prove")
    def private_budget_prove(req: ZkProveRequest | None = None) -> dict[str, Any]:
        import hashlib
        import time as _time

        from sorofence_core.zk_budget import (
            ZK_BIT_WIDTH,
            commit_budget,
            prove_zk_budget_spend,
            verify_zk_budget_proof,
        )

        body = req if req is not None else ZkProveRequest()
        limit_units = body.limit_units
        spent_before_units = body.spent_before_units
        spend_amount_units = body.spend_amount_units

        contract_id = "CAABG4WBOM3A6EHOLWWDPOXX33IV4JKQWP6JVSCPAYIOQ65F6AL2HXI4"
        agent_id = "GCTPY5GHHAAACNJ6MRJZWMJIVXRK2QAHDFWFRJVPI7R67XKXNPWDXHMQ"
        merchant_id = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7"
        intent_hash = hashlib.sha256(
            f"console-zk-demo:{limit_units}:{spent_before_units}:{spend_amount_units}".encode()
        ).digest()
        utc_day = int(_time.time() // 86400)
        limit_commit, blinding = commit_budget(limit_units)
        new_spent = spent_before_units + spend_amount_units

        if new_spent > limit_units:
            return {
                "ok": False,
                "approved": False,
                "reason": "ZkProofInvalid (cannot construct valid 16-bit BN254 range proof for negative remaining budget)",
                "limit_commitment_hex": limit_commit.hex(),
                "bit_width": ZK_BIT_WIDTH,
                "new_spent_units": new_spent,
                "remaining_units": limit_units - new_spent,
                "plaintext_budget_onchain_bytes": 0,
            }

        t0 = _time.perf_counter()
        proof = prove_zk_budget_spend(
            contract=contract_id,
            agent=agent_id,
            merchant=merchant_id,
            intent_hash=intent_hash,
            day=utc_day,
            limit_units=limit_units,
            blinding=blinding,
            spent_before_units=spent_before_units,
            spend_amount_units=spend_amount_units,
        )
        prove_ms = round((_time.perf_counter() - t0) * 1000.0, 1)
        t1 = _time.perf_counter()
        verified = verify_zk_budget_proof(
            contract=contract_id,
            agent=agent_id,
            merchant=merchant_id,
            intent_hash=intent_hash,
            day=utc_day,
            limit_commitment=limit_commit,
            new_spent_units=new_spent,
            proof=proof,
        )
        verify_ms = round((_time.perf_counter() - t1) * 1000.0, 1)
        return {
            "ok": True,
            "approved": bool(verified),
            "reason": "VERIFIED (16-bit BN254 CDS Sigma OR-Proof + homomorphic Pedersen check)" if verified else "ZkProofInvalid",
            "limit_commitment_hex": limit_commit.hex(),
            "intent_hash_hex": intent_hash.hex(),
            "bit_width": ZK_BIT_WIDTH,
            "bit0_commit_hex": proof.bits[0].bit_commit.hex(),
            "new_spent_units": new_spent,
            "remaining_units": limit_units - new_spent,
            "prover_ms": prove_ms,
            "verifier_ms": verify_ms,
            "plaintext_budget_onchain_bytes": 0,
        }

    @app.get("/api/v8/onchain-proof", include_in_schema=False)
    @app.get("/api/evidence/passkey")
    def evidence_passkey() -> dict[str, Any]:
        return historical_trial("passkey-onchain-proof")

    @app.get("/api/v7/onchain-proof", include_in_schema=False)
    @app.get("/api/evidence/canary")
    def evidence_canary() -> dict[str, Any]:
        return historical_trial("canary-onchain-proof")

    @app.get("/api/v6/onchain-benchmark", include_in_schema=False)
    @app.get("/api/evidence/capability")
    def evidence_capability() -> dict[str, Any]:
        return historical_trial("capability-onchain-benchmark")

    @app.get("/api/mcp/info")
    def mcp_info() -> dict[str, Any]:
        from orbitguard_mcp.tools import mcp_catalog

        return mcp_catalog()

    return app


def create_session_app() -> FastAPI:
    """Serve an isolated live-session merchant without changing the submitted catalog."""
    path = Path(setting("SESSION_CONFIG"))
    config = X402Config.from_path(path, source="live-testnet")
    if config is None or config.evidence.get("kind") != "x402-session" or config.evidence.get("partial") is not True:
        raise ValueError("Expected an in-progress x402 Testnet session")
    service = MerchantService(config, db_path=":memory:")
    return create_app(x402_service=service, own_merchant=True, db_path=":memory:")


def __getattr__(name: str):
    # Uvicorn resolves console.app:app explicitly. Importing helpers needs no SQLite files.
    if name != "app":
        raise AttributeError(name)
    application = create_app()
    globals()["app"] = application
    return application


def main() -> None:  # pragma: no cover - launched by `orbitguard-console` / `python -m console.app`
    import uvicorn

    host = setting("HOST", "127.0.0.1")
    port = int(setting("PORT", "8787"))
    uvicorn.run(create_app(), host=host, port=port, reload=False)


if __name__ == "__main__":  # pragma: no cover
    main()
