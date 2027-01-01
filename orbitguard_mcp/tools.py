"""Tool implementations for the SoroFence MCP server.

The ten tools cover policy previews, x402 purchases, local capability and
budget examples, recorded registry trials, source checks and audit records.
The tool definitions below describe their arguments and operating modes.

By default none of these tools signs a transaction, submits one, holds a
secret key or moves funds. ``pay_x402`` only reads policy state (dry_run) and
replays an existing settlement proof (rehearsal). Its separate
``mode="live_testnet"`` is explicitly opt-in via ``SOROFENCE_ALLOW_LIVE_TESTNET=1``
and uses throwaway in-memory testnet keys that are discarded on return.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass, replace
from functools import wraps
from pathlib import Path
from typing import Any

from console.audit import list_audit_receipts
from console.evidence import default_live_contract, evidence_for_contract, registry_recording, state_view_from_evidence
from console.preflight import Policy, evaluate_rules
from sorofence_core.capability import Capability, CapabilityError, InMemoryCapabilityLedger
from sorofence_core.intent import Intent, IntentError, intent_diff, intent_for_x402, is_intent_hash
from sorofence_core.zk_budget import ZK_BIT_WIDTH, ZK_MAX_UNITS
from x402_demo.catalog import AGENT_ROLE_BY_ID, MERCHANT_ROLE_BY_ID, X402Config
from x402_demo.protocol import XLM_SAC, build_payment_required, build_requirement
from x402_demo.rpc import DENY_REASONS, RPC_URL, ContractCallError, RpcError, SorobanRpcClient
from x402_demo.validation import (
    ValidationError,
    amount_to_units,
    is_valid_account_id,
    validate_contract_id,
)

from . import SERVER_NAME, SERVER_TITLE, __version__
from .config import ROOT as DEFAULT_ROOT
from .config import McpSettings

GUARDLINT_ROOT = DEFAULT_ROOT / "guardlint"
if str(GUARDLINT_ROOT) not in sys.path:
    sys.path.insert(0, str(GUARDLINT_ROOT))

from guardlint.rules import RULES  # noqa: E402
from guardlint.scanner import scan_contract  # noqa: E402

DECIMALS = 7
MAX_SCAN_BYTES = 512 * 1024
MAX_AUDIT_LIMIT = 100
DEFAULT_AUDIT_LIMIT = 20
QUOTE_TTL_SECONDS = 300

SCAN_ALIASES = {
    "orbitguard-policy": "contracts/orbitguard-policy/src/lib.rs",
    "contract": "contracts/orbitguard-policy/src/lib.rs",
    "smart-account": "contracts/sorofence-smart-account/src/lib.rs",
    "sorofence-smart-account": "contracts/sorofence-smart-account/src/lib.rs",
    "zk-budget": "contracts/sorofence-zk-budget/src/lib.rs",
    "sorofence-zk-budget": "contracts/sorofence-zk-budget/src/lib.rs",
    "immune-registry": "contracts/sorofence-immune-registry/src/lib.rs",
    "sorofence-immune-registry": "contracts/sorofence-immune-registry/src/lib.rs",
    "vulnerable-fixture": "guardlint/tests/fixtures/vulnerable_vault/src/lib.rs",
    "vulnerable": "guardlint/tests/fixtures/vulnerable_vault/src/lib.rs",
}


class ToolError(Exception):
    """Tool failure.

    ``protocol`` errors (invalid tool arguments) map to JSON-RPC -32602;
    domain errors (unknown resource, RPC outage) become an ``isError: true``
    tool result so the model can read the reason.
    """

    def __init__(self, code: str, detail: str, *, protocol: bool = False):
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.protocol = protocol


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]
    method: str  # McpToolService method name

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "inputSchema": self.input_schema}


TOOL_DEFINITIONS: tuple[ToolDefinition, ...] = (
    ToolDefinition(
        name="orbitguard_check_policy",
        description=(
            "Check whether a prospective spend (agent, merchant, amount in XLM) would be approved by the SoroFence "
            "policy vault. mode=onchain (default) simulates the deployed contract's preview_spend through Soroban RPC "
            "(read-only, no state change, no signature). mode=snapshot evaluates the off-chain mirror of the contract "
            "rules against the recorded deployment snapshot without network access. Returns approved/denied, the deny "
            "reason, spent_today and daily_remaining."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "agent": {
                    "type": "string",
                    "description": "Stellar account address (G...) or catalog agent id (agent-research, agent-outreach, agent-unknown).",
                },
                "merchant": {
                    "type": "string",
                    "description": "Stellar account address (G...) or catalog merchant id (merchant-data-api, merchant-compute, merchant-email-api, merchant-unlisted).",
                },
                "amount_xlm": {
                    "type": "string",
                    "description": "Amount in XLM as a decimal string with up to 7 fractional digits, e.g. \"1.5\".",
                },
                "mode": {
                    "type": "string",
                    "enum": ["onchain", "snapshot"],
                    "description": "onchain (default): live preview_spend via Soroban RPC. snapshot: offline rule mirror against deployment evidence.",
                },
                "contract_id": {
                    "type": "string",
                    "description": "Optional C... contract id to check against; defaults to the active deployment.",
                },
            },
            "required": ["agent", "merchant", "amount_xlm"],
            "additionalProperties": False,
        },
        method="check_policy",
    ),
    ToolDefinition(
        name="orbitguard_pay_x402",
        description=(
            "Preflight a payment for a priced x402 resource within the agent's policy limits. mode=dry_run (default) "
            "resolves the catalog resource, runs the on-chain preview_spend policy check and returns the 402 "
            "example (nonce, expires_at, amount, payTo). Request a fresh quote from the merchant before paying. "
            "mode=rehearsal also replays the recorded testnet settlement proof through the in-process x402 merchant "
            "verification path (getTransaction + SpendApproved event + replay registry); the proof transaction already "
            "exists on testnet, so no new transaction is created. mode=live_testnet is an explicit opt-in (requires the "
            "SOROFENCE_ALLOW_LIVE_TESTNET=1 environment variable, otherwise refused): it generates ephemeral Friendbot "
            "testnet keypairs in memory, deploys a fresh vault, performs a real on-chain spend settlement and returns "
            "200 OK plus replay 402 results; keys are discarded and never returned."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "resource": {
                    "type": "string",
                    "description": "x402 catalog resource id: market-intel, threat-feed, pulse-query, outreach-draft, bulk-archive, partner-feed, premium-dataset, outreach-send, daily-overflow, pause-probe, wallet-probe.",
                },
                "max_amount_xlm": {
                    "type": "string",
                    "description": "Optional ceiling the caller is willing to pay (XLM decimal). The request is refused if the resource price is higher.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["dry_run", "rehearsal", "live_testnet"],
                    "description": "dry_run (default): policy check and 402 requirement only. rehearsal: replay the recorded settlement proof through merchant verification. live_testnet: explicit opt-in real testnet settlement with ephemeral Friendbot keys (requires SOROFENCE_ALLOW_LIVE_TESTNET=1, otherwise refused).",
                },
                "agent": {
                    "type": "string",
                    "description": "Optional agent id or G... address for dry_run. Rehearsal requires the recorded agent. Omit for live_testnet.",
                },
            },
            "required": ["resource"],
            "additionalProperties": False,
        },
        method="pay_x402",
    ),
    ToolDefinition(
        name="orbitguard_capability",
        description=(
            "Operate the deterministic single-use capability state machine (the executable mirror of the Soroban "
            "spend_with_capability entrypoint). action=mint creates an intent-bound capability from an x402 resource "
            "quote (canonical intent hash), action=inspect shows capability status/nullifier/deny trail, "
            "action=revoke marks a capability revoked, action=redeem runs the exact redemption checks and consumes "
            "the nonce nullifier on approval. Optional attempt_resource / attempt_max_unit_price_xlm / agent / merchant "
            "overrides let the caller simulate an intent swap, cross-agent hijack or merchant swap and get the "
            "deterministic deny reason (IntentMismatch, CapabilityReplayed, CapabilityExpired, CapabilityAgentMismatch, "
            "CapabilityMerchantMismatch, CapabilityAmountExceeds, ...). Runs on a local in-memory ledger: never signs, "
            "submits or moves funds."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["mint", "inspect", "revoke", "redeem"],
                    "description": "mint | inspect | revoke | redeem",
                },
                "cap_id": {
                    "type": "string",
                    "description": "Optional 64-hex capability id; mint generates one when omitted, the other actions default to the last minted capability.",
                },
                "agent": {
                    "type": "string",
                    "description": "Agent address (G...) or catalog id (default agent-research). For redeem it overrides the capability's bound agent to simulate a hijack.",
                },
                "merchant": {
                    "type": "string",
                    "description": "Merchant address (G...) or catalog id (default merchant-data-api). For redeem it overrides the capability's bound merchant.",
                },
                "resource": {
                    "type": "string",
                    "description": "x402 resource id the intent buys (default market-intel).",
                },
                "task_id": {
                    "type": "string",
                    "description": "One order per task ID, including after use or revocation (default mcp-task-001).",
                },
                "max_amount_xlm": {
                    "type": "string",
                    "description": "mint: authorized maximum amount in XLM decimal (default 1.5). redeem: amount to redeem (default the capability max).",
                },
                "amount_xlm": {
                    "type": "string",
                    "description": "redeem only: amount to redeem in XLM decimal (default the capability max_amount).",
                },
                "expiry_offset_ledgers": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 17280,
                    "description": "mint only: ledgers from now until expiry (default 100).",
                },
                "attempt_resource": {
                    "type": "string",
                    "description": "redeem only: swap the intent resource before redemption to prove IntentMismatch.",
                },
                "attempt_max_unit_price_xlm": {
                    "type": "string",
                    "description": "redeem only: swap the intent max_unit_price (XLM decimal) before redemption to prove IntentMismatch.",
                },
                "intent_hash": {
                    "type": "string",
                    "description": "redeem only: raw 64-hex intent_hash override (advanced; normally use attempt_* overrides).",
                },
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        method="capability",
    ),
    ToolDefinition(
        name="orbitguard_capability_redteam",
        description=(
            "Run the deterministic capability / nullifier / intent-binding red-team scenarios (RT-12 same-merchant "
            "intent swap, RT-13 double-spend nonce replay, RT-14 expired capability, RT-15 cross-agent hijack and "
            "merchant-binding swap, RT-16 amount tamper under the vault policy limit) against the real state machine "
            "and return each outcome (blocked/bypassed), observed reason and evidence. No network, no signing."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": ["all", "RT-12", "RT-13", "RT-14", "RT-15", "RT-16"],
                    "description": "Run one scenario id or 'all' (default all).",
                },
            },
            "additionalProperties": False,
        },
        method="capability_redteam",
    ),
    ToolDefinition(
        name="orbitguard_scan_contract",
        description=(
            "Run GuardLint, the 20-rule static analyzer for Soroban Rust contracts (including OG015–OG020 for "
            "capability nullifiers, expiry, intent binding, A2A delegation conservation, and CAP-0046-11 __check_auth "
            "safety and Merkle proof structure), and return findings, the 0-100 risk score and the letter grade. target accepts 'orbitguard-policy', "
            "'smart-account', 'vulnerable-fixture', or any repository-relative .rs file inside this repository."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "'orbitguard-policy', 'smart-account', 'vulnerable-fixture', or a repository-relative .rs path.",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Optional minimum severity to include in the returned findings (default low = all).",
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
        method="scan_contract",
    ),
    ToolDefinition(
        name="orbitguard_get_audit_log",
        description=(
            "Return verified x402 settlement receipts and on-chain SpendApproved/SpendDenied decisions recorded in the "
            "testnet deployment evidence: tx hash, ledger, explorer URL, resource, agent, merchant, amount, nonce, "
            "outcome, deny reason, verification checks and replay attempts blocked."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "outcome": {
                    "type": "string",
                    "enum": ["all", "settled", "denied"],
                    "description": "Filter receipts by outcome (default all).",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_AUDIT_LIMIT,
                    "description": f"Maximum receipts to return (1-{MAX_AUDIT_LIMIT}, default {DEFAULT_AUDIT_LIMIT}).",
                },
            },
            "additionalProperties": False,
        },
        method="get_audit_log",
    ),
    ToolDefinition(
        name="orbitguard_delegate_capability",
        description=(
            "Operate SoroFence budget-conserving A2A capability sub-delegation on the local deterministic "
            "ledger mirror: action=enable opts a root capability into delegation up to max_depth (<=3), "
            "action=delegate carves an attenuated child capability out of parent.max_amount (zero authority inflation), "
            "action=inspect returns lineage and remaining budget, action=revoke_root demonstrates the O(depth<=3) "
            "cascading kill-switch. No signing, no chain transaction."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["enable", "delegate", "inspect", "revoke_root"],
                    "description": "enable | delegate | inspect | revoke_root",
                },
                "parent_cap_id": {
                    "type": "string",
                    "description": "64-hex parent capability id (defaults to the last minted capability).",
                },
                "sub_agent": {
                    "type": "string",
                    "description": "Sub-agent address (G...) or catalog id (default agent-outreach) for delegate.",
                },
                "child_max_amount_xlm": {
                    "type": "string",
                    "description": "Child capability cap in XLM decimal (carved out of parent.max_amount).",
                },
                "max_depth": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 3,
                    "description": "Maximum A2A delegation depth (0-3, default 2) for enable.",
                },
                "expiry_offset_ledgers": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 17280,
                    "description": "Child expiry offset in ledgers from current ledger (default 50, capped at parent expiry).",
                },
                "resource": {
                    "type": "string",
                    "description": "Resource bound to the child intent hash (default market-intel).",
                },
                "task_id": {
                    "type": "string",
                    "description": "Task id bound to the child intent hash (default mcp-subtask-001).",
                },
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        method="delegate_capability",
    ),
    ToolDefinition(
        name="orbitguard_active_defense",
        description=(
            "Operate SoroFence active defense primitives on the deterministic ledger mirror: "
            "action=configure_breaker enables or disables the simulated circuit breaker, "
            "action=clear_quarantine releases a quarantined agent, action=register_canary plants a simulated decoy "
            "canary capability trap, action=probe_canary simulates a compromised agent touching a canary (0 XLM "
            "transferred + instant quarantine), action=verify_audit_chain recomputes the "
            "SHA-256 audit hash-chain, and action=status summarizes all breakers, canaries, and audit head."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "status",
                        "configure_breaker",
                        "clear_quarantine",
                        "register_canary",
                        "probe_canary",
                        "verify_audit_chain",
                    ],
                    "description": "status | configure_breaker | clear_quarantine | register_canary | probe_canary | verify_audit_chain",
                },
                "agent": {
                    "type": "string",
                    "description": "Agent address (G...) or catalog id (default agent-research).",
                },
                "max_consecutive_denials": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Circuit-breaker consecutive denial threshold (0 disables, default 3).",
                },
                "cap_id": {
                    "type": "string",
                    "description": "Optional 64-hex canary capability id.",
                },
                "merchant": {
                    "type": "string",
                    "description": "Merchant address or catalog id for register_canary (default merchant-data-api).",
                },
                "amount_xlm": {
                    "type": "string",
                    "description": "Amount in XLM decimal for canary registration or probe (default 1.0).",
                },
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        method="active_defense",
    ),
    ToolDefinition(
        name="orbitguard_zk_budget_prove",
        description=(
            "Locally simulate a budget check. No payment is submitted. Read approved for the decision. "
            f"Generate and verify a BN254 {ZK_BIT_WIDTH}-bit CDS Sigma OR-Proof "
            "proving spent + amount <= hidden_daily_limit with 0 bytes of plaintext daily budget on-chain "
            "(matching SoroFenceZKBudget)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "limit_units": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": ZK_MAX_UNITS,
                    "description": "Hidden daily budget in units (default 100 = 10.0 XLM at 0.1 XLM/unit).",
                },
                "spent_before_units": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": ZK_MAX_UNITS,
                    "description": "Units already spent today (default 40 = 4.0 XLM).",
                },
                "spend_amount_units": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": ZK_MAX_UNITS,
                    "description": "Requested spend in units (default 50 = 5.0 XLM).",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
        method="zk_budget_prove",
    ),
    ToolDefinition(
        name="orbitguard_immune_check",
        description=(
            "Read a recorded Stellar Testnet registry trial offline. Returns the selected registry, recorded "
            "ledger range and whether the recorded merchant matches the supplied target when known. "
            "The target hash is deterministic. No live block status is queried."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Merchant Stellar address (G...) or catalog id (default merchant-data-api).",
                },
                "registry_id": {
                    "type": "string",
                    "description": "Optional recorded registry contract ID. Defaults to the single-report recovery trial.",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
        method="immune_check",
    ),
)

TOOLS_BY_NAME = {tool.name: tool for tool in TOOL_DEFINITIONS}


def tool_definitions() -> list[dict[str, Any]]:
    """MCP ``tools/list`` entries."""
    return [tool.to_dict() for tool in TOOL_DEFINITIONS]


def _launch_config(command: str, directory: str, data_root: str | None) -> dict[str, Any]:
    env = {"PYTHONPATH": directory}
    if data_root is not None:
        env["SOROFENCE_ROOT"] = data_root
    return {
        "mcpServers": {
            SERVER_NAME: {
                "command": command,
                "args": ["-m", "orbitguard_mcp"],
                "cwd": directory,
                "env": env,
            }
        }
    }


def client_config(root: Path | None = None) -> dict[str, Any]:
    """Local CLI only. Launch with the current interpreter even if the client ignores cwd."""
    return _launch_config(sys.executable, str(DEFAULT_ROOT), str(root.resolve()) if root is not None else None)


def mcp_catalog() -> dict[str, Any]:
    """Public description of the MCP server for the console integration screen."""
    example = "/absolute/path/to/sorofence"
    return {
        "server": {
            "name": SERVER_NAME,
            "title": SERVER_TITLE,
            "version": __version__,
            "transport": "stdio",
            "protocol": "JSON-RPC 2.0 (MCP 2025-06-18, 2025-03-26, 2024-11-05)",
            "entry_point": "orbitguard-mcp",
            "command": "python -m orbitguard_mcp",
            "package": "orbitguard_mcp",
            "module_path": "orbitguard_mcp/server.py",
        },
        "safety_scope": "Default modes only. The opt-in live_testnet purchase signs and submits with ephemeral Testnet keys.",
        "safety": {
            "signs_transactions": False,
            "submits_transactions": False,
            "moves_funds": False,
            "holds_keys": False,
        },
        "tools": tool_definitions(),
        "configs": {
            name: _launch_config("python3", example, example)
            for name in ("claude_desktop", "cursor")
        },
    }


def _xlm_to_units(text: Any, field: str = "amount_xlm") -> int:
    try:
        return amount_to_units(text, field=field, decimals=DECIMALS)
    except ValidationError as exc:
        raise ToolError(exc.code, exc.detail, protocol=True) from exc


def _format_units(base_units: int | str) -> str:
    value = int(base_units)
    factor = 10**DECIMALS
    whole, frac = divmod(abs(value), factor)
    frac_text = str(frac).rjust(DECIMALS, "0").rstrip("0")
    return f"{'-' if value < 0 else ''}{whole}{'.' + frac_text if frac_text else ''}"


def _error_result(code: str, detail: str, extra: dict[str, Any] | None = None) -> tuple[dict[str, Any], str]:
    payload: dict[str, Any] = {"ok": False, "error": code, "detail": detail}
    if extra:
        payload.update(extra)
    return payload, f"error {code}: {detail}"


def _serialized_ledger_call(method):
    """Keep order checks, ledger changes and intent indexing in one local critical section."""
    @wraps(method)
    def call(self, args):
        with self._ledger_lock:
            return method(self, args)
    return call


class McpToolService:
    """MCP tool implementations for the configured deployment."""

    def __init__(self, settings: McpSettings | None = None, *, rpc: Any | None = None):
        self.settings = settings or McpSettings.from_env()
        self.root = Path(self.settings.root)
        self._rpc = rpc
        self._capability_ledger: InMemoryCapabilityLedger | None = None
        self._capability_intents: dict[str, Intent] = {}
        self._ledger_lock = threading.Lock()
        self._capability_counter = 0
        self._last_capability_id: str | None = None

    # -- shared helpers ---------------------------------------------------

    @property
    def rpc(self) -> SorobanRpcClient:
        if self._rpc is None:
            self._rpc = SorobanRpcClient(self.settings.rpc_url or RPC_URL)
        return self._rpc

    def _config(self) -> X402Config | None:
        return X402Config.load_default(self.root)

    def _default_contract(self) -> str | None:
        if self.settings.contract_id:
            return self.settings.contract_id
        config = self._config()
        if config is not None and config.contract_id:
            return config.contract_id
        return default_live_contract(root=self.root)

    def _accounts_for(self, contract_id: str | None) -> dict[str, str]:
        """Account table of the deployment that owns ``contract_id`` (default config fallback)."""
        evidence = evidence_for_contract(contract_id, root=self.root) if contract_id else None
        if evidence and evidence.get("accounts"):
            return dict(evidence["accounts"])
        config = self._config()
        return dict(config.accounts) if config is not None else {}

    def _resolve_account(self, value: str, *, kind: str, accounts: dict[str, str] | None = None) -> str:
        """Resolve a G... address or a catalog id (agent-research / merchant-data-api)."""
        if accounts is None:
            config = self._config()
            accounts = dict(config.accounts) if config is not None else {}
        if is_valid_account_id(value):
            return value
        if kind == "agent":
            if not accounts:
                config = self._config()
                resolved = config.agent_address(value) if config is not None else None
                if resolved:
                    return resolved
            role = AGENT_ROLE_BY_ID.get(value)
            if role and accounts.get(role):
                return accounts[role]
        elif kind == "merchant":
            role = MERCHANT_ROLE_BY_ID.get(value)
            if role and accounts.get(role):
                return accounts[role]
        raise ToolError(
            "unknown_" + kind,
            f"unknown {kind} '{value}': expected a Stellar account address (G...) or a catalog {kind} id",
            protocol=True,
        )

    # -- tool: orbitguard_check_policy ------------------------------------

    def check_policy(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        amount = _xlm_to_units(args["amount_xlm"])
        if amount <= 0:
            raise ToolError("invalid_amount", "amount_xlm must be greater than zero", protocol=True)
        mode = str(args.get("mode") or "onchain")
        contract_id = args.get("contract_id") or self._default_contract()
        if not contract_id:
            return _error_result("no_deployed_contract", "no deployed contract id is available; pass contract_id")
        try:
            contract_id = validate_contract_id(contract_id)
        except ValidationError as exc:
            raise ToolError("invalid_contract_id", exc.detail, protocol=True) from exc
        # Resolve ids against the accounts table of the deployment being queried
        # (not the default deployment when contract_id names another one).
        accounts = self._accounts_for(contract_id)
        agent = self._resolve_account(str(args["agent"]), kind="agent", accounts=accounts)
        merchant = self._resolve_account(str(args["merchant"]), kind="merchant", accounts=accounts)

        if mode == "snapshot":
            return self._check_snapshot(contract_id, agent, merchant, amount)
        if mode != "onchain":
            raise ToolError("invalid_mode", "mode must be onchain or snapshot", protocol=True)
        try:
            receipt = self.rpc.preview_spend(contract_id, agent, merchant, amount)
        except (RpcError, ContractCallError):
            return _error_result(
                "rpc_unavailable",
                "preview_spend simulation unavailable",
                {"contract_id": contract_id, "hint": "use mode=snapshot to evaluate the recorded deployment snapshot offline"},
            )
        structured = {
            "ok": True,
            "mode": "onchain",
            "authority": "on-chain preview_spend (simulateTransaction, no state change)",
            "contract_id": contract_id,
            "agent": agent,
            "merchant": merchant,
            "amount": str(amount),
            "amount_xlm": _format_units(amount),
            "approved": bool(receipt["approved"]),
            "reason": receipt["reason"],
            "spent_today": str(receipt["spent_today"]),
            "daily_remaining": str(receipt["daily_remaining"]),
            "day": receipt["day"],
            "deny_reasons": list(DENY_REASONS),
        }
        verdict = "APPROVED" if structured["approved"] else f"DENIED ({structured['reason']})"
        text = (
            f"{verdict} · {_format_units(amount)} XLM from {agent[:6]}… to {merchant[:6]}… on {contract_id[:8]}…\n"
            f"spent_today {_format_units(structured['spent_today'])} XLM · "
            f"daily_remaining {_format_units(structured['daily_remaining'])} XLM · day {structured['day']}\n"
            f"authority: on-chain preview_spend (read-only simulation)"
        )
        return structured, text

    def _check_snapshot(self, contract_id: str, agent: str, merchant: str, amount: int) -> tuple[dict[str, Any], str]:
        evidence = evidence_for_contract(contract_id, root=self.root)
        snapshot = state_view_from_evidence(evidence) if evidence else None
        if snapshot is None:
            return _error_result(
                "no_snapshot",
                f"no recorded deployment snapshot for contract {contract_id}",
            )
        agent_entry = next(
            (a for a in snapshot.get("agents") or [] if a.get("address") == agent or a.get("id") == agent),
            None,
        )
        policy_raw = (agent_entry or {}).get("policy")
        # Evidence snapshots carry merchant ids in allowed_merchants; map them to addresses
        # with the accounts table of the *matching deployment* first (an address table from
        # a different deployment would not contain those merchant addresses).
        config = self._config()
        accounts = dict((evidence or {}).get("accounts") or {})
        if not accounts and config is not None:
            accounts = dict(config.accounts or {})
        policy: Policy | None = None
        if isinstance(policy_raw, dict):
            try:
                policy = Policy.from_dict(policy_raw)
            except (KeyError, ValueError, TypeError):
                return _error_result("invalid_snapshot", "Invalid recorded agent policy")
            policy = replace(policy, allowed_merchants=tuple(
                accounts.get(MERCHANT_ROLE_BY_ID.get(entry), entry) for entry in policy.allowed_merchants
            ))
        spent_today = int(str((agent_entry or {}).get("spent_today", "0")) or 0)
        decision = evaluate_rules(
            paused=bool(snapshot.get("paused", False)),
            policy=policy,
            spent_day=int((agent_entry or {}).get("day", snapshot.get("day", 0)) or 0),
            spent_today=spent_today,
            vault_balance=int(str(snapshot.get("vault_balance", "0")) or 0),
            now=int(snapshot.get("now", 0) or 0),
            merchant=merchant,
            amount=amount,
        )
        structured = {
            "ok": True,
            "mode": "snapshot",
            "authority": "off-chain rule mirror (evaluate_rules) against the recorded deployment snapshot",
            "contract_id": contract_id,
            "agent": agent,
            "merchant": merchant,
            "amount": str(amount),
            "amount_xlm": _format_units(amount),
            "approved": decision.approved,
            "reason": decision.reason,
            "spent_today": str(decision.spent_today),
            "daily_remaining": str(decision.daily_remaining),
            "day": decision.day,
            "deny_reasons": list(DENY_REASONS),
        }
        verdict = "APPROVED" if decision.approved else f"DENIED ({decision.reason})"
        text = (
            f"{verdict} · {_format_units(amount)} XLM (offline snapshot of {contract_id[:8]}…)\n"
            f"spent_today {_format_units(decision.spent_today)} XLM · "
            f"daily_remaining {_format_units(decision.daily_remaining)} XLM · day {decision.day}"
        )
        return structured, text

    # -- tool: orbitguard_pay_x402 ----------------------------------------

    def pay_x402(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        resource_id = str(args["resource"])
        mode = str(args.get("mode") or "dry_run")
        if mode not in ("dry_run", "rehearsal", "live_testnet"):
            raise ToolError("invalid_mode", "mode must be dry_run, rehearsal or live_testnet", protocol=True)
        config = self._config()
        if mode == "live_testnet":
            return self._pay_x402_live_testnet(args, resource_id, config)
        if config is None or not config.contract_id:
            return _error_result("no_evidence", "no x402 deployment evidence is available in deploy/")
        bound = config.by_id.get(resource_id)
        if bound is None:
            return _error_result(
                "unknown_resource",
                f"no x402 resource named '{resource_id}'",
                {"resources": sorted(config.by_id)},
            )
        spec = bound.spec
        agent_id = str(args.get("agent") or spec.agent_id)
        agent_address = config.agent_address(agent_id)
        if not agent_address:
            raise ToolError("unknown_agent", f"unknown agent '{agent_id}'", protocol=True)
        same_agent = agent_address == config.agent_address(spec.agent_id)
        if mode == "rehearsal" and not same_agent:
            return _error_result("agent_mismatch", "Rehearsal requires the recorded buyer. Use dry_run for another agent.")
        if not bound.merchant_address:
            return _error_result("unknown_merchant", "This deployment has no address for the selected merchant.")
        amount = int(spec.amount)
        max_units: int | None = None
        if args.get("max_amount_xlm") is not None:
            max_units = _xlm_to_units(args["max_amount_xlm"], field="max_amount_xlm")

        steps: list[dict[str, Any]] = []
        steps.append(
            {
                "step": "resolve",
                "ok": True,
                "detail": f"{spec.id} → {spec.amount_xlm} XLM to {spec.merchant_id} ({bound.merchant_address[:8]}…)",
            }
        )
        within_ceiling = True
        if max_units is not None and amount > max_units:
            within_ceiling = False
            steps.append(
                {
                    "step": "client_ceiling",
                    "ok": False,
                    "detail": f"price {spec.amount_xlm} XLM exceeds max_amount_xlm {_format_units(max_units)} XLM",
                }
            )
        else:
            if max_units is not None:
                steps.append({"step": "client_ceiling", "ok": True, "detail": f"price within ceiling {_format_units(max_units)} XLM"})

        # Policy check: live preview_spend through Soroban RPC when an address pair is known.
        policy_receipt: dict[str, Any] | None = None
        policy_authority = ""
        if within_ceiling:
            try:
                policy_receipt = self.rpc.preview_spend(config.contract_id, agent_address, bound.merchant_address, amount)
                policy_authority = "on-chain preview_spend (simulateTransaction, no state change)"
            except (RpcError, ContractCallError) as exc:
                policy_authority = f"unavailable ({type(exc).__name__})"
                steps.append({"step": "policy_preflight", "ok": False, "detail": "preview_spend simulation unavailable"})
        if policy_receipt is not None:
            steps.append(
                {
                    "step": "policy_preflight",
                    "ok": bool(policy_receipt["approved"]),
                    "detail": (
                        f"approved · spent_today {policy_receipt['spent_today']} · daily_remaining {policy_receipt['daily_remaining']}"
                        if policy_receipt["approved"]
                        else f"denied · {policy_receipt['reason']}"
                    ),
                }
            )

        now = int(time.time())
        nonce = secrets.token_hex(16)
        requirement = build_requirement(
            amount=spec.amount,
            pay_to=bound.merchant_address,
            contract_id=config.contract_id,
            nonce=nonce,
            expires_at=now + QUOTE_TTL_SECONDS,
            merchant_id=spec.merchant_id,
            max_timeout_seconds=QUOTE_TTL_SECONDS,
        )
        payment_required = build_payment_required(
            resource_url=f"http://127.0.0.1:8787{spec.path}",
            resource_id=spec.id,
            description=spec.description,
            requirement=requirement,
        )

        approved = within_ceiling and bool(policy_receipt and policy_receipt["approved"])
        reason = "None"
        if not within_ceiling:
            reason = "AgentCeilingExceeded"
        elif policy_receipt is None:
            reason = "PolicyUnavailable"
        elif not policy_receipt["approved"]:
            reason = str(policy_receipt["reason"])

        structured: dict[str, Any] = {
            "ok": True,
            "mode": mode,
            "signed": False,
            "funds_moved": "0",
            "approved": approved,
            "reason": reason,
            "resource": {
                "id": spec.id,
                "path": spec.path,
                "title": spec.title,
                "merchant_id": spec.merchant_id,
                "merchant_address": bound.merchant_address,
                "amount": str(amount),
                "amount_xlm": spec.amount_xlm,
                "agent_id": agent_id,
                "agent_address": agent_address,
                "proof_tx": bound.proof_tx if same_agent else None,
            },
            "policy_receipt": policy_receipt,
            "policy_authority": policy_authority,
            "requirement": requirement,
            "payment_required": payment_required,
            "nonce_ttl_seconds": QUOTE_TTL_SECONDS,
            "steps": steps,
            "note": (
                "No new transaction was signed or submitted. The example quote is generated locally. "
                "Request a fresh quote from the merchant before paying."
            ),
        }

        if mode == "rehearsal" and within_ceiling:
            from x402_demo.agent import SCENARIO_BY_RESOURCE

            scenario_id = SCENARIO_BY_RESOURCE.get(spec.id)
            if scenario_id is None:
                steps.append({"step": "rehearsal", "ok": False, "detail": "no recorded scenario for this resource"})
            else:
                rehearsal = self._run_rehearsal(config, scenario_id)
                structured["rehearsal"] = rehearsal
                steps.append(
                    {
                        "step": "rehearsal",
                        "ok": rehearsal.get("matches_expected", False),
                        "detail": rehearsal.get("error") or (
                            f"recorded settlement proof replayed · HTTP {rehearsal.get('http_status')} · {rehearsal.get('code')}"
                        ),
                    }
                )

        if reason == "PolicyUnavailable":
            verdict = "PREFLIGHT UNAVAILABLE (no policy decision)"
        else:
            verdict = "PREFLIGHT APPROVED" if approved else f"BLOCKED ({reason})"
        text = (
            f"{verdict} · {spec.id} · {spec.amount_xlm} XLM · agent {agent_id} → {spec.merchant_id}\n"
            f"mode={mode} · signed=false · funds_moved=0 · policy: {policy_authority or 'not evaluated'}\n"
            f"Local 402 example only · nonce {nonce[:12]}… · expires_at {requirement['extra']['expires_at']} · "
            f"payTo {bound.merchant_address}\n"
            + ("\n".join(f"- [{'ok' if s['ok'] else 'fail'}] {s['step']}: {s['detail']}" for s in steps))
        )
        return structured, text

    def _pay_x402_live_testnet(
        self, args: dict[str, Any], resource_id: str, config: X402Config | None
    ) -> tuple[dict[str, Any], str]:
        """Explicit opt-in: settle one real Stellar Testnet payment with throwaway keys."""
        if os.environ.get("SOROFENCE_ALLOW_LIVE_TESTNET") != "1":
            return _error_result(
                "live_testnet_disabled",
                "mode=live_testnet is opt-in and disabled by default; set SOROFENCE_ALLOW_LIVE_TESTNET=1 to allow a real "
                "Stellar Testnet settlement with ephemeral Friendbot keys",
                {"resource": resource_id, "mode": "live_testnet"},
            )
        if config is None or not config.contract_id:
            return _error_result("no_evidence", "no x402 deployment evidence is available in deploy/")
        bound = config.by_id.get(resource_id)
        if bound is None:
            return _error_result(
                "unknown_resource",
                f"no x402 resource named '{resource_id}'",
                {"resources": sorted(config.by_id)},
            )
        spec = bound.spec
        if "agent" in args:
            return _error_result("agent_override_unsupported", "The live demo uses a temporary buyer. Omit agent.")
        if not spec.approved:
            return _error_result(
                "unsupported_resource",
                f"resource '{spec.id}' is a deny scenario ({spec.reason}); live_testnet settles an approved resource",
            )
        if args.get("max_amount_xlm") is not None:
            max_units = _xlm_to_units(args["max_amount_xlm"], field="max_amount_xlm")
            if int(spec.amount) > max_units:
                return _error_result(
                    "client_ceiling_exceeded",
                    f"price {spec.amount_xlm} XLM exceeds max_amount_xlm {_format_units(max_units)} XLM",
                )
        from x402_demo.live_testnet import LiveDemoError, run_live_testnet_demo

        wasm_path = self.root / "target" / "wasm32v1-none" / "release" / "orbitguard_policy.wasm"
        try:
            options = {"rpc_url": self.settings.rpc_url} if self.settings.rpc_url else {}
            result = run_live_testnet_demo(spec.id, wasm_path=wasm_path, **options)
        except LiveDemoError as exc:
            return _error_result("live_testnet_failed", exc.detail, {"code": exc.code, "mode": "live_testnet"})
        structured: dict[str, Any] = {
            "ok": bool(result["ok"]),
            "mode": "live_testnet",
            "network": "testnet",
            "signed": True,
            "ephemeral_keys": True,
            # The live runner returns only after a confirmed settlement.
            # Later demo checks may fail without reversing that payment.
            "funds_moved": result["resource"]["amount_xlm"],
            "resource": result["resource"],
            "contract_id": result["contract_id"],
            "settlement_tx": result["settlement_tx"],
            "owner_address": result["owner_address"],
            "http": result["http"],
            "steps": result["steps"],
            "verification_checks": result["verification_checks"],
            "transactions": result["transactions"],
            "elapsed_ms": result["elapsed_ms"],
            "explorer_url": result["settlement_tx"]["explorer"],
            "secret_scan": result["secret_scan"],
            "note": result["note"],
        }
        lines = [
            f"LIVE TESTNET SETTLED · {spec.id} · {structured['funds_moved']} XLM · HTTP "
            + " → ".join(str(row["status"]) for row in result["http"]),
            f"contract {result['contract_id']} · settlement tx {result['settlement_tx']['hash']} "
            f"(ledger {result['settlement_tx']['ledger']})",
        ]
        if not result["ok"]:
            lines.append("Post-settlement checks failed. Payment remains confirmed.")
        lines += [f"- [{'ok' if step['ok'] else 'fail'}] {step['title']}: {step['detail']}" for step in result["steps"]]
        return structured, "\n".join(lines)

    def _run_rehearsal(self, config: X402Config, scenario_id: str) -> dict[str, Any]:
        """Replay a recorded testnet settlement through the in-process merchant."""
        from x402_demo.agent import DirectTransport, run_scenario
        from x402_demo.clock import evidence_replay_clock
        from x402_demo.merchant import MerchantService
        from x402_demo.registry import X402State

        clock = evidence_replay_clock(config.evidence, rpc=self.rpc)
        state = X402State(ttl_seconds=QUOTE_TTL_SECONDS, clock=clock, db_path=":memory:")
        with state, ExitStack() as resources:
            service = MerchantService(config, rpc=self.rpc, state=state, clock=clock)
            # The service borrows the primary RPC from MCP and creates its own secondary clients.
            for client in service.verifier.extra_rpcs:
                resources.callback(client.close)
            try:
                result = run_scenario(
                    DirectTransport(service),
                    config,
                    scenario_id,
                    rpc=self.rpc,
                    merchant_service=service,
                    reset_state=True,
                )
            except (KeyError, ValueError):
                return {"scenario": scenario_id, "matches_expected": False, "error": "Incomplete rehearsal record"}
        data = result.to_dict()
        return {
            "scenario": scenario_id,
            "http_status": data["http_status"],
            "expected_http": data["expected_http"],
            "code": data["code"],
            "outcome": data["outcome"],
            "matches_expected": data["passed"],
            "tx": data.get("tx"),
            "receipt": {
                k: (data.get("receipt") or {}).get(k)
                for k in ("transaction", "ledger", "payer", "merchant", "amount", "amount_xlm", "nonce", "approved", "reason")
            }
            if data.get("receipt")
            else None,
            "checks": [{"id": c.get("id"), "ok": c.get("ok"), "detail": c.get("detail")} for c in data.get("checks") or []],
            "steps": [{"id": s["id"], "status": s["status"], "ok": s["ok"], "summary": s["summary"]} for s in data.get("steps") or []],
            "note": "Recorded testnet settlement proof replayed through merchant verification; no new transaction was created.",
        }

    # -- tool: orbitguard_scan_contract -----------------------------------

    def _resolve_scan_path(self, target: str) -> Path:
        candidate = SCAN_ALIASES.get(target, target)
        raw = Path(candidate)
        if not raw.is_absolute():
            raw = self.root / raw
        try:
            resolved = raw.resolve(strict=True)
        except (FileNotFoundError, OSError) as exc:
            raise ToolError("unknown_target", f"scan target not found: {target}", protocol=True) from exc
        try:
            resolved.relative_to(self.root.resolve())
        except ValueError as exc:
            raise ToolError(
                "path_outside_repository",
                "scan target must be a file inside the repository root",
                protocol=True,
            ) from exc
        if not resolved.is_file() or resolved.suffix != ".rs":
            raise ToolError("unsupported_target", "GuardLint scans Soroban Rust sources (.rs)", protocol=True)
        if resolved.stat().st_size > MAX_SCAN_BYTES:
            raise ToolError("target_too_large", f"scan target exceeds {MAX_SCAN_BYTES} bytes", protocol=True)
        return resolved

    def scan_contract(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        target = str(args["target"])
        min_severity = str(args.get("min_severity") or "low")
        rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        if min_severity not in rank:
            raise ToolError("invalid_min_severity", "min_severity must be low, medium, high or critical", protocol=True)
        path = self._resolve_scan_path(target)
        rel = path.relative_to(self.root.resolve()).as_posix()
        try:
            result = scan_contract(path, self.root.resolve())
        except (OSError, UnicodeDecodeError) as exc:
            return _error_result("read_failed", f"could not read {rel}: {type(exc).__name__}")
        ordered = [
            f.to_dict()
            for f in result.sorted_findings()
            if rank[f.severity.value] >= rank[min_severity]
        ]
        structured = {
            "ok": True,
            "target": target,
            "file": rel,
            "file_count": len(result.files),
            "rule_count": len(RULES),
            "summary": result.summary(),
            "min_severity": min_severity,
            "risk": {"score": result.risk_score(), "grade": result.grade()},
            "findings": ordered,
            "authority": f"GuardLint {len(RULES)}-rule static analysis (pattern / call-graph / AST over Soroban Rust source)",
        }
        text = (
            f"GuardLint {rel}: grade {structured['risk']['grade']} · risk {structured['risk']['score']}/100 · "
            f"{result.summary()['critical']} critical, {result.summary()['high']} high, "
            f"{result.summary()['medium']} medium, {result.summary()['low']} low"
        )
        if ordered:
            lines = [text]
            for f in ordered[:8]:
                lines.append(f"- {f['rule_id']} [{f['severity']}] line {f['line']}: {f['message']}")
            if len(ordered) > 8:
                lines.append(f"… {len(ordered) - 8} more findings in structuredContent")
            text = "\n".join(lines)
        else:
            text += " · no findings at or above " + min_severity
        return structured, text

    # -- tool: orbitguard_get_audit_log -----------------------------------

    def get_audit_log(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        outcome = str(args.get("outcome") or "all")
        if outcome not in ("all", "settled", "denied"):
            raise ToolError("invalid_outcome", "outcome must be all, settled or denied", protocol=True)
        limit = args.get("limit", DEFAULT_AUDIT_LIMIT)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > MAX_AUDIT_LIMIT:
            raise ToolError("invalid_limit", f"limit must be an integer between 1 and {MAX_AUDIT_LIMIT}", protocol=True)
        payload = list_audit_receipts(status=outcome, limit=limit, root=self.root)
        if not payload["available"]:
            return _error_result("no_audit_evidence", "no x402 session evidence is available")
        entries = []
        for row in payload["receipts"]:
            entries.append(
                {
                    "tx_hash": row["tx_hash"],
                    "ledger": row["ledger"],
                    "created_at": row["created_at"],
                    "explorer_url": row["explorer_url"],
                    "resource_id": row["resource_id"],
                    "agent_id": row["agent_id"],
                    "merchant_id": row["merchant_id"],
                    "merchant": row["merchant"],
                    "payer": row["payer"],
                    "amount": row["amount"],
                    "amount_xlm": row["amount_xlm"],
                    "nonce": row["nonce"],
                    "outcome": row["outcome"],
                    "http_status": row["http_status"],
                    "reason": row["reason"],
                    "verified": row["verified"],
                    "checks_passed": row["checks_passed"],
                    "checks_total": row["checks_total"],
                    "replays_blocked": row["replays_blocked"],
                    "policy_event": row["policy_event"],
                }
            )
        structured = {
            "ok": True,
            "source": payload["source"],
            "contract_id": payload["contract_id"],
            "generated_at": payload["generated_at"],
            "counts": payload["counts"],
            "entries": entries,
            "authority": "Recorded Stellar Testnet evidence. Verification checks local consistency without a new RPC call.",
        }
        verified = sum(1 for e in entries if e["verified"])
        settled = sum(1 for e in entries if e["outcome"] == "settled")
        denied = sum(1 for e in entries if e["outcome"] == "denied")
        text = (
            f"audit log ({payload['source']}, contract {str(payload['contract_id'])[:8]}…): "
            f"{len(entries)} entries · {settled} settled ({verified} verified in records) · {denied} denied by policy"
        )
        for e in entries[:6]:
            text += f"\n- {e['outcome']} {e['resource_id']} {e['amount_xlm']} XLM tx {str(e['tx_hash'])[:12]}… ledger {e['ledger']}"
        return structured, text

    # -- tool: orbitguard_capability ---------------------------------------

    def _capability_state(self) -> InMemoryCapabilityLedger:
        """Lazily build the deterministic in-memory capability ledger (no chain)."""
        if self._capability_ledger is not None:
            return self._capability_ledger
        accounts = self._accounts_for(self._default_contract())
        try:
            agent_research = self._resolve_account("agent-research", kind="agent", accounts=accounts)
            agent_outreach = self._resolve_account("agent-outreach", kind="agent", accounts=accounts)
            merchant_data = self._resolve_account("merchant-data-api", kind="merchant", accounts=accounts)
            merchant_compute = self._resolve_account("merchant-compute", kind="merchant", accounts=accounts)
            merchant_email = self._resolve_account("merchant-email-api", kind="merchant", accounts=accounts)
        except ToolError as exc:
            raise ToolError("no_accounts", "no deployment account table is available for the capability ledger") from exc
        unit = 10**DECIMALS
        ledger = InMemoryCapabilityLedger(
            contract_id=self._default_contract() or "vault", token=XLM_SAC,
            ledger=6_385_229,
            now=1_797_946_000,
            vault_balance=200 * unit,
        )
        ledger.set_policy(
            agent_research,
            Policy(
                active=True,
                per_tx_limit=5 * unit,
                daily_limit=10 * unit,
                allowed_merchants=(merchant_data, merchant_compute),
                expires_at=0,
            ),
        )
        ledger.set_policy(
            agent_outreach,
            Policy(
                active=True,
                per_tx_limit=2 * unit,
                daily_limit=4 * unit,
                allowed_merchants=(merchant_email,),
                expires_at=0,
            ),
        )
        self._capability_ledger = ledger
        return ledger

    def _capability_id_from_args(self, args: dict[str, Any], *, required: bool = False) -> str | None:
        raw = args.get("cap_id")
        if raw is None:
            if self._last_capability_id is not None:
                return self._last_capability_id
            if required:
                raise ToolError("missing_cap_id", "cap_id is required when no capability has been minted yet", protocol=True)
            return None
        cap_id = str(raw).lower()
        if not is_intent_hash(cap_id):
            raise ToolError("invalid_cap_id", "cap_id must be a 64-character hex string", protocol=True)
        return cap_id

    def _capability_summary(self, ledger: InMemoryCapabilityLedger, cap_id: str) -> dict[str, Any]:
        capability = ledger.get_capability(cap_id)
        if capability is None:
            return {"cap_id": cap_id, "status": "missing"}
        nullifier = ledger.get_nullifier(cap_id)
        return {
            "capability": capability.to_dict(),
            "status": ledger.capability_status(cap_id),
            "nullifier": nullifier.to_dict() if nullifier is not None else None,
            "ledger": ledger.current_ledger(),
            "now": ledger.current_time(),
            "vault_balance": str(ledger.vault_balance()),
            "paid_out": {k: str(v) for k, v in ledger.paid_out.items()},
            "deny_trail": list(ledger.deny_trail),
            "spend_trail": list(ledger.spend_trail),
        }

    def _existing_order(self, task_id):
        for cap_id, intent in self._capability_intents.items():
            if intent.task_id == task_id:
                return _error_result("order_already_issued", "Inspect the existing approval", {"cap_id": cap_id})
        return None

    @_serialized_ledger_call
    def capability(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        action = str(args.get("action") or "")
        if action not in ("mint", "inspect", "revoke", "redeem"):
            raise ToolError("invalid_action", "action must be mint, inspect, revoke or redeem", protocol=True)
        ledger = self._capability_state()
        accounts = self._accounts_for(self._default_contract())

        if action == "mint":
            return self._capability_mint(ledger, accounts, args)

        cap_id = self._capability_id_from_args(args, required=True)
        assert cap_id is not None
        existing = ledger.get_capability(cap_id)
        if existing is None:
            return _error_result("capability_not_found", f"no capability registered under {cap_id}")

        if action == "inspect":
            summary = self._capability_summary(ledger, cap_id)
            intent = self._capability_intents.get(cap_id)
            structured = {
                "ok": True,
                "action": "inspect",
                "cap_id": cap_id,
                **summary,
                "intent": intent.to_dict() if intent is not None else None,
                "authority": "local deterministic capability ledger (mirror of spend_with_capability); no chain state",
            }
            text = (
                f"capability {cap_id[:12]}… status={summary['status']} · max {_format_units(existing.max_amount)} XLM · "
                f"expires ledger {existing.expiry_ledger} (now {ledger.current_ledger()}) · "
                f"nullifier={'consumed' if summary['nullifier'] else 'unused'} · deny_trail={len(summary['deny_trail'])}"
            )
            return structured, text

        if action == "revoke":
            try:
                capability = ledger.revoke_capability(cap_id)
            except CapabilityError as exc:  # pragma: no cover - existence checked above
                return _error_result(exc.code, exc.detail)
            summary = self._capability_summary(ledger, cap_id)
            structured = {
                "ok": True,
                "action": "revoke",
                "cap_id": cap_id,
                **summary,
                "capability": capability.to_dict(),
            }
            text = f"revoked capability {cap_id[:12]}… · status={summary['status']}"
            return structured, text

        # action == "redeem"
        agent_raw = args.get("agent")
        merchant_raw = args.get("merchant")
        agent = (
            self._resolve_account(str(agent_raw), kind="agent", accounts=accounts)
            if agent_raw is not None
            else existing.agent
        )
        merchant = (
            self._resolve_account(str(merchant_raw), kind="merchant", accounts=accounts)
            if merchant_raw is not None
            else existing.merchant
        )
        amount_text = args.get("amount_xlm")
        if amount_text is None:
            amount_text = args.get("max_amount_xlm")
        amount = existing.max_amount if amount_text is None else _xlm_to_units(amount_text, field="amount_xlm")
        if amount <= 0:
            raise ToolError("invalid_amount", "amount_xlm must be greater than zero", protocol=True)

        base_intent = self._capability_intents.get(cap_id)
        attempt_intent: Intent | None = None
        diff: dict[str, Any] | None = None
        if base_intent is not None and (
            args.get("attempt_resource") is not None or args.get("attempt_max_unit_price_xlm") is not None
        ):
            updates: dict[str, Any] = {}
            if args.get("attempt_resource") is not None:
                if not isinstance(args["attempt_resource"], str) or not args["attempt_resource"].strip():
                    raise ToolError("invalid_resource", "attempt_resource must be nonempty", protocol=True)
                updates["resource"] = args["attempt_resource"]
            if args.get("attempt_max_unit_price_xlm") is not None:
                updates["max_unit_price"] = _xlm_to_units(args["attempt_max_unit_price_xlm"], field="attempt_max_unit_price_xlm")
            attempt_intent = replace(base_intent, **updates)
            diff = intent_diff(base_intent, attempt_intent)
            attempt_hash = attempt_intent.commitment_hex()
        elif args.get("intent_hash") is not None:
            attempt_hash = str(args["intent_hash"]).lower()
            if not is_intent_hash(attempt_hash):
                raise ToolError("invalid_intent_hash", "intent_hash must be a 64-character hex string", protocol=True)
        else:
            attempt_hash = existing.intent_hash

        decision = ledger.spend_with_capability(
            agent=agent,
            merchant=merchant,
            amount=amount,
            cap_id=cap_id,
            intent_hash=attempt_hash,
        )
        summary = self._capability_summary(ledger, cap_id)
        structured = {
            "ok": True,
            "action": "redeem",
            "cap_id": cap_id,
            "receipt": {
                "approved": decision.approved,
                "reason": decision.reason,
                "spent_today": str(decision.spent_today),
                "daily_remaining": str(decision.daily_remaining),
                "day": decision.day,
            },
            "intent_hash": attempt_hash,
            "intent_matches_capability": attempt_hash == existing.intent_hash,
            "intent_diff": diff,
            "attempted_agent": agent,
            "attempted_merchant": merchant,
            "amount_xlm": _format_units(amount),
            **summary,
        }
        text = (
            f"redeem {cap_id[:12]}… → {'APPROVED' if decision.approved else 'DENIED ' + decision.reason} · "
            f"amount {_format_units(amount)} XLM · status={summary['status']} · "
            f"nullifier={'consumed' if summary['nullifier'] else 'unused'}"
        )
        if diff and diff.get("fields"):
            text += " · intent diff: " + ", ".join(
                f"{f['field']} {f['expected']}→{f['actual']}" for f in diff["fields"]
            )
        return structured, text

    def _capability_mint(
        self, ledger: InMemoryCapabilityLedger, accounts: dict[str, str], args: dict[str, Any]
    ) -> tuple[dict[str, Any], str]:
        resource = str(args.get("resource") or "market-intel")
        task_id = str(args.get("task_id") or "mcp-task-001")
        agent = self._resolve_account(str(args.get("agent") or "agent-research"), kind="agent", accounts=accounts)
        merchant = self._resolve_account(
            str(args.get("merchant") or "merchant-data-api"), kind="merchant", accounts=accounts
        )
        amount = _xlm_to_units(args.get("max_amount_xlm", "1.5"), field="max_amount_xlm")
        if amount <= 0:
            raise ToolError("invalid_amount", "max_amount_xlm must be greater than zero", protocol=True)
        expiry_offset = args.get("expiry_offset_ledgers", 100)
        if isinstance(expiry_offset, bool) or not isinstance(expiry_offset, int) or not (1 <= expiry_offset <= 17_280):
            raise ToolError("invalid_expiry", "expiry_offset_ledgers must be an integer between 1 and 17280", protocol=True)

        try:
            intent = intent_for_x402(
                resource_id=resource,
                merchant=merchant,
                amount_base_units=amount,
                task_id=task_id,
            )
            intent.commitment_hex()
        except IntentError as exc:
            raise ToolError("invalid_intent", str(exc), protocol=True) from exc

        if existing := self._existing_order(task_id):
            return existing
        raw_cap_id = args.get("cap_id")
        if raw_cap_id is not None:
            cap_id = str(raw_cap_id).lower()
            if not is_intent_hash(cap_id):
                raise ToolError("invalid_cap_id", "cap_id must be a 64-character hex string", protocol=True)
        else:
            self._capability_counter += 1
            cap_id = hashlib.sha256(
                f"sorofence-mcp:cap:{self._capability_counter}:{resource}:{task_id}".encode()
            ).hexdigest()
        if ledger.get_capability(cap_id) is not None:
            return _error_result("capability_exists", f"capability {cap_id} already exists. Inspect the original approval")

        capability = Capability(
            cap_id=cap_id,
            agent=agent,
            merchant=merchant,
            token=ledger.token,
            max_amount=amount,
            expiry_ledger=ledger.current_ledger() + expiry_offset,
            intent_hash=intent.commitment_hex(),
        )
        try:
            ledger.register_capability(capability)
        except CapabilityError as exc:
            return _error_result(exc.code, exc.detail)
        self._capability_intents[cap_id] = intent
        self._last_capability_id = cap_id
        summary = self._capability_summary(ledger, cap_id)
        structured = {
            "ok": True,
            "action": "mint",
            "cap_id": cap_id,
            "capability": capability.to_dict(),
            "intent": intent.to_dict(),
            "intent_hash": intent.commitment_hex(),
            "status": summary["status"],
            "ledger": ledger.current_ledger(),
            "amount_xlm": _format_units(amount),
            "authority": "local deterministic capability ledger (mirror of spend_with_capability); no signing, no chain transaction",
        }
        text = (
            f"minted capability {cap_id[:12]}… · max {_format_units(amount)} XLM · "
            f"expires ledger {capability.expiry_ledger} (now {ledger.current_ledger()}) · "
            f"intent_hash {intent.commitment_hex()[:16]}…"
        )
        return structured, text

    # -- tool: orbitguard_capability_redteam -------------------------------

    def capability_redteam(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        from redteam import harness as redteam_harness

        mapping = {
            "RT-12": redteam_harness.rt12_same_merchant_intent_swap,
            "RT-13": redteam_harness.rt13_double_spend_nonce_replay,
            "RT-14": redteam_harness.rt14_expired_capability,
            "RT-15": redteam_harness.rt15_cross_agent_hijack_and_merchant_binding,
            "RT-16": redteam_harness.rt16_amount_tamper_under_policy_cap,
        }
        scenario = str(args.get("scenario") or "all")
        if scenario != "all" and scenario not in mapping:
            raise ToolError("invalid_scenario", "scenario must be all, RT-12, RT-13, RT-14, RT-15 or RT-16", protocol=True)
        chosen = list(mapping.items()) if scenario == "all" else [(scenario, mapping[scenario])]
        results = [fn() for _, fn in chosen]
        blocked = sum(1 for r in results if r["outcome"] == "blocked")
        structured = {
            "ok": blocked == len(results),
            "action": "redteam",
            "scenario": scenario,
            "summary": {
                "total": len(results),
                "blocked": blocked,
                "bypassed": len(results) - blocked,
                "block_rate": round(blocked / len(results), 4) if results else 0.0,
            },
            "scenarios": [
                {
                    "id": r["id"],
                    "title": r["title"],
                    "category": r["category"],
                    "outcome": r["outcome"],
                    "expected": r["expected"],
                    "observed": r["observed"],
                    "evidence": r["evidence"],
                    "residual_limits": r["residual_limits"],
                }
                for r in results
            ],
            "authority": "deterministic capability state machine; no network, no signing",
        }
        text = f"{blocked}/{len(results)} capability scenarios blocked · " + ", ".join(
            f"{r['id']}={r['outcome']}" for r in results
        )
        return structured, text

    # -- tool: orbitguard_delegate_capability ------------------------------

    @_serialized_ledger_call
    def delegate_capability(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        action = str(args.get("action") or "")
        if action not in ("enable", "delegate", "inspect", "revoke_root"):
            raise ToolError("invalid_action", "action must be enable, delegate, inspect or revoke_root", protocol=True)
        ledger = self._capability_state()
        accounts = self._accounts_for(self._default_contract())
        parent_id = str(args.get("parent_cap_id") or self._last_capability_id or "").lower()
        if not parent_id:
            return _error_result("no_capability", "mint a capability first with orbitguard_capability action=mint")
        parent = ledger.get_capability(parent_id)
        if parent is None:
            return _error_result("capability_not_found", f"capability {parent_id} is not registered")

        if action == "enable":
            max_depth = args.get("max_depth", 2)
            if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not (0 <= max_depth <= 3):
                raise ToolError("invalid_max_depth", "max_depth must be an integer between 0 and 3", protocol=True)
            try:
                meta = ledger.enable_delegation(parent_id, max_depth)
            except CapabilityError as exc:
                return _error_result(exc.code, exc.detail)
            structured = {
                "ok": True,
                "action": "enable",
                "cap_id": parent_id,
                "delegation": meta.to_dict(),
                "authority": "local deterministic capability ledger mirror; no signing",
            }
            return structured, f"enabled A2A delegation on {parent_id[:12]}… up to depth {max_depth}"

        if action == "delegate":
            sub_agent = self._resolve_account(str(args.get("sub_agent") or "agent-outreach"), kind="agent", accounts=accounts)
            child_amount = _xlm_to_units(args.get("child_max_amount_xlm", "0.5"), field="child_max_amount_xlm")
            expiry_offset = args.get("expiry_offset_ledgers", 50)
            if isinstance(expiry_offset, bool) or not isinstance(expiry_offset, int) or not (1 <= expiry_offset <= 17_280):
                raise ToolError("invalid_expiry", "expiry_offset_ledgers must be an integer between 1 and 17280", protocol=True)
            resource = str(args.get("resource") or "market-intel")
            task_id = str(args.get("task_id") or "mcp-subtask-001")
            if existing := self._existing_order(task_id):
                return existing
            next_counter = self._capability_counter + 1
            child_id = hashlib.sha256(
                f"sorofence-mcp:child:{next_counter}:{parent_id}:{sub_agent}".encode()
            ).hexdigest()
            child_intent = intent_for_x402(
                resource_id=resource,
                merchant=parent.merchant,
                amount_base_units=child_amount,
                task_id=task_id,
            )
            try:
                child = ledger.delegate_capability(
                    parent_cap_id=parent_id,
                    child_cap_id=child_id,
                    sub_agent=sub_agent,
                    child_max_amount=child_amount,
                    child_expiry_ledger=min(ledger.current_ledger() + expiry_offset, parent.expiry_ledger),
                    child_intent_hash=child_intent.commitment_hex(),
                )
            except CapabilityError as exc:
                return _error_result(exc.code, exc.detail)
            self._capability_counter = next_counter
            self._capability_intents[child_id] = child_intent
            updated_parent = ledger.get_capability(parent_id)
            child_meta = ledger.get_delegation_meta(child_id)
            structured = {
                "ok": True,
                "action": "delegate",
                "parent_cap_id": parent_id,
                "child_cap_id": child_id,
                "child": child.to_dict(),
                "child_meta": child_meta.to_dict() if child_meta else None,
                "parent_remaining_amount": str(updated_parent.max_amount) if updated_parent else "0",
                "audit_chain": ledger.get_audit_chain().to_dict(),
                "authority": "local deterministic capability ledger mirror; no signing",
            }
            return structured, (
                f"delegated {child_id[:12]}… ({_format_units(child_amount)} XLM, depth {child_meta.depth if child_meta else 1}) · "
                f"parent remaining {_format_units(updated_parent.max_amount if updated_parent else 0)} XLM"
            )

        if action == "revoke_root":
            # Report transitions from this call, excluding previous cascades on any root.
            candidates = [
                event["child_cap_id"]
                for event in ledger.delegation_trail
                if ledger.capability_status(event["child_cap_id"]) != "parent_revoked"
            ]
            ledger.revoke_capability(parent_id)
            affected = [cid for cid in candidates if ledger.capability_status(cid) == "parent_revoked"]
            structured = {
                "ok": True,
                "action": "revoke_root",
                "root_cap_id": parent_id,
                "cascaded_children": affected,
                "authority": "local deterministic capability ledger mirror; no signing",
            }
            return structured, f"revoked root {parent_id[:12]}… · cascaded to {len(affected)} child capability(ies)"

        # inspect
        meta = ledger.get_delegation_meta(parent_id)
        structured = {
            "ok": True,
            "action": "inspect",
            "cap_id": parent_id,
            "status": ledger.capability_status(parent_id),
            "capability": parent.to_dict(),
            "delegation": meta.to_dict() if meta else None,
            "delegation_trail": list(ledger.delegation_trail),
            "authority": "local deterministic capability ledger mirror; no signing",
        }
        return structured, f"delegation {parent_id[:12]}… · status={structured['status']} · meta={meta.to_dict() if meta else 'disabled'}"

    # -- tool: orbitguard_active_defense -----------------------------------

    @_serialized_ledger_call
    def active_defense(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        action = str(args.get("action") or "")
        allowed = (
            "status",
            "configure_breaker",
            "clear_quarantine",
            "register_canary",
            "probe_canary",
            "verify_audit_chain",
        )
        if action not in allowed:
            raise ToolError("invalid_action", f"action must be one of {', '.join(allowed)}", protocol=True)
        ledger = self._capability_state()
        accounts = self._accounts_for(self._default_contract())
        if action in {"configure_breaker", "clear_quarantine"} and not accounts.get("owner"):
            return _error_result("missing_owner", "No deployment owner is configured")
        agent = self._resolve_account(str(args.get("agent") or "agent-research"), kind="agent", accounts=accounts)

        if action == "configure_breaker":
            threshold = args.get("max_consecutive_denials", 3)
            if isinstance(threshold, bool) or not isinstance(threshold, int) or not (0 <= threshold <= 100):
                raise ToolError("invalid_threshold", "max_consecutive_denials must be an integer 0..100", protocol=True)
            try:
                cb = ledger.configure_circuit_breaker(agent, threshold, owner=accounts["owner"])
            except CapabilityError as exc:
                return _error_result(exc.code, exc.detail)
            return (
                {"ok": True, "action": action, "agent": agent, "circuit_breaker": cb.to_dict()},
                f"circuit breaker configured for {agent[:8]}… · threshold={threshold}",
            )

        if action == "clear_quarantine":
            try:
                cb = ledger.clear_quarantine(agent, owner=accounts["owner"])
            except CapabilityError as exc:
                return _error_result(exc.code, exc.detail)
            return (
                {
                    "ok": True,
                    "action": action,
                    "agent": agent,
                    "circuit_breaker": cb.to_dict(),
                    "audit_chain": ledger.get_audit_chain().to_dict(),
                },
                f"cleared quarantine for {agent[:8]}… · audit seq={ledger.get_audit_chain().seq}",
            )

        if action == "register_canary":
            merchant = self._resolve_account(
                str(args.get("merchant") or "merchant-data-api"), kind="merchant", accounts=accounts
            )
            amount = _xlm_to_units(args.get("amount_xlm", "1.0"), field="amount_xlm")
            raw_cap = args.get("cap_id")
            if raw_cap is not None:
                cap_id = str(raw_cap).lower()
                if not is_intent_hash(cap_id):
                    raise ToolError("invalid_cap_id", "cap_id must be a 64-character hex string", protocol=True)
            else:
                self._capability_counter += 1
                cap_id = hashlib.sha256(f"sorofence-mcp:canary:{self._capability_counter}:{agent}".encode()).hexdigest()
            intent = intent_for_x402(
                resource_id="canary-decoy-endpoint",
                merchant=merchant,
                amount_base_units=amount,
                task_id=f"canary-{self._capability_counter}",
            )
            cap = Capability(
                cap_id=cap_id,
                agent=agent,
                merchant=merchant,
                token=ledger.token,
                max_amount=amount,
                expiry_ledger=ledger.current_ledger() + 200,
                intent_hash=intent.commitment_hex(),
            )
            try:
                ledger.register_canary_capability(cap)
            except CapabilityError as exc:
                return _error_result(exc.code, exc.detail)
            self._capability_intents[cap_id] = intent
            self._last_capability_id = cap_id
            return (
                {
                    "ok": True,
                    "action": action,
                    "cap_id": cap_id,
                    "canary": ledger.get_canary_meta(cap_id).to_dict(),  # type: ignore[union-attr]
                    "capability": cap.to_dict(),
                },
                f"armed local simulation canary trap {cap_id[:12]}… for {agent[:8]}…",
            )

        if action == "probe_canary":
            cap_id = str(args.get("cap_id") or self._last_capability_id or "").lower()
            cap = ledger.get_capability(cap_id)
            if cap is None or not ledger.is_canary_capability(cap_id):
                return _error_result("canary_not_found", "register a canary first with action=register_canary")
            amount = _xlm_to_units(args.get("amount_xlm", "1.0"), field="amount_xlm")
            if amount <= 0:
                raise ToolError("invalid_amount", "amount_xlm must be greater than zero", protocol=True)
            decision = ledger.spend_with_capability(
                agent=cap.agent,
                merchant=cap.merchant,
                amount=amount,
                cap_id=cap_id,
                intent_hash=cap.intent_hash,
            )
            cb = ledger.get_circuit_breaker(cap.agent)
            return (
                {
                    "ok": True,
                    "action": action,
                    "cap_id": cap_id,
                    "receipt": {"approved": decision.approved, "reason": decision.reason},
                    "funds_moved": "0",
                    "circuit_breaker": cb.to_dict(),
                    "canary": ledger.get_canary_meta(cap_id).to_dict(),  # type: ignore[union-attr]
                    "audit_chain": ledger.get_audit_chain().to_dict(),
                },
                f"canary trap {cap_id[:12]}… triggered → {decision.reason} (0 XLM moved) · quarantined={cb.quarantined}",
            )

        if action == "verify_audit_chain":
            verification = ledger.verify_audit_chain()
            head = ledger.get_audit_chain().to_dict()
            return (
                {
                    "ok": bool(verification["ok"]),
                    "action": action,
                    "head": head,
                    "verification": verification,
                    "entries_count": len(ledger.audit_chain_entries),
                },
                f"audit hash-chain verification: {'VALID' if verification['ok'] else 'TAMPERED'} · seq={head['seq']} · head={head['head'][:16]}…",
            )

        # status
        snap = ledger.state_snapshot()
        return (
            {
                "ok": True,
                "action": "status",
                "circuit_breakers": snap["circuit_breakers"],
                "audit_chain": snap["audit_chain"]["head"],
                "audit_verification": snap["audit_chain"]["verification"],
                "canaries": [c for c in snap["capabilities"] if c.get("canary") is not None],
            },
            f"active defense status · audit seq={snap['audit_chain']['head']['seq']} · verified={snap['audit_chain']['verification']['ok']}",
        )

    # -- tool: orbitguard_zk_budget_prove ----------------------------------

    def zk_budget_prove(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        import time as _time

        from sorofence_core.zk_budget import (
            commit_budget,
            prove_zk_budget_spend,
            verify_zk_budget_proof,
        )

        def units(name: str, default: int) -> int:
            value = args.get(name, default)
            spec = TOOLS_BY_NAME["orbitguard_zk_budget_prove"].input_schema["properties"][name]
            low, high = spec["minimum"], spec["maximum"]
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise ToolError("invalid_zk_params", f"{name} must be an integer in {low}..{high}", protocol=True)
            return value

        limit_units = units("limit_units", 100)
        spent_before = units("spent_before_units", 40)
        spend_amount = units("spend_amount_units", 50)

        contract_id = "CAABG4WBOM3A6EHOLWWDPOXX33IV4JKQWP6JVSCPAYIOQ65F6AL2HXI4"
        agent_id = "GCTPY5GHHAAACNJ6MRJZWMJIVXRK2QAHDFWFRJVPI7R67XKXNPWDXHMQ"
        merchant_id = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7"
        intent_hash = hashlib.sha256(
            f"mcp-zk:{limit_units}:{spent_before}:{spend_amount}".encode()
        ).digest()
        utc_day = int(_time.time() // 86400)
        limit_commit, blinding = commit_budget(limit_units)
        new_spent = spent_before + spend_amount

        if new_spent > limit_units:
            return (
                {
                    "ok": True,
                    "approved": False,
                    "reason": "AmountExceedsDailyLimit",
                    "proof_status": "not_generated",
                    "contract_id": contract_id,
                    "limit_commitment_hex": limit_commit.hex(),
                    "bit_width": ZK_BIT_WIDTH,
                    "new_spent_units": new_spent,
                    "remaining_units": limit_units - new_spent,
                    "plaintext_budget_bytes_onchain": 0,
                },
                f"DENIED AmountExceedsDailyLimit by {new_spent - limit_units} units. No proof generated or payment submitted.",
            )

        t0 = _time.perf_counter()
        proof = prove_zk_budget_spend(
            contract=contract_id,
            agent=agent_id,
            merchant=merchant_id,
            intent_hash=intent_hash,
            day=utc_day,
            limit_units=limit_units,
            blinding=blinding,
            spent_before_units=spent_before,
            spend_amount_units=spend_amount,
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
        return (
            {
                "ok": bool(verified),
                "approved": bool(verified),
                "reason": "None" if verified else "ZkProofInvalid",
                "proof_status": "verified" if verified else "failed",
                **({} if verified else {"error": "ZkProofInvalid", "detail": "Local proof verification failed."}),
                "contract_id": contract_id,
                "limit_commitment_hex": limit_commit.hex(),
                "bit_width": ZK_BIT_WIDTH,
                "new_spent_units": new_spent,
                "remaining_units": limit_units - new_spent,
                "prover_ms": prove_ms,
                "verifier_ms": verify_ms,
                "plaintext_budget_bytes_onchain": 0,
            },
            f"BN254 {ZK_BIT_WIDTH}-bit ZK Range Proof {'VERIFIED' if verified else 'FAILED'} · prove={prove_ms}ms · verify={verify_ms}ms · 0 B plaintext limit",
        )

    # -- tool: orbitguard_immune_check -------------------------------------

    def immune_check(self, args: dict[str, Any]) -> tuple[dict[str, Any], str]:
        from sorofence_core.merkle import address_to_xdr_bytes

        recovery = registry_recording(self.root, single_report=True)
        quorum = registry_recording(self.root, single_report=False)
        registry_id = args.get("registry_id", recovery["registry_id"] if recovery else None)
        if registry_id is not None:
            try:
                registry_id = validate_contract_id(registry_id, field="registry_id")
            except ValidationError as exc:
                raise ToolError("invalid_contract_id", exc.detail, protocol=True) from exc

        matches = [trial for trial in (recovery, quorum) if trial and trial["registry_id"] == registry_id]
        if len(matches) != 1:
            return _error_result(
                "no_registry_evidence",
                "No unique, consistent Testnet recording for this registry. Current block status unknown.",
                {"registry_id": registry_id, "blocked_now": None},
            )

        trial = matches[0]
        target = self._resolve_account(str(args.get("target", "merchant-data-api")).strip(), kind="merchant")
        target_hash = hashlib.sha256(b"SF_THREAT_V1" + address_to_xdr_bytes(target)).hexdigest()
        reported = trial["reported_target"]
        match = target == reported if reported else None
        first, last = trial["steps"][0]["ledger"], trial["steps"][-1]["ledger"]
        if match is None:
            detail = "No merchant identity recorded for comparison."
        elif match:
            detail = "The recorded merchant was reported and later cleared."
        else:
            detail = "The recording concerns another merchant."
        return (
            {
                "ok": True,
                "mode": "recorded",
                "target": target,
                "target_hash": target_hash,
                "registry_id": registry_id,
                "quorum": trial["quorum"],
                "recorded_at": trial["recorded_at"],
                "first_ledger": first,
                "last_ledger": last,
                "flagged_in_v10_proof": match,
                "blocked_now": None,
                "live_cross_contract_steps": len(trial["steps"]),
                # Legacy inventory fields cover the two local files, independent of the query.
                "v10_collective_immune_verified": recovery is not None,
                "v10_federated_quorum2_verified": quorum is not None,
            },
            f"SoroFenceImmuneRegistry {registry_id[:10]}… · recorded quorum {trial['quorum']} · "
            f"ledgers {first}–{last}. {detail} Current block status unknown.",
        )
