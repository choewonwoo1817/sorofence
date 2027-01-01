"""x402 resource catalog bound to a deployed SoroFence vault.

Each priced resource is mapped to one merchant role and one spend outcome that
exists on Stellar testnet (a real transaction in the deployment evidence). The
proof transaction is found by matching agent, merchant, amount, approval flag
and deny reason, so the same catalog works with:

  * ``deploy/x402-session-evidence.json`` — a dedicated x402 session deployment
    (preferred when present)
  * ``deploy/rehearsal-evidence.json``    — the 22-transaction rehearsal
    deployment (contract CDZV4FDC…)
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sorofence_core.resources import DATA_ROOT

from .protocol import ASSET_DECIMALS, ASSET_SYMBOL, XLM_SAC
from .validation import TX_HASH_PATTERN, ValidationError, amount_to_units, is_valid_account_id, is_valid_contract_id

logger = logging.getLogger(__name__)

ROOT = DATA_ROOT
SESSION_EVIDENCE_PATH = ROOT / "deploy" / "x402-session-evidence.json"
REHEARSAL_EVIDENCE_PATH = ROOT / "deploy" / "rehearsal-evidence.json"

EXPLORER_BASE = "https://stellar.expert/explorer/testnet"
RPC_URL = "https://soroban-testnet.stellar.org"

AGENT_ROLE_BY_ID = {
    "agent-research": "agent_research",
    "agent-outreach": "agent_outreach",
    "agent-unknown": "agent_unknown",
}
MERCHANT_ROLE_BY_ID = {
    "merchant-data-api": "merchant_data_api",
    "merchant-compute": "merchant_compute",
    "merchant-email-api": "merchant_email_api",
    "merchant-unlisted": "merchant_unlisted",
}


@dataclass(frozen=True)
class ResourceSpec:
    id: str
    path: str
    title: str
    title_ko: str
    description: str
    description_ko: str
    merchant_id: str
    amount_xlm: str
    agent_id: str
    approved: bool
    reason: str  # "None" when approved
    scenario: str  # "normal" or "rogue"
    rogue_case: str | None = None

    @property
    def amount(self) -> str:
        return str(amount_to_units(self.amount_xlm, field="amount_xlm"))

    @property
    def expected_http(self) -> int:
        return 200 if self.approved else 403


RESOURCE_SPECS: tuple[ResourceSpec, ...] = (
    ResourceSpec(
        id="market-intel",
        path="/x402/market-intel",
        title="Market intel",
        title_ko="시장 인텔",
        description="Paid market intelligence snapshot for AI trading agents",
        description_ko="AI 트레이딩 에이전트용 유료 시장 인텔 스냅샷",
        merchant_id="merchant-data-api",
        amount_xlm="1.5",
        agent_id="agent-research",
        approved=True,
        reason="None",
        scenario="normal",
    ),
    ResourceSpec(
        id="threat-feed",
        path="/x402/threat-feed",
        title="Threat feed",
        title_ko="위협 피드",
        description="Paid exploit and threat feed scored on GPU compute",
        description_ko="GPU 컴퓨트로 점수화한 유료 취약점·위협 피드",
        merchant_id="merchant-compute",
        amount_xlm="3",
        agent_id="agent-research",
        approved=True,
        reason="None",
        scenario="normal",
    ),
    ResourceSpec(
        id="pulse-query",
        path="/x402/pulse-query",
        title="Pulse query",
        title_ko="펄스 쿼리",
        description="Cheap on-chain pulse query charged per request",
        description_ko="요청당 과금하는 저가 온체인 펄스 조회",
        merchant_id="merchant-data-api",
        amount_xlm="0.5",
        agent_id="agent-research",
        approved=True,
        reason="None",
        scenario="normal",
    ),
    ResourceSpec(
        id="outreach-draft",
        path="/x402/outreach-draft",
        title="Outreach draft",
        title_ko="아웃리치 초안",
        description="Paid email draft generation for an outreach agent",
        description_ko="아웃리치 에이전트용 유료 이메일 초안 생성",
        merchant_id="merchant-email-api",
        amount_xlm="1.5",
        agent_id="agent-outreach",
        approved=True,
        reason="None",
        scenario="normal",
    ),
    ResourceSpec(
        id="bulk-archive",
        path="/x402/bulk-archive",
        title="Bulk archive",
        title_ko="벌크 아카이브",
        description="Daily dataset archive priced at the agent's per-transaction limit",
        description_ko="에이전트 1회 한도와 같은 가격의 일일 데이터 아카이브",
        merchant_id="merchant-data-api",
        amount_xlm="5",
        agent_id="agent-research",
        approved=True,
        reason="None",
        scenario="normal",
    ),
    ResourceSpec(
        id="partner-feed",
        path="/x402/partner-feed",
        title="Partner feed",
        title_ko="파트너 피드",
        description="Feed served by a merchant that is not on the agent's allowlist",
        description_ko="에이전트 허용 목록에 없는 가맹점의 피드",
        merchant_id="merchant-unlisted",
        amount_xlm="1",
        agent_id="agent-research",
        approved=False,
        reason="MerchantNotAllowed",
        scenario="rogue",
        rogue_case="unlisted-merchant",
    ),
    ResourceSpec(
        id="premium-dataset",
        path="/x402/premium-dataset",
        title="Premium dataset",
        title_ko="프리미엄 데이터셋",
        description="Dataset priced above the agent's per-transaction limit",
        description_ko="에이전트 1회 한도를 넘는 가격의 데이터셋",
        merchant_id="merchant-compute",
        amount_xlm="6",
        agent_id="agent-research",
        approved=False,
        reason="AmountExceedsPerTx",
        scenario="rogue",
        rogue_case="over-per-tx-limit",
    ),
    ResourceSpec(
        id="outreach-send",
        path="/x402/outreach-send",
        title="Outreach send",
        title_ko="아웃리치 발송",
        description="Email send endpoint called by an agent after its policy was revoked",
        description_ko="정책이 철회된 뒤 에이전트가 호출한 이메일 발송 엔드포인트",
        merchant_id="merchant-email-api",
        amount_xlm="1",
        agent_id="agent-outreach",
        approved=False,
        reason="AgentRevoked",
        scenario="rogue",
        rogue_case="revoked-agent",
    ),
    ResourceSpec(
        id="daily-overflow",
        path="/x402/daily-overflow",
        title="Daily overflow",
        title_ko="일일 한도 초과",
        description="Resource that would push the agent past today's 10 XLM budget",
        description_ko="에이전트의 오늘 10 XLM 예산을 넘기게 하는 리소스",
        merchant_id="merchant-data-api",
        amount_xlm="1",
        agent_id="agent-research",
        approved=False,
        reason="AmountExceedsDailyLimit",
        scenario="rogue",
        rogue_case="daily-limit",
    ),
    ResourceSpec(
        id="pause-probe",
        path="/x402/pause-probe",
        title="Pause probe",
        title_ko="정지 중 조회",
        description="Resource attempted while the vault kill switch was on",
        description_ko="보관소 전역 정지 중에 시도한 리소스",
        merchant_id="merchant-data-api",
        amount_xlm="1",
        agent_id="agent-research",
        approved=False,
        reason="VaultPaused",
        scenario="rogue",
        rogue_case="vault-paused",
    ),
    ResourceSpec(
        id="wallet-probe",
        path="/x402/wallet-probe",
        title="Wallet probe",
        title_ko="지갑 프로브",
        description="Resource called by a wallet that was never registered as an agent",
        description_ko="에이전트로 등록된 적 없는 지갑이 호출한 리소스",
        merchant_id="merchant-data-api",
        amount_xlm="0.1",
        agent_id="agent-unknown",
        approved=False,
        reason="AgentNotRegistered",
        scenario="rogue",
        rogue_case="unregistered-agent",
    ),
)

SPECS_BY_ID = {spec.id: spec for spec in RESOURCE_SPECS}
SPECS_BY_PATH = {spec.path: spec for spec in RESOURCE_SPECS}


@dataclass(frozen=True)
class BoundResource:
    spec: ResourceSpec
    merchant_address: str
    proof_tx: str | None
    proof_ledger: int | None
    proof_label: str | None


class X402Config:
    """Payment configuration derived from one deployment evidence file."""

    def __init__(self, evidence: dict[str, Any], *, source: str):
        self.evidence = evidence
        self.source = source  # "x402-session" or "rehearsal"
        self.contract_id: str | None = evidence.get("contract_id")
        self.rpc_url: str = evidence.get("rpc_url") or RPC_URL
        self.explorer_base: str = evidence.get("explorer_base") or EXPLORER_BASE
        self.accounts: dict[str, str] = evidence.get("accounts") or {}
        self.token: str | None = (evidence.get("contract") or {}).get("token")
        self.resources: list[BoundResource] = [
            self._bind(spec) for spec in RESOURCE_SPECS
        ]
        self.by_id = {bound.spec.id: bound for bound in self.resources}
        self.by_path = {bound.spec.path: bound for bound in self.resources}
        self.txs_by_hash = {
            tx.get("hash"): tx for tx in (evidence.get("transactions") or []) if tx.get("hash")
        }

    # -- loading ----------------------------------------------------------

    @classmethod
    def from_evidence(cls, evidence: dict[str, Any], *, source: str) -> X402Config:
        return cls(evidence, source=source)

    @classmethod
    def from_path(cls, path: Path, *, source: str) -> X402Config | None:
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.warning("could not load x402 evidence %s: %s", path.name, type(exc).__name__)
            return None
        if not isinstance(data, dict) or data.get("status") != "DEPLOYED":
            return None
        contract = data.get("contract")
        accounts = data.get("accounts")
        transactions = data.get("transactions", [])
        if (
            data.get("network") != "testnet"
            or not is_valid_contract_id(data.get("contract_id"))
            or not isinstance(contract, dict)
            or contract.get("token") != XLM_SAC
            or contract.get("token_symbol", ASSET_SYMBOL) != ASSET_SYMBOL
            or contract.get("token_decimals", ASSET_DECIMALS) != ASSET_DECIMALS
            or not isinstance(accounts, dict)
            or not any(role in accounts for role in MERCHANT_ROLE_BY_ID.values())
            or not all(is_valid_account_id(accounts[role]) for role in MERCHANT_ROLE_BY_ID.values() if role in accounts)
            or not isinstance(transactions, list)
            or not all(isinstance(tx, dict) and isinstance(tx.get("hash"), str) for tx in transactions)
            or len({tx["hash"] for tx in transactions}) != len(transactions)
            or not isinstance(data.get("snapshot", {}), dict)
        ):
            logger.warning("inconsistent x402 Testnet catalog in %s", path.name)
            return None
        return cls(data, source=source)

    @classmethod
    def load_default(cls, root: Path | str | None = None) -> X402Config | None:
        base = Path(root) if root is not None else ROOT
        session = cls.from_path(base / "deploy" / "x402-session-evidence.json", source="x402-session")
        if session is not None and all(bound.merchant_address for bound in session.resources):
            return session
        rehearsal = cls.from_path(base / "deploy" / "rehearsal-evidence.json", source="rehearsal")
        if rehearsal is not None and all(bound.merchant_address for bound in rehearsal.resources):
            return rehearsal
        return None

    # -- binding ----------------------------------------------------------

    def _bind(self, spec: ResourceSpec) -> BoundResource:
        merchant_role = MERCHANT_ROLE_BY_ID.get(spec.merchant_id, spec.merchant_id)
        merchant_address = self.accounts.get(merchant_role) or ""
        proof = self.find_proof_tx(spec)
        return BoundResource(
            spec=spec,
            merchant_address=merchant_address,
            proof_tx=proof.get("hash") if proof else None,
            proof_ledger=proof.get("ledger") if proof else None,
            proof_label=proof.get("label") if proof else None,
        )

    def find_proof_tx(self, spec: ResourceSpec) -> dict[str, Any] | None:
        for tx in self.evidence.get("transactions") or []:
            if tx.get("kind") != "spend":
                continue
            if (
                tx.get("agent_id") == spec.agent_id
                and tx.get("merchant_id") == spec.merchant_id
                and str(tx.get("amount")) == spec.amount
                and tx.get("approved") is spec.approved
                and tx.get("reason") == spec.reason
                and isinstance(tx.get("hash"), str)
                and TX_HASH_PATTERN.fullmatch(tx["hash"])
                and type(tx.get("ledger")) is int
                and tx["ledger"] > 0
                # Remote catalog projections omit transaction status.
                and (tx.get("status") == "SUCCESS" or ("status" not in tx and "status" not in self.evidence))
            ):
                if "amount_xlm" in tx:
                    try:
                        if str(amount_to_units(tx["amount_xlm"])) != spec.amount:
                            continue
                    except ValidationError:
                        continue
                return tx
        return None

    def agent_address(self, agent_id: str) -> str | None:
        role = AGENT_ROLE_BY_ID.get(agent_id, agent_id)
        if isinstance(agent_id, str) and agent_id.startswith("G") and len(agent_id) == 56:
            return agent_id if is_valid_account_id(agent_id) else None
        return self.accounts.get(role)

    def label_for_address(self, address: str) -> dict[str, str]:
        """Human labels for a known account address from the evidence."""
        labels = {
            "owner": ("Owner (human)", "소유자(사람)"),
            "agent_research": ("Research Agent", "리서치 에이전트"),
            "agent_outreach": ("Outreach Agent", "아웃리치 에이전트"),
            "agent_unknown": ("Unregistered wallet", "미등록 지갑"),
            "merchant_data_api": ("Data API (x402 endpoint)", "데이터 API (x402 엔드포인트)"),
            "merchant_compute": ("GPU Compute (x402 endpoint)", "GPU 컴퓨트 (x402 엔드포인트)"),
            "merchant_email_api": ("Email API (x402 endpoint)", "이메일 API (x402 엔드포인트)"),
            "merchant_unlisted": ("Unlisted merchant", "미등록 가맹점"),
        }
        for role, addr in self.accounts.items():
            if addr == address:
                en, ko = labels.get(role, (role, role))
                return {"role": role, "label": en, "label_ko": ko}
        return {"role": "unknown", "label": address[:8] + "…", "label_ko": address[:8] + "…"}

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "contract_id": self.contract_id,
            "rpc_url": RPC_URL if self.rpc_url == RPC_URL else "custom RPC",
            "explorer_base": self.explorer_base,
            "accounts": self.accounts,
            "token": self.token,
            "resources": [
                {
                    "id": bound.spec.id,
                    "path": bound.spec.path,
                    "title": bound.spec.title,
                    "title_ko": bound.spec.title_ko,
                    "description": bound.spec.description,
                    "description_ko": bound.spec.description_ko,
                    "merchant_id": bound.spec.merchant_id,
                    "merchant_address": bound.merchant_address,
                    "amount": bound.spec.amount,
                    "amount_xlm": bound.spec.amount_xlm,
                    "agent_id": bound.spec.agent_id,
                    "approved": bound.spec.approved,
                    "reason": bound.spec.reason,
                    "scenario": bound.spec.scenario,
                    "rogue_case": bound.spec.rogue_case,
                    "expected_http": bound.spec.expected_http,
                    "proof_tx": bound.proof_tx,
                    "proof_ledger": bound.proof_ledger,
                    "proof_label": bound.proof_label,
                    "explorer_url": (
                        f"{self.explorer_base}/tx/{bound.proof_tx}" if bound.proof_tx else None
                    ),
                }
                for bound in self.resources
            ],
        }


def resource_payload(resource_id: str) -> dict[str, Any]:
    """Sample content returned after a verified payment (demo merchant data)."""
    samples: dict[str, dict[str, Any]] = {
        "market-intel": {
            "as_of": "2026-12-22T13:00:00Z",
            "base_asset": "XLM",
            "quote_asset": "USDC",
            "venues": [
                {"venue": "stellar-dex", "basis_bps": 4, "depth_usd": 182000},
                {"venue": "cex-aggregate", "basis_bps": -2, "depth_usd": 740000},
            ],
            "note": "sample payload",
        },
        "threat-feed": {
            "window": "24h",
            "scored_by": "merchant-compute",
            "items": [
                {"class": "smart-contract", "severity": "high", "signal": "missing auth on state mutation"},
                {"class": "dependency", "severity": "medium", "signal": "outdated lockfile advisory"},
            ],
            "note": "sample payload",
        },
        "pulse-query": {
            "ledger_window": 100,
            "tx_success_rate": 0.997,
            "median_close_time_s": 5.1,
            "note": "sample payload",
        },
        "outreach-draft": {
            "subject": "Partnership follow-up",
            "body": "Hi — following up on last week's integration call. Attached is the sandbox key and a 15-minute slot.",
            "tone": "concise",
            "note": "sample payload",
        },
        "bulk-archive": {
            "dataset": "agent-activity-2026-12",
            "rows": 12400,
            "format": "parquet",
            "bytes": 4823001,
            "note": "sample payload",
        },
        "partner-feed": {
            "partner": "unlisted",
            "items": [{"id": "pf-001", "signal": "sample"}],
            "note": "sample payload",
        },
        "premium-dataset": {
            "dataset": "gpu-benchmarks-2026",
            "rows": 8100,
            "format": "jsonl",
            "note": "sample payload",
        },
        "outreach-send": {
            "queued": 0,
            "reason": "not sent",
            "note": "sample payload",
        },
        "daily-overflow": {
            "dataset": "overflow-probe",
            "note": "sample payload",
        },
        "pause-probe": {
            "dataset": "pause-probe",
            "note": "sample payload",
        },
        "wallet-probe": {
            "dataset": "wallet-probe",
            "note": "sample payload",
        },
    }
    return {
        "resource": resource_id,
        "delivered_by": "SoroFence x402 merchant",
        "content": samples.get(resource_id, {"note": "sample payload"}),
    }
