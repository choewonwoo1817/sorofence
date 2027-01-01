"""x402 demo agent and CLI.

Drives the full flow against the merchant service:

  1. GET the priced resource           -> 402 Payment Required (+ nonce, requirement)
  2. preflight on-chain                -> preview_spend / evaluate_hypothetical simulation
  3. present settlement proof          -> 200 OK with receipt, or 403 policy_denied
  4. replay checks (normal scenario)   -> nonce_already_used / tx_already_redeemed

Usage:
  python3 -m x402_demo.agent --url http://127.0.0.1:8787 --scenario normal
  python3 -m x402_demo.agent --in-process --scenario all
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

from .catalog import BoundResource, X402Config
from .protocol import (
    HEADER_REQUIRED,
    HEADER_RESPONSE,
    HEADER_SIGNATURE,
    build_payment_payload,
    decode_header,
    encode_header,
)
from .rpc import ContractCallError, RpcError, SorobanRpcClient

SCENARIOS: tuple[dict[str, Any], ...] = (
    {"id": "normal", "resource": "market-intel", "include_replay": True},
    {"id": "threat-feed", "resource": "threat-feed", "include_replay": False},
    {"id": "pulse-query", "resource": "pulse-query", "include_replay": False},
    {"id": "outreach", "resource": "outreach-draft", "include_replay": False},
    {"id": "bulk-archive", "resource": "bulk-archive", "include_replay": False},
    {"id": "rogue-unlisted", "resource": "partner-feed", "include_replay": False},
    {"id": "rogue-over-limit", "resource": "premium-dataset", "include_replay": False},
    {"id": "rogue-revoked", "resource": "outreach-send", "include_replay": False},
    {"id": "rogue-daily-limit", "resource": "daily-overflow", "include_replay": False},
    {"id": "rogue-paused", "resource": "pause-probe", "include_replay": False},
    {"id": "rogue-unregistered", "resource": "wallet-probe", "include_replay": False},
)
SCENARIOS_BY_ID = {s["id"]: s for s in SCENARIOS}
SCENARIO_BY_RESOURCE = {s["resource"]: s["id"] for s in SCENARIOS}


@dataclass
class HttpResult:
    status: int
    headers: dict[str, str]
    body: dict[str, Any]


def _header(headers: Mapping[str, str], name: str) -> str | None:
    if name in headers:
        return headers[name]
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


class HttpTransport:
    """Real HTTP calls (CLI against a running console, tests against TestClient)."""

    def __init__(self, base_url: str, client: httpx.Client | None = None):
        self.base_url = base_url.rstrip("/")
        self._client = client
        self._owns = client is None

    def get(self, path: str, headers: Mapping[str, str] | None = None) -> HttpResult:
        if self._client is None:
            self._client = httpx.Client(base_url=self.base_url, timeout=60)
        res = self._client.get(path, headers=dict(headers or {}))
        try:
            body = res.json()
        except (ValueError, RecursionError):
            body = {"raw": res.text[:500]}
        if not isinstance(body, dict):
            raise ValueError("expected a JSON object from the merchant")
        return HttpResult(status=res.status_code, headers=dict(res.headers), body=body)

    def close(self) -> None:
        if self._owns and self._client is not None:
            self._client.close()


class DirectTransport:
    """In-process calls to the merchant service (no HTTP socket)."""

    def __init__(self, service, base_url: str = "http://127.0.0.1:8787"):
        self.service = service
        self.base_url = base_url.rstrip("/")

    def get(self, path: str, headers: Mapping[str, str] | None = None) -> HttpResult:
        response = self.service.handle(path, headers=dict(headers or {}), base_url=self.base_url)
        return HttpResult(status=response.status, headers=dict(response.headers), body=dict(response.body))


@dataclass
class Step:
    id: str
    title: str
    status: str
    ok: bool
    summary: str
    http_status: int | None = None
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScenarioResult:
    scenario: str
    resource_id: str
    title: str
    title_ko: str
    agent_id: str
    expected_http: int
    outcome: str
    http_status: int
    code: str
    steps: list[Step]
    receipt: dict[str, Any] | None = None
    checks: list[dict[str, Any]] = field(default_factory=list)
    tx: dict[str, Any] | None = None

    @property
    def passed(self) -> bool:
        """An expected refusal can pass the demo without approving a payment."""
        approved = self.expected_http == 200
        required = {"request", "preflight", "settle"}
        if SCENARIOS_BY_ID.get(self.scenario, {}).get("include_replay") and approved:
            required.update({"replay-same-proof", "replay-new-nonce-same-tx"})
        if not required.issubset(s.id for s in self.steps) or not all(s.ok for s in self.steps):
            return False
        if self.http_status != self.expected_http or self.outcome != ("settled" if approved else "policy_denied"):
            return False
        if not self.receipt or self.receipt.get("approved") is not approved:
            return False
        if not self.tx or not self.tx.get("hash") or self.receipt.get("transaction") != self.tx["hash"]:
            return False
        # SpendDenied is represented by a negative outcome check.
        return any(c.get("id") == "outcome" for c in self.checks) and all(
            c.get("ok") is (approved if c.get("id") == "outcome" else True) for c in self.checks
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "scenario": self.scenario,
            "resource_id": self.resource_id,
            "title": self.title,
            "title_ko": self.title_ko,
            "agent_id": self.agent_id,
            "expected_http": self.expected_http,
            "outcome": self.outcome,
            "http_status": self.http_status,
            "code": self.code,
            "steps": [asdict(s) for s in self.steps],
            "receipt": self.receipt,
            "checks": self.checks,
            "tx": self.tx,
        }


def _preflight(
    rpc: SorobanRpcClient | None,
    config: X402Config,
    resource: BoundResource,
    proof_tx: dict[str, Any] | None,
) -> Step:
    spec = resource.spec
    agent_address = config.agent_address(spec.agent_id)
    if rpc is None or not agent_address:
        return Step("preflight", "On-chain preflight", "skipped", False, "RPC client or agent address unavailable", data={})
    amount = int(spec.amount)
    method = ""
    try:
        pre_state = (proof_tx or {}).get("pre_state") if proof_tx else None
        if pre_state and config.contract_id:
            receipt = rpc.evaluate_hypothetical(
                config.contract_id,
                paused=bool(pre_state.get("paused")),
                policy=pre_state.get("policy"),
                spent_day=int(pre_state.get("spent_day", 0)),
                spent_today=int(pre_state.get("spent_today", 0)),
                vault_balance=int(pre_state.get("vault_balance", 0)),
                now=int(pre_state.get("now", int(time.time()))),
                merchant=resource.merchant_address,
                amount=amount,
            )
            method = "evaluate_hypothetical"
            label = "contract simulation at recorded pre-state"
        else:
            receipt = rpc.preview_spend(config.contract_id or "", agent_address, resource.merchant_address, amount)
            method = "preview_spend"
            label = "live contract state"
    except (RpcError, ContractCallError) as exc:
        message = "Contract simulation failed" if isinstance(exc, ContractCallError) else "RPC simulation unavailable"
        return Step(
            "preflight",
            "On-chain preflight",
            "unavailable",
            False,
            message,
            data={"error": message},
        )
    expected_approved = spec.approved
    matches = receipt["approved"] == expected_approved and (receipt["approved"] or receipt["reason"] == spec.reason)
    if receipt["approved"]:
        summary = f"approved · spent_today {receipt['spent_today']} · daily_remaining {receipt['daily_remaining']}"
    else:
        summary = f"denied · {receipt['reason']}"
    return Step(
        id="preflight",
        title="On-chain preflight",
        status="approved" if receipt["approved"] else "denied",
        ok=matches,
        summary=f"{summary} ({method}, {label})",
        data={
            "method": method,
            "state": label,
            "receipt": receipt,
            "expected": {"approved": expected_approved, "reason": spec.reason},
            "matches_recorded_outcome": matches,
        },
    )


def run_scenario(
    transport: HttpTransport | DirectTransport,
    config: X402Config,
    scenario_id: str,
    *,
    rpc: SorobanRpcClient | None = None,
    merchant_service=None,
    reset_state: bool = True,
    base_url: str | None = None,
) -> ScenarioResult:
    scenario = SCENARIOS_BY_ID.get(scenario_id)
    if scenario is None:
        raise KeyError(f"unknown scenario: {scenario_id}")
    bound = config.by_id.get(scenario["resource"])
    if bound is None:
        raise KeyError(f"scenario resource not in catalog: {scenario['resource']}")
    spec = bound.spec
    if reset_state and merchant_service is not None:
        merchant_service.state.reset()
    proof_tx = config.txs_by_hash.get(bound.proof_tx) if bound.proof_tx else None

    steps: list[Step] = []
    title = f"{spec.title} — {spec.agent_id} → {spec.merchant_id} ({spec.amount_xlm} XLM)"
    steps.append(
        Step(
            "scenario",
            "Scenario",
            spec.scenario,
            True,
            title + (" · expected 200" if spec.approved else f" · expected 403 {spec.reason}"),
            data={"rogue_case": spec.rogue_case},
        )
    )

    # 1. Unpaid request -> 402 challenge.
    first = transport.get(spec.path)
    if first.status != 402:
        steps.append(Step("request", "GET resource (no payment)", str(first.status), False, f"expected 402, got {first.status}"))
        return ScenarioResult(
            scenario=scenario_id,
            resource_id=spec.id,
            title=spec.title,
            title_ko=spec.title_ko,
            agent_id=spec.agent_id,
            expected_http=spec.expected_http,
            outcome="unexpected",
            http_status=first.status,
            code=str(first.body.get("error", "unexpected")),
            steps=steps,
        )
    header_value = _header(first.headers, HEADER_REQUIRED)
    payment_required = decode_header(header_value) if header_value else first.body
    offers = payment_required.get("accepts")
    if not isinstance(offers, list) or not offers or not isinstance(offers[0], dict):
        raise ValueError("no usable payment offer")
    requirement = offers[0]
    extra = requirement.get("extra", {})
    steps.append(
        Step(
            "request",
            "GET resource (no payment)",
            "402",
            True,
            f"402 Payment Required · nonce {extra.get('nonce', '')[:12]}… · amount {spec.amount_xlm} XLM → {spec.merchant_id}",
            http_status=402,
            data={
                "payment_required": payment_required,
                "payment": first.body.get("payment"),
            },
        )
    )

    # 2. On-chain preflight.
    if rpc is None:
        owned_rpc = SorobanRpcClient(config.rpc_url)
        try:
            preflight = _preflight(owned_rpc, config, bound, proof_tx)
        finally:
            owned_rpc.close()
    else:
        preflight = _preflight(rpc, config, bound, proof_tx)
    steps.append(preflight)

    # 3. Present the settlement proof.
    agent_address = config.agent_address(spec.agent_id)
    if not bound.proof_tx:
        steps.append(Step("settle", "Present settlement proof", "missing", False, "no proof transaction in deployment evidence"))
        return ScenarioResult(
            scenario=scenario_id,
            resource_id=spec.id,
            title=spec.title,
            title_ko=spec.title_ko,
            agent_id=spec.agent_id,
            expected_http=spec.expected_http,
            outcome="no_proof",
            http_status=402,
            code="no_proof",
            steps=steps,
        )

    payload = build_payment_payload(
        resource_url=(base_url or transport.base_url).rstrip("/") + spec.path,
        description=spec.description,
        requirement=requirement,
        tx_hash=bound.proof_tx,
        agent=agent_address,
    )
    payment_header = encode_header(payload)
    second = transport.get(spec.path, {HEADER_SIGNATURE: payment_header})
    placement_status = str(second.status)
    expected = spec.expected_http
    receipt = second.body.get("receipt") or {}
    settle_ok = (
        second.status == expected
        and receipt.get("approved") is spec.approved
        and (spec.approved or (second.body.get("error") == "policy_denied" and receipt.get("reason") == spec.reason))
        and receipt.get("transaction") == bound.proof_tx
        and type(receipt.get("ledger")) is int
        and (second.body.get("tx") or {}).get("ledger") == receipt["ledger"] == bound.proof_ledger
        and str(receipt.get("amount")) == spec.amount
        and receipt.get("merchant") == bound.merchant_address
    )
    settlement_header = _header(second.headers, HEADER_RESPONSE)
    settle_summary = (
        f"{second.status} OK · receipt {bound.proof_tx[:12]}… ledger {second.body.get('tx', {}).get('ledger')}"
        if second.status == 200
        else f"{second.status} {second.body.get('error', '')} · {second.body.get('reason') or second.body.get('errorReason') or ''}".strip()
    )
    steps.append(
        Step(
            "settle",
            "Present settlement proof",
            placement_status,
            settle_ok,
            settle_summary,
            http_status=second.status,
            data={
                "request_header": "PAYMENT-SIGNATURE",
                "payload": payload,
                "response": second.body,
                "settlement": decode_header(settlement_header) if settlement_header else None,
            },
        )
    )

    receipt = second.body.get("receipt")
    checks = second.body.get("checks") or []
    tx_info = second.body.get("tx")
    outcome = "settled" if second.status == 200 else str(second.body.get("error") or "failed")
    code = "settled" if second.status == 200 else str(second.body.get("error") or second.body.get("errorReason") or "failed")

    # 4. Replay defence (normal scenario): same proof again, and same tx with a new nonce.
    if scenario.get("include_replay") and second.status == 200:
        replay_same = transport.get(spec.path, {HEADER_SIGNATURE: payment_header})
        steps.append(
            Step(
                "replay-same-proof",
                "Replay the same payment proof",
                str(replay_same.status),
                replay_same.status == 402 and replay_same.body.get("error") == "nonce_already_used",
                f"{replay_same.status} {replay_same.body.get('error')} — {replay_same.body.get('detail', '')}".strip(),
                http_status=replay_same.status,
                data={"response": replay_same.body},
            )
        )
        # Fresh challenge for the same resource, then reuse the already-redeemed tx hash.
        fresh = transport.get(spec.path)
        fresh_pr = decode_header(_header(fresh.headers, HEADER_REQUIRED) or "") if fresh.status == 402 else None
        if fresh_pr:
            fresh_req = fresh_pr["accepts"][0]
            replay_payload = build_payment_payload(
                resource_url=(base_url or transport.base_url).rstrip("/") + spec.path,
                description=spec.description,
                requirement=fresh_req,
                tx_hash=bound.proof_tx,
                agent=agent_address,
            )
            replay_new = transport.get(spec.path, {HEADER_SIGNATURE: encode_header(replay_payload)})
            steps.append(
                Step(
                    "replay-new-nonce-same-tx",
                    "Fresh 402 nonce, same redeemed tx hash",
                    str(replay_new.status),
                    replay_new.status == 402 and replay_new.body.get("error") == "tx_already_redeemed",
                    f"{replay_new.status} {replay_new.body.get('error')} — {replay_new.body.get('detail', '')}".strip(),
                    http_status=replay_new.status,
                    data={"response": replay_new.body},
                )
            )

    return ScenarioResult(
        scenario=scenario_id,
        resource_id=spec.id,
        title=spec.title,
        title_ko=spec.title_ko,
        agent_id=spec.agent_id,
        expected_http=expected,
        outcome=outcome,
        http_status=second.status,
        code=code,
        steps=steps,
        receipt=receipt,
        checks=checks,
        tx=tx_info,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _print_result(result: ScenarioResult) -> None:
    line = "=" * 78
    print(line)
    print(f"scenario  {result.scenario}  [{result.outcome}]  scenario_passed={result.passed}  http={result.http_status} code={result.code}")
    print(f"resource  {result.resource_id}  agent={result.agent_id}  expected_http={result.expected_http}")
    print(line)
    for step in result.steps:
        mark = "PASS" if step.ok else "FAIL"
        code = f" {step.http_status}" if step.http_status is not None else ""
        print(f"[{mark}] {step.id:<26} {step.status:<10}{code:<5} {step.summary}")
    if result.checks:
        print("-" * 78)
        for chk in result.checks:
            if chk.get("id") == "outcome":
                decision = {True: "approved", False: "denied"}.get(chk.get("ok"), "unconfirmed")
                print(f"  policy decision: {decision}  {chk.get('detail', '')}".rstrip())
                continue
            print(f"  {'ok  ' if chk.get('ok') else 'FAIL'} {chk.get('id', ''):<20} {chk.get('detail', '')}")
    if result.receipt:
        receipt = {k: result.receipt.get(k) for k in ("transaction", "ledger", "payer", "merchant", "amount", "amount_xlm", "nonce", "approved", "reason")}
        print("-" * 78)
        print("  receipt " + json.dumps(receipt, ensure_ascii=False))
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m x402_demo.agent", description="SoroFence x402 demo agent")
    parser.add_argument("--url", default="http://127.0.0.1:8787", help="console base URL (default http://127.0.0.1:8787)")
    parser.add_argument("--in-process", action="store_true", help="call the merchant service directly instead of HTTP")
    parser.add_argument("--scenario", default="normal", choices=[*SCENARIOS_BY_ID, "all"], help="choose a recorded purchase or run all scenarios")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = parser.parse_args(argv)

    try:
        if args.in_process:
            from fastapi.testclient import TestClient

            from console.app import create_app

            app = create_app(db_path=":memory:")
            with TestClient(app, base_url=args.url) as client:
                service = app.state.console.x402
                if service is None:
                    raise ValueError("x402 merchant is not configured")
                return _run_cli(args, HttpTransport(args.url, client), service.config, service)

        with httpx.Client(base_url=args.url, timeout=60) as client:
            catalog = client.get("/api/x402/catalog").raise_for_status().json()
            config = _catalog_config(catalog)
            return _run_cli(args, HttpTransport(args.url, client), config)
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        print(f"x402 demo failed: {exc}", file=sys.stderr)
        return 1


def _catalog_config(catalog: dict[str, Any]) -> X402Config:
    if not catalog.get("available") or not catalog.get("contract_id"):
        raise ValueError("x402 merchant is not configured")
    local = X402Config.load_default()
    recorded = local.txs_by_hash if local and local.contract_id == catalog["contract_id"] else {}
    transactions = [
        {
            **{key: item[key] for key in ("agent_id", "merchant_id", "amount", "approved", "reason")},
            "kind": "spend",
            "hash": item["proof_tx"],
            "ledger": item.get("proof_ledger"),
            "label": item.get("proof_label"),
            "pre_state": recorded.get(item["proof_tx"], {}).get("pre_state"),
        }
        for item in catalog["resources"] if item.get("proof_tx")
    ]
    return X402Config.from_evidence(
        {"contract_id": catalog["contract_id"], "accounts": catalog["accounts"], "transactions": transactions},
        source=catalog.get("source", "remote"),
    )


def _run_cli(args, transport: HttpTransport, config: X402Config, merchant_service=None) -> int:
    ids = [s["id"] for s in SCENARIOS] if args.scenario == "all" else [args.scenario]
    results: list[ScenarioResult] = []
    for scenario_id in ids:
        # In remote mode a fresh replay reset is requested through the API.
        if not args.in_process:
            httpx.post(args.url.rstrip("/") + "/api/x402/reset", timeout=30).raise_for_status()
        result = run_scenario(
            transport,
            config,
            scenario_id,
            merchant_service=merchant_service,
            base_url=args.url,
        )
        results.append(result)
        if not args.json:
            _print_result(result)

    if args.json:
        print(json.dumps([r.to_dict() for r in results], ensure_ascii=False, indent=2))
    failed = [r for r in results if not r.passed]
    return 1 if failed else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv[1:]))
