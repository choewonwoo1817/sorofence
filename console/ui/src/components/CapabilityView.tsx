import { useCallback, useEffect, useMemo, useState } from "react";
import { Play, RefreshCw, RotateCcw, ShieldCheck } from "lucide-react";
import {
  endpoints,
  type AuditChainTamperReport,
  type CapabilityActionResponse,
  type CapabilityProof,
  type CapabilityRecord,
  type CapabilityState,
  type CapabilityBenchmark,
  type CanaryProof,
} from "../api";
import type { Lang } from "../i18n";
import { fmtUtc, interpolate, shortId, translate } from "../i18n";
import { Badge, Callout, ExternalLink, JsonBlock, KeyValue, Panel, Spinner, type BadgeTone } from "./primitives";

function statusTone(status: string): BadgeTone {
  if (status === "active") return "ok";
  if (status === "consumed") return "info";
  if (status === "expired" || status === "canary_armed") return "warn";
  if (status === "revoked" || status === "parent_revoked" || status === "canary_triggered") return "err";
  return "neutral";
}

function reasonTone(reason: string, approved: boolean): BadgeTone {
  if (approved) return "ok";
  if (
    reason === "IntentMismatch" ||
    reason === "CapabilityReplayed" ||
    reason === "AgentQuarantined" ||
    reason === "CapabilityParentRevoked" ||
    reason === "CanaryTriggered"
  ) {
    return "err";
  }
  return "warn";
}

function formatValue(value: string | number): string {
  return typeof value === "number" ? value.toLocaleString("en-US") : value;
}

export function CapabilityView({ lang }: { lang: Lang }) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);

  const [data, setData] = useState<CapabilityState | null>(null);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const busy = submitting || loading;
  const [error, setError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<CapabilityProof | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [mintResource, setMintResource] = useState("market-intel");
  const [mintAmount, setMintAmount] = useState("1.5");
  const [mintAgent, setMintAgent] = useState("agent-research");
  const [mintMerchant, setMintMerchant] = useState("merchant-data-api");
  const [mintExpiry, setMintExpiry] = useState("120");
  const [mintTask, setMintTask] = useState("task-console-001");

  const [allocation, setAllocation] = useState<{ parent: CapabilityRecord; child: CapabilityRecord } | null>(null);
  const [simAmount, setSimAmount] = useState("");
  const [simResource, setSimResource] = useState("");
  const [simPrice, setSimPrice] = useState("");
  const [simAgent, setSimAgent] = useState("");
  const [simMerchant, setSimMerchant] = useState("");
  const [delSubAgent, setDelSubAgent] = useState("agent-data");
  const [delAmount, setDelAmount] = useState("0.5");
  const [delTask, setDelTask] = useState("task-sub-001");
  const [delResource, setDelResource] = useState("market-intel");
  const [benchmark, setBenchmark] = useState<CapabilityBenchmark | null>(null);
  const [canaryProof, setCanaryProof] = useState<CanaryProof | null>(null);
  const [tamperReport, setTamperReport] = useState<AuditChainTamperReport | null>(null);

  const applyState = useCallback((state: CapabilityState) => {
    setData(state);
    setTamperReport(null);
    setAllocation(null);
    setLastResult(null);
  }, []);

  const load = useCallback(async (preferredId?: string | null) => {
    setLoading(true);
    setError(null);
    try {
      const [state, bench, proof] = await Promise.all([
        endpoints.capabilities(),
        endpoints.capabilityBenchmark().catch(() => null),
        endpoints.canaryProof().catch(() => null),
      ]);
      applyState(state);
      setBenchmark(bench);
      setCanaryProof(proof);
      const current = state.capabilities.find((cap) => cap.cap_id === preferredId) ?? state.capabilities[0];
      setSelectedId(current?.cap_id ?? null);
      setSimCapabilityDefaults(current ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [applyState]);

  useEffect(() => {
    void load();
  }, [load]);

  const agents = useMemo(() => Object.keys(data?.accounts ?? {}).filter((id) => id.startsWith("agent-")), [data]);
  const merchants = useMemo(() => Object.keys(data?.accounts ?? {}).filter((id) => id.startsWith("merchant-")), [data]);
  const selectedCap = data?.capabilities.find((cap) => cap.cap_id === selectedId) ?? data?.capabilities[0] ?? null;
  const subAgents = agents.filter((id) => id !== selectedCap?.agent_id);
  const chosenSubAgent = subAgents.includes(delSubAgent) ? delSubAgent : (subAgents[0] ?? "");
  const merchantBlocked = selectedCap && data?.allowed_merchants?.[chosenSubAgent]?.includes(selectedCap.merchant_id) === false;
  const canDelegate = selectedCap?.status === "active" && selectedCap.max_amount !== "0" &&
    !data?.circuit_breakers?.[selectedCap.agent_id]?.quarantined;
  const expiryValid = /^[0-9]+$/.test(mintExpiry) && Number(mintExpiry) >= 1 && Number(mintExpiry) <= 17280;
  const capsById = useMemo(() => {
    const map = new Map<string, CapabilityRecord>();
    for (const cap of data?.capabilities ?? []) map.set(cap.cap_id, cap);
    return map;
  }, [data]);

  const resetDemo = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.resetCapabilities();
      applyState(res.state);
      setSelectedId(res.state.capabilities[0]?.cap_id ?? null);
      setSimCapabilityDefaults(res.state.capabilities[0] ?? null);
      setMintResource("market-intel");
      setMintAmount("1.5");
      setMintAgent("agent-research");
      setMintMerchant("merchant-data-api");
      setMintExpiry("120");
      setMintTask("task-console-001");
      setDelSubAgent("agent-data");
      setDelAmount("0.5");
      setDelResource("market-intel");
      setDelTask("task-sub-001");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const plantCanary = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.registerCanary({
        agent_id: mintAgent,
        merchant_id: mintMerchant,
        resource: "admin-debug-export",
        max_amount_xlm: "1.0",
        label: "canary-trap",
      });
      applyState(res.state);
      setSelectedId(res.result.cap_id);
      setSimCapabilityDefaults(res.result);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const runTamperCheck = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.verifyAuditChain();
      setTamperReport(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const setSimCapabilityDefaults = (cap: CapabilityRecord | null) => {
    setSimAmount(cap?.max_amount_xlm ?? "");
    setSimResource("");
    setSimPrice("");
    setSimAgent("");
    setSimMerchant("");
  };

  const pickCapability = (cap: CapabilityRecord) => {
    setAllocation(null);
    setLastResult(null);
    setSelectedId(cap.cap_id);
    setSimCapabilityDefaults(cap);
  };

  const mint = async () => {
    if (!expiryValid) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.mintCapability({
        agent_id: mintAgent,
        merchant_id: mintMerchant,
        resource: mintResource.trim(),
        task_id: mintTask.trim(),
        max_amount_xlm: mintAmount.trim(),
        expiry_offset_ledgers: Number(mintExpiry),
        label: "manual",
      });
      applyState(res.state);
      setSelectedId(res.result.cap_id);
      setSimCapabilityDefaults(res.result);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const revoke = async (cap: CapabilityRecord) => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.revokeCapability(cap.cap_id);
      applyState(res.state);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const redeem = async (cap: CapabilityRecord, payload: Parameters<typeof endpoints.redeemCapability>[1]) => {
    setSubmitting(true);
    setError(null);
    try {
      const res: CapabilityActionResponse = await endpoints.redeemCapability(cap.cap_id, payload);
      applyState(res.state);
      setSimCapabilityDefaults(res.result.capability);
      setLastResult(res.result);
      setSelectedId(cap.cap_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const submitSimulation = async () => {
    if (!selectedCap) return;
    const payload: Parameters<typeof endpoints.redeemCapability>[1] = {};
    if (simAmount.trim()) payload.amount_xlm = simAmount.trim();
    if (simResource.trim()) payload.attempt_resource = simResource.trim();
    if (simPrice.trim()) payload.attempt_max_unit_price_xlm = simPrice.trim();
    if (simAgent) payload.agent_id = simAgent;
    if (simMerchant) payload.merchant_id = simMerchant;
    await redeem(selectedCap, payload);
  };

  const enableDelegation = async (cap: CapabilityRecord) => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.enableDelegation(cap.cap_id, 2);
      applyState(res.state);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const delegateChild = async (cap: CapabilityRecord) => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.delegateCapability(cap.cap_id, {
        sub_agent_id: chosenSubAgent,
        task_id: delTask.trim(),
        child_max_amount_xlm: delAmount.trim(),
        resource: delResource.trim() || "market-intel",
      });
      applyState(res.state);
      setAllocation(res.result);
      setSelectedId(res.result.child.cap_id);
      setSimCapabilityDefaults(res.result.child);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const configureCb = async (agentId: string, threshold: number) => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.configureCircuitBreaker(agentId, threshold);
      applyState(res.state);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const clearCb = async (agentId: string) => {
    setSubmitting(true);
    setError(null);
    try {
      const res = await endpoints.clearQuarantine(agentId);
      applyState(res.state);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  if (error && !data) {
    return (
      <div className="page">
        <Callout tone="err">
          {t("cap.error")} — {error}
        </Callout>
        <button type="button" className="btn" onClick={() => void load()}>{t("common.retry")}</button>
      </div>
    );
  }
  if (!data) {
    return (
      <div className="page">
        <Spinner label={t("common.loading")} />
      </div>
    );
  }

  const stats = data.stats;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">{t("cap.kicker")}</div>
          <h1 className="page-title">{t("cap.title")}</h1>
          <p className="page-sub">{t("cap.sub")}</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn" onClick={() => void plantCanary()} disabled={busy}>
            <ShieldCheck size={13} />
            {t("cap.sentinel.canary.plant")}
          </button>
          <button type="button" className="btn" onClick={resetDemo} disabled={busy}>
            <RotateCcw size={13} />
            {t("cap.reset")}
          </button>
          <button type="button" className="btn" onClick={() => void load(selectedId)} disabled={loading || busy}>
            <RefreshCw size={13} className={loading ? "spin" : ""} />
            {t("cap.refresh")}
          </button>
        </div>
      </div>

      {error && (
        <Callout tone="err">
          {t("cap.error")} — {error}
        </Callout>
      )}

      <div className="cap-stats">
        {(
          [
            ["total", stats.total, "neutral"],
            ["active", stats.active, "ok"],
            ["consumed", stats.consumed, "info"],
            ["expired", stats.expired, "warn"],
            ["revoked", stats.revoked, "err"],
            ["blocked", stats.blocked_attempts, "err"],
          ] as Array<[string, number, BadgeTone]>
        ).map(([key, value, tone]) => (
          <div key={key} className="cap-stat">
            <div className="cap-stat-k">{t(`cap.stats.${key}`)}</div>
            <div className="cap-stat-v mono">
              <Badge tone={tone}>{value}</Badge>
            </div>
          </div>
        ))}
      </div>

      <Panel title={t("cap.list.title")} sub={t("cap.list.sub")}>
        <div className="kv-list cap-ledger-row">
          <KeyValue label={t("cap.ledger")}>
            <span className="mono">{data.ledger.toLocaleString("en-US")}</span>
          </KeyValue>
          <KeyValue label={t("cap.vault")}>
            <span className="mono">{data.vault_balance_xlm} XLM</span>
          </KeyValue>
          <KeyValue label={t("cap.model")}>
            <span className="muted small">{data.model}</span>
          </KeyValue>
        </div>
        <div className="table-wrap">
          <table className="table cap-table">
            <thead>
              <tr>
                <th>{t("cap.col.token")}</th>
                <th>{t("cap.col.route")}</th>
                <th className="num">{t("cap.col.max")}</th>
                <th>{t("cap.col.expiry")}</th>
                <th>{t("cap.col.intent")}</th>
                <th>{t("cap.col.nullifier")}</th>
                <th>{t("cap.col.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {data.capabilities.map((cap) => {
                const isSelected = selectedCap?.cap_id === cap.cap_id;
                return (
                  <tr
                    key={cap.cap_id}
                    className={isSelected ? "selected" : ""}
                    onClick={() => !busy && pickCapability(cap)}
                  >
                    <td>
                      <div className="cell-main mono" title={cap.cap_id}>
                        {cap.label || "manual"} · {shortId(cap.cap_id, 8, 6)}
                      </div>
                      <div className="cell-sub">
                        <Badge tone={statusTone(cap.status)}>{t(`cap.status.${cap.status}`)}</Badge>{" "}
                        {cap.delegation && (
                          <Badge tone="info" mono>
                            d{cap.delegation.depth}/{cap.delegation.max_depth}
                            {cap.delegation.parent_cap_id ? ` ← ${shortId(cap.delegation.parent_cap_id, 4, 4)}` : " root"}
                          </Badge>
                        )}{" "}
                        <span className="muted">{t("cap.col.proofs", { n: cap.proof_count })}</span>
                      </div>
                    </td>
                    <td>
                      <div className="cell-main mono">{cap.agent_id}</div>
                      <div className="cell-sub mono">→ {cap.merchant_id}</div>
                    </td>
                    <td className="num mono">{cap.max_amount_xlm} XLM</td>
                    <td>
                      <div className="mono">{cap.expiry_ledger.toLocaleString("en-US")}</div>
                      <div className="cell-sub">{t("cap.expiry.now", { ledger: data.ledger.toLocaleString("en-US") })}</div>
                    </td>
                    <td>
                      <span className="mono small" title={cap.intent_hash}>
                        {shortId(cap.intent_hash, 10, 6)}
                      </span>
                    </td>
                    <td>
                      {cap.nullifier ? (
                        <Badge tone="info" mono>
                          {t("cap.nullifier.consumed", { ledger: cap.nullifier.consumed_ledger.toLocaleString("en-US") })}
                        </Badge>
                      ) : (
                        <Badge tone="muted" mono>
                          {t("cap.nullifier.unused")}
                        </Badge>
                      )}
                    </td>
                    <td>
                      <div className="cap-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={(ev) => {
                            ev.stopPropagation();
                            void redeem(cap, { amount_xlm: cap.max_amount_xlm });
                          }}
                        >
                          <Play size={11} />
                          {t("cap.redeemExact")}
                        </button>
                        {cap.active && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={(ev) => {
                              ev.stopPropagation();
                              void revoke(cap);
                            }}
                          >
                            {t("cap.revoke")}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="grid-2">
        <Panel title={t("cap.mint.title")} sub={t("cap.mint.sub")}>
          <div className="esc-form cap-form">
            <label className="field">
              <span className="field-label">{t("cap.mint.resource")}</span>
              <input className="input" value={mintResource} onChange={(ev) => setMintResource(ev.target.value)} maxLength={64} />
            </label>
            <label className="field">
              <span className="field-label">{t("cap.mint.amount")}</span>
              <input className="input" value={mintAmount} onChange={(ev) => setMintAmount(ev.target.value)} inputMode="decimal" maxLength={32} />
            </label>
            <label className="field">
              <span className="field-label">{t("cap.mint.agent")}</span>
              <select className="input" value={mintAgent} onChange={(ev) => setMintAgent(ev.target.value)}>
                {agents.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">{t("cap.mint.merchant")}</span>
              <select className="input" value={mintMerchant} onChange={(ev) => setMintMerchant(ev.target.value)}>
                {merchants.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">{t("cap.mint.expiry")}</span>
              <input className="input" aria-invalid={!expiryValid} value={mintExpiry} onChange={(ev) => setMintExpiry(ev.target.value)} inputMode="numeric" maxLength={6} />
              {!expiryValid && <span role="alert">{t("cap.mint.invalidExpiry")}</span>}
            </label>
            <label className="field">
              <span className="field-label">{t("cap.mint.task")}</span>
              <input className="input" value={mintTask} onChange={(ev) => setMintTask(ev.target.value)} maxLength={64} />
            </label>
          </div>
          <div className="cap-form-actions">
            <button type="button" className="btn" onClick={() => void mint()} disabled={busy || !expiryValid}>
              <ShieldCheck size={13} />
              {busy ? t("cap.busy") : t("cap.mint.submit")}
            </button>
          </div>
        </Panel>

        <Panel title={t("cap.sim.title")} sub={t("cap.sim.sub")}>
          <div className="esc-form cap-form">
            <label className="field">
              <span className="field-label">{t("cap.sim.capability")}</span>
              <select
                className="input"
                value={selectedCap?.cap_id ?? ""}
                disabled={busy}
                onChange={(ev) => {
                  const cap = capsById.get(ev.target.value);
                  if (cap) pickCapability(cap);
                }}
              >
                {data.capabilities.map((cap) => (
                  <option key={cap.cap_id} value={cap.cap_id}>
                    {cap.label || "manual"} · {cap.status} · {shortId(cap.cap_id, 6, 4)}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">{t("cap.sim.amount")}</span>
              <input className="input" value={simAmount} onChange={(ev) => setSimAmount(ev.target.value)} inputMode="decimal" maxLength={32} />
            </label>
            <label className="field">
              <span className="field-label">{t("cap.sim.resource")}</span>
              <input className="input" value={simResource} onChange={(ev) => setSimResource(ev.target.value)} maxLength={64} placeholder="threat-feed" />
            </label>
            <label className="field">
              <span className="field-label">{t("cap.sim.price")}</span>
              <input className="input" value={simPrice} onChange={(ev) => setSimPrice(ev.target.value)} inputMode="decimal" maxLength={32} placeholder="4" />
            </label>
            <label className="field">
              <span className="field-label">{t("cap.sim.agent")}</span>
              <select className="input" value={simAgent} onChange={(ev) => setSimAgent(ev.target.value)}>
                <option value="">{t("cap.sim.none")}</option>
                {agents.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">{t("cap.sim.merchant")}</span>
              <select className="input" value={simMerchant} onChange={(ev) => setSimMerchant(ev.target.value)}>
                <option value="">{t("cap.sim.none")}</option>
                {merchants.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="cap-form-actions">
            <button type="button" className="btn" onClick={() => void submitSimulation()} disabled={busy || !selectedCap}>
              <Play size={13} />
              {busy ? t("cap.busy") : t("cap.sim.submit")}
            </button>
          </div>
          {lastResult && (
            <Callout tone={lastResult.approved ? "ok" : "err"}>
              {t("cap.sim.last")}: <strong>{lastResult.approved ? t("cap.proof.approved") : t("cap.proof.denied")}</strong>{" "}
              {!lastResult.approved && <span className="mono">· {lastResult.reason}</span>} ·{" "}
              {lastResult.amount_xlm} XLM · {t("cap.proof.nullifierAfter")}:{" "}
              <Badge tone={lastResult.nullifier_after ? "info" : "muted"} mono>
                {lastResult.nullifier_after ? t("cap.nullifier.used") : t("cap.nullifier.unused")}
              </Badge>
            </Callout>
          )}
        </Panel>
      </div>

      <div className="grid-2">
        <Panel title={t("cap.delegation.cb.title")} sub={t("cap.delegation.cb.sub")}>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("cap.mint.agent")}</th>
                  <th>{t("cap.delegation.cb.state")}</th>
                  <th className="num">{t("cap.delegation.cb.streak")}</th>
                  <th>{t("cap.col.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(data.circuit_breakers ?? {}).map(([agentId, cb]) => {
                  const tone: BadgeTone = cb.quarantined
                    ? "err"
                    : cb.max_consecutive_denials > 0
                      ? "ok"
                      : "muted";
                  const labelKey = cb.quarantined
                    ? "cap.delegation.cb.quarantined"
                    : cb.max_consecutive_denials > 0
                      ? "cap.delegation.cb.armed"
                      : "cap.delegation.cb.disabled";
                  return (
                    <tr key={agentId}>
                      <td className="mono">{agentId}</td>
                      <td>
                        <Badge tone={tone} mono>
                          {t(labelKey)}
                        </Badge>
                      </td>
                      <td className="num mono">
                        {cb.consecutive_denials}/{cb.max_consecutive_denials || "∞"}
                      </td>
                      <td>
                        <div className="cap-actions">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={() => void configureCb(agentId, cb.max_consecutive_denials > 0 ? 0 : 3)}
                          >
                            {cb.max_consecutive_denials > 0 ? t("cap.delegation.cb.disable") : t("cap.delegation.cb.arm")}
                          </button>
                          {cb.quarantined && (
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={busy}
                              onClick={() => void clearCb(agentId)}
                            >
                              {t("cap.delegation.cb.clear")}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title={t("cap.delegation.a2a.title")} sub={t("cap.delegation.a2a.sub")}>
          {selectedCap ? (
            <>
              <div className="kv-list">
                <KeyValue label={t("cap.delegation.a2a.selected")}>
                  <span className="mono">
                    {selectedCap.label || "manual"} · {selectedCap.max_amount_xlm} XLM
                  </span>
                </KeyValue>
                <KeyValue label={t("cap.delegation.a2a.policy")}>
                  <span className="mono">
                    {selectedCap.delegation
                      ? t("cap.delegation.a2a.depth", { depth: selectedCap.delegation.depth,
                          limit: selectedCap.delegation.max_depth, amount: selectedCap.delegation.delegated_amount_xlm })
                      : t("cap.delegation.cb.disabled")}
                  </span>
                </KeyValue>
              </div>
              <div className="esc-form cap-form">
                <label className="field">
                  <span className="field-label">{t("cap.delegation.a2a.agent")}</span>
                  <select
                    className="input"
                    value={chosenSubAgent}
                    onChange={(ev) => setDelSubAgent(ev.target.value)}
                  >
                    {subAgents
                      .map((id) => (
                        <option key={id} value={id}>
                          {id}
                        </option>
                      ))}
                  </select>
                </label>
                <label className="field">
                  <span className="field-label">{t("cap.delegation.a2a.amount")}</span>
                  <input
                    className="input"
                    value={delAmount}
                    onChange={(ev) => setDelAmount(ev.target.value)}
                    inputMode="decimal"
                    maxLength={32}
                  />
                </label>
                <label className="field">
                  <span className="field-label">{t("cap.mint.task")}</span>
                  <input className="input" value={delTask} onChange={(ev) => setDelTask(ev.target.value)} maxLength={64} />
                </label>
                <label className="field">
                  <span className="field-label">{t("cap.delegation.a2a.resource")}</span>
                  <input
                    className="input"
                    value={delResource}
                    onChange={(ev) => setDelResource(ev.target.value)}
                    maxLength={64}
                  />
                </label>
              </div>
              {allocation && (
                <Callout tone="ok">
                  <span role="status">{t("cap.delegation.a2a.receipt", {
                    parent: allocation.parent.max_amount_xlm, child: allocation.child.max_amount_xlm,
                    agent: allocation.child.agent_id, merchant: allocation.child.merchant_id,
                  })}</span>
                </Callout>
              )}
              {merchantBlocked && (
                <Callout tone="warn">
                  {t("cap.delegation.a2a.warn", { agent: chosenSubAgent, merchant: selectedCap.merchant_id })}
                </Callout>
              )}
              <div className="cap-form-actions cap-actions">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy || !canDelegate || !!selectedCap.delegation}
                  onClick={() => void enableDelegation(selectedCap)}
                >
                  {t("cap.delegation.a2a.enable")}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy || !canDelegate || !chosenSubAgent || !delTask.trim() || !selectedCap.delegation ||
                    selectedCap.delegation.depth >= selectedCap.delegation.max_depth}
                  onClick={() => void delegateChild(selectedCap)}
                >
                  {t("cap.delegation.a2a.delegate")}
                </button>
              </div>
            </>
          ) : (
            <p className="muted">Select a capability above.</p>
          )}
        </Panel>
      </div>

      {data.audit_chain && (
        <Panel title={t("cap.sentinel.audit.title")} sub={t("cap.sentinel.audit.sub")}>
          <div className="kv-list cap-ledger-row">
            <KeyValue label={t("cap.sentinel.audit.seq")}>
              <span className="mono">#{data.audit_chain.head.seq}</span>
            </KeyValue>
            <KeyValue label={t("cap.sentinel.audit.head")}>
              <span className="mono small" title={data.audit_chain.head.head}>
                {shortId(data.audit_chain.head.head, 12, 10)}
              </span>
            </KeyValue>
            <KeyValue label={t("cap.sentinel.audit.integrity")}>
              <Badge tone={data.audit_chain.verification.ok ? "ok" : "err"} mono>
                {data.audit_chain.verification.ok ? t("cap.sentinel.audit.pass") : t("cap.sentinel.audit.fail")}
              </Badge>
            </KeyValue>
          </div>
          <div className="cap-form-actions">
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void runTamperCheck()}>
              <ShieldCheck size={12} />
              {t("cap.sentinel.audit.verify")}
            </button>
          </div>
          {tamperReport && (
            <div className="kv-list" style={{ marginTop: 10 }}>
              <KeyValue label={t("cap.sentinel.audit.original")}>
                <Badge tone={tamperReport.authentic.ok ? "ok" : "err"} mono>
                  {tamperReport.authentic.ok ? `${t("cap.sentinel.audit.pass")} (${tamperReport.entries_count})` : t("cap.sentinel.audit.fail")}
                </Badge>
              </KeyValue>
              <KeyValue label={t("cap.sentinel.audit.omitted")}>
                <Badge tone={!tamperReport.tamper_omit_first.ok ? "ok" : "err"} mono>
                  {!tamperReport.tamper_omit_first.ok
                    ? `${t("cap.sentinel.audit.detected")} (${tamperReport.tamper_omit_first.error})`
                    : t("cap.sentinel.audit.missed")}
                </Badge>
              </KeyValue>
            </div>
          )}
        </Panel>
      )}

      {canaryProof?.available && canaryProof.policy_v7 && (
        <Panel title={t("cap.sentinel.proof.title")} sub={t("cap.sentinel.proof.sub")}>
          <div className="kv-list cap-ledger-row">
            <KeyValue label="SoroFence policy">
              <ExternalLink className="mono" href={canaryProof.policy_v7.explorer_url}>
                {canaryProof.policy_v7.contract_id}
              </ExternalLink>
            </KeyValue>
            {canaryProof.smart_account && (
              <KeyValue label="SoroFenceSmartAccount (__check_auth)">
                <ExternalLink className="mono" href={canaryProof.smart_account.explorer_url}>
                  {canaryProof.smart_account.contract_id}
                </ExternalLink>
              </KeyValue>
            )}
            {canaryProof.policy_v7.audit_head_hex && (
              <KeyValue label="Verified On-Chain Audit Head">
                <Badge tone={canaryProof.policy_v7.audit_chain_verified ? "ok" : "err"} mono>
                  seq #{canaryProof.policy_v7.audit_head_seq} · {shortId(canaryProof.policy_v7.audit_head_hex, 8, 6)}
                </Badge>
              </KeyValue>
            )}
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("cap.bench.contract")}</th>
                  <th>{t("cap.bench.step")}</th>
                  <th>{t("cap.bench.outcome")}</th>
                  <th className="num">{t("cap.bench.fee")}</th>
                  <th className="num">{lang === "ko" ? "거래 명령어 예산" : "Instruction budget"}</th>
                  <th>{t("cap.bench.tx")}</th>
                </tr>
              </thead>
              <tbody>
                {canaryProof.policy_v7.steps.map((step) => (
                  <tr key={`p7-${step.id}`}>
                    <td className="mono small">Policy</td>
                    <td>{step.label}</td>
                    <td>
                      <Badge tone={step.status !== "SUCCESS" ? "err" : step.outcome.startsWith("DENIED") ? "warn" : "ok"} mono>
                        {step.outcome}
                      </Badge>
                    </td>
                    <td className="num mono">
                      {step.fee_charged_stroops !== null ? step.fee_charged_stroops.toLocaleString("en-US") : "—"}
                    </td>
                    <td className="num mono">
                      {step.cpu_insns !== null ? step.cpu_insns.toLocaleString("en-US") : "—"}
                    </td>
                    <td>
                      <ExternalLink className="mono small" href={step.explorer_url}>
                        {shortId(step.tx_hash, 8, 6)} (L{step.ledger})
                      </ExternalLink>
                    </td>
                  </tr>
                ))}
                {(canaryProof.smart_account?.steps ?? []).map((step) => (
                  <tr key={`sa-${step.id}`}>
                    <td className="mono small">SmartAccount</td>
                    <td>{step.label}</td>
                    <td>
                      <Badge tone={step.status === "SUCCESS" ? "ok" : "warn"} mono>
                        {step.outcome}
                      </Badge>
                    </td>
                    <td className="num mono">
                      {step.fee_charged_stroops !== null ? step.fee_charged_stroops.toLocaleString("en-US") : "—"}
                    </td>
                    <td className="num mono">
                      {step.cpu_insns !== null ? step.cpu_insns.toLocaleString("en-US") : "—"}
                    </td>
                    <td>
                      <ExternalLink className="mono small" href={step.explorer_url}>
                        {shortId(step.tx_hash, 8, 6)} (L{step.ledger})
                      </ExternalLink>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {benchmark?.available && benchmark.steps && benchmark.steps.length > 0 && (
        <Panel title={t("cap.delegation.bench.title")} sub={t("cap.delegation.bench.sub")}>
          <div className="kv-list cap-ledger-row">
            <KeyValue label="Testnet Contract">
              {benchmark.explorer_url ? (
                <ExternalLink className="mono" href={benchmark.explorer_url}>
                  {benchmark.contract_id}
                </ExternalLink>
              ) : (
                <span className="mono">{benchmark.contract_id}</span>
              )}
            </KeyValue>
            {benchmark.wasm && (
              <KeyValue label="WASM">
                <span className="mono">
                  {benchmark.wasm.size.toLocaleString("en-US")} B · {shortId(benchmark.wasm.sha256, 10, 6)}
                </span>
              </KeyValue>
            )}
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("cap.bench.step")}</th>
                  <th>{t("cap.bench.method")}</th>
                  <th>{t("cap.bench.outcome")}</th>
                  <th className="num">{t("cap.bench.fee")}</th>
                  <th className="num">{lang === "ko" ? "시뮬레이션 명령어 수" : "Simulated instructions"}</th>
                  <th>{t("cap.bench.tx")}</th>
                </tr>
              </thead>
              <tbody>
                {benchmark.steps.map((step) => (
                  <tr key={step.id}>
                    <td>{step.label}</td>
                    <td className="mono small">{step.method}</td>
                    <td>
                      <Badge tone={step.status !== "SUCCESS" ? "err" : step.outcome.startsWith("DENIED") ? "warn" : "ok"} mono>
                        {step.outcome}
                      </Badge>
                    </td>
                    <td className="num mono">
                      {step.fee_charged_stroops !== null ? step.fee_charged_stroops.toLocaleString("en-US") : "—"}
                    </td>
                    <td className="num mono">
                      {step.cpu_insns !== null ? step.cpu_insns.toLocaleString("en-US") : "—"}
                    </td>
                    <td>
                      <ExternalLink className="mono small" href={step.explorer_url}>
                        {shortId(step.tx_hash, 8, 6)} (L{step.ledger})
                      </ExternalLink>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <Panel title={t("cap.proofs.title")} sub={t("cap.proofs.sub")}>
        {data.proofs.length === 0 ? (
          <p className="muted">{t("cap.proofs.empty")}</p>
        ) : (
          <div className="cap-proofs">
            {data.proofs.map((proof) => {
              const authorizedCap = capsById.get(proof.cap_id);
              const diff = proof.intent_diff;
              return (
                <article key={`${proof.seq}-${proof.cap_id}`} className={`cap-proof${proof.approved ? "" : " denied"}`}>
                  <header className="cap-proof-head">
                    <div className="cap-proof-title">
                      <span className="mono">#{proof.seq}</span>{" "}
                      <strong>{proof.label || "manual"}</strong>{" "}
                      <Badge tone={reasonTone(proof.reason, proof.approved)} mono>
                        {proof.approved ? t("cap.proof.approved") : t("cap.proof.denied")}
                      </Badge>{" "}
                      {!proof.approved && <span className="mono cap-reason">{proof.reason}</span>}
                    </div>
                    <div className="cap-proof-meta mono">
                      {proof.agent_id} → {proof.merchant_id} · {proof.amount_xlm} XLM · ledger {proof.ledger.toLocaleString("en-US")} ·{" "}
                      {fmtUtc(proof.timestamp)}
                    </div>
                  </header>

                  <div className="cap-proof-grid">
                    <div>
                      <div className="field-label">{t("cap.proof.authorized")}</div>
                      <code className="mono small cap-hash" title={proof.authorized_intent_hash}>
                        {proof.authorized_intent_hash}
                      </code>
                    </div>
                    <div>
                      <div className="field-label">{t("cap.proof.attempted")}</div>
                      <code className="mono small cap-hash" title={proof.attempted_intent_hash}>
                        {proof.attempted_intent_hash}
                      </code>
                    </div>
                    <div>
                      <div className="field-label">{t("cap.proof.nullifierAfter")}</div>
                      <Badge tone={proof.nullifier_after ? "info" : "muted"} mono>
                        {proof.nullifier_after ? t("cap.nullifier.used") : t("cap.nullifier.unused")}
                      </Badge>{" "}
                      <Badge tone={statusTone(proof.status_after)} mono>
                        {t(`cap.status.${proof.status_after}`)}
                      </Badge>
                    </div>
                    <div>
                      <div className="field-label">{t("cap.proof.intentDiff")}</div>
                      {diff && diff.fields.length > 0 ? (
                        <Badge tone="err" mono>
                          {t("cap.proof.changed", { n: diff.fields.length })}
                        </Badge>
                      ) : (
                        <span className="muted small">{t("cap.proof.noDiff")}</span>
                      )}
                    </div>
                  </div>

                  <div className="cap-proof-hash-state">
                    <Badge tone={proof.intent_matches ? "ok" : "err"} mono>
                      {proof.intent_matches ? t("cap.proof.same") : t("cap.proof.different")}
                    </Badge>
                  </div>

                  {diff && diff.fields.length > 0 && (
                    <div className="table-wrap cap-diff-wrap">
                      <table className="table cap-diff-table">
                        <thead>
                          <tr>
                            <th>{t("cap.proof.field")}</th>
                            <th>{t("cap.proof.expected")}</th>
                            <th>{t("cap.proof.actual")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {diff.fields.map((field) => (
                            <tr key={field.field}>
                              <td className="mono">{field.field}</td>
                              <td className="mono cap-expected">{formatValue(field.expected)}</td>
                              <td className="mono cap-actual">{formatValue(field.actual)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {!proof.approved && proof.intent_diff && proof.attempted_intent && (
                    <details className="cap-json">
                      <summary>{t("cap.proof.attemptedIntent")}</summary>
                      <JsonBlock value={proof.attempted_intent} maxHeight={200} />
                    </details>
                  )}
                  {authorizedCap?.canonical_intent_json && (
                    <details className="cap-json">
                      <summary>{t("cap.proof.canonical")}</summary>
                      <JsonBlock value={authorizedCap.canonical_intent_json} maxHeight={200} />
                    </details>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </Panel>
    </div>
  );
}
