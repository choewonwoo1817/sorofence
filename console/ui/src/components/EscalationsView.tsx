import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Inbox, RefreshCw, Send, ShieldCheck } from "lucide-react";
import {
  endpoints,
  type BlastRadius,
  type EscalationItem,
  type EscalationListResponse,
  type EscalationSubmitResponse,
  type LiveStatus,
  type PolicyDiff,
  type PolicyDiffField,
} from "../api";
import { AuditPanel } from "./AuditPanel";
import type { Lang } from "../i18n";
import { budgetDay, fmtUtc, formatXlm, shortId, interpolate, translate } from "../i18n";
import { Badge, Callout, CopyButton, JsonBlock, KeyValue, Panel, Spinner, type BadgeTone } from "./primitives";

const AGENTS = ["agent-research", "agent-outreach", "agent-unknown"];
const MERCHANTS = ["merchant-data-api", "merchant-compute", "merchant-email-api", "merchant-unlisted"];

type Translate = (key: string, vars?: Record<string, string | number>) => string;

function signedPct(pct: string | null | undefined): string {
  if (pct === null || pct === undefined) return "";
  const n = Number(pct);
  if (!Number.isFinite(n)) return "";
  return ` (${n > 0 ? "+" : ""}${pct}%)`;
}

function signedXlm(delta: string): string {
  const n = Number(delta);
  return `${n > 0 ? "+" : ""}${delta} XLM`;
}

function fieldValue(field: PolicyDiffField, side: "before" | "after", t: Translate): string {
  if (field.kind === "amount") {
    const value = side === "before" ? field.before_xlm : field.after_xlm;
    return `${value ?? "0"} XLM`;
  }
  if (field.kind === "timestamp") {
    const iso = side === "before" ? field.before_iso : field.after_iso;
    return iso ?? t("esc.diff.noExpiry");
  }
  const value = side === "before" ? field.before : field.after;
  return String(value);
}

function fieldChange(field: PolicyDiffField, t: Translate): string {
  if (!field.changed) return t("esc.diff.noChange");
  if (field.kind === "amount") {
    return `${signedXlm(field.delta_xlm ?? "0")}${signedPct(field.delta_pct)}`;
  }
  if (field.kind === "timestamp") {
    if (field.delta_days === null || field.delta_days === undefined) return field.direction;
    if (field.delta_days === 0 && field.delta_seconds) {
      const seconds = field.delta_seconds;
      return t("esc.diff.seconds", { n: (seconds > 0 ? "+" : "") + seconds });
    }
    const n = field.delta_days;
    return t("esc.diff.days", { n: `${n > 0 ? "+" : ""}${n}` });
  }
  return field.direction;
}

function PolicyDiffCard({ diff, blast, t }: { diff: PolicyDiff; blast: BlastRadius; t: Translate }) {
  const dailyPct = signedPct(blast.worst_case_daily_delta_pct);
  const dailyDelta = Number(blast.worst_case_daily_delta_xlm);
  const exposureDelta = Number(blast.worst_case_30d_delta_xlm);
  return (
    <div className="diff-card" data-testid="policy-diff-card">
      <div className="diff-head">
        <div>
          <div className="subhead">{t("esc.diff.title")}</div>
          <p className="metric-note">{t("esc.diff.sub")}</p>
        </div>
        <Badge tone={diff.changed ? "warn" : "muted"} mono>
          {diff.changed ? t("esc.diff.changed") : t("esc.diff.unchanged")}
        </Badge>
      </div>

      <div className="diff-table-wrap">
        <table className="table diff-table">
          <thead>
            <tr>
              <th>{t("esc.diff.col.field")}</th>
              <th className="num">{t("esc.diff.col.before")}</th>
              <th className="num">{t("esc.diff.col.after")}</th>
              <th>{t("esc.diff.col.change")}</th>
            </tr>
          </thead>
          <tbody>
            {diff.fields.map((field) => (
              <tr key={field.field} className={field.changed ? "diff-row changed" : "diff-row"}>
                <td className="mono">{t(`esc.diff.field.${field.field}`)}</td>
                <td className="mono num">{fieldValue(field, "before", t)}</td>
                <td className="mono num">{fieldValue(field, "after", t)}</td>
                <td className="mono diff-change">{fieldChange(field, t)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {diff.added_merchants.length > 0 && (
        <div className="diff-merchants">
          <div className="field-label">{t("esc.diff.addedMerchants")}</div>
          {diff.added_merchants.map((address) => (
            <div key={address} className="diff-merchant-row">
              <code className="mono small">{address}</code>
              <InfoNote text={t(blast.worst_case_per_tx_xlm === "0" ? "esc.diff.warn.unavailable" : "esc.diff.warn.newMerchant", {
                address: shortId(address, 8, 6),
                amount: blast.worst_case_per_tx_xlm,
                daily: blast.worst_case_daily_exposure_xlm,
              })} />
            </div>
          ))}
        </div>
      )}

      {diff.removed_merchants.length > 0 && (
        <div className="diff-merchants">
          <div className="field-label">{t("esc.diff.removed")}</div>
          {diff.removed_merchants.map((address) => (
            <div key={address} className="diff-merchant-row"><code className="mono small">{address}</code></div>
          ))}
        </div>
      )}

      <div className="diff-blast">
        <div className="field-label">{t("esc.diff.blast.title")}</div>
        <p className="metric-note">
          {t("esc.diff.blast.basis", { time: fmtUtc(blast.computed_at) })}
        </p>
        <div className="diff-blast-grid">
          <div className="diff-blast-cell">
            <div className="metric-k">{t("esc.diff.blast.daily")}</div>
            <div className="metric-v mono tabular">
              {blast.worst_case_daily_before_xlm} → {blast.worst_case_daily_exposure_xlm} XLM
            </div>
            <div className="metric-note tabular">
              {dailyDelta === 0
                ? t("esc.diff.blast.noDelta")
                : `${dailyDelta > 0 ? "+" : ""}${blast.worst_case_daily_delta_xlm} XLM${dailyPct}`}
            </div>
          </div>
          <div className="diff-blast-cell">
            <div className="metric-k">{t("esc.diff.blast.30d")}</div>
            <div className="metric-v mono tabular">
              {blast.worst_case_30d_before_xlm} → {blast.worst_case_30d_exposure_xlm} XLM
            </div>
            <div className="metric-note tabular">
              {exposureDelta === 0
                ? t("esc.diff.blast.noDelta")
                : `${exposureDelta > 0 ? "+" : ""}${blast.worst_case_30d_delta_xlm} XLM`}
              {" · "}
              {!diff.active.after
                ? t("esc.diff.blast.inactive")
                : blast.horizon_capped_by_expiry
                  ? t("esc.diff.blast.capped", { days: blast.horizon_days })
                  : t("esc.diff.blast.fullHorizon")}
            </div>
          </div>
          <div className="diff-blast-cell">
            <div className="metric-k">{t("esc.diff.blast.perTx")}</div>
            <div className="metric-v mono tabular">{blast.worst_case_per_tx_xlm} XLM</div>
            <div className="metric-note tabular">
              {t("esc.diff.blast.expiry", { expiry: blast.expires_at_iso ?? t("esc.diff.noExpiry") })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function InfoNote({ text }: { text: string }) {
  return <span className="metric-note diff-warn">{text}</span>;
}

function statusTone(status: string): BadgeTone {
  if (status === "open") return "warn";
  if (status === "prepared") return "info";
  if (status === "resolved") return "ok";
  return "muted";
}

export function EscalationsView({ lang, live }: { lang: Lang; live: LiveStatus | null }) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);
  const [queue, setQueue] = useState<EscalationListResponse | null>(null);
  const [auditRefresh, setAuditRefresh] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [agentId, setAgentId] = useState(AGENTS[0]);
  const [merchantId, setMerchantId] = useState(MERCHANTS[3]);
  const [amountXlm, setAmountXlm] = useState("1");
  const [submitting, setSubmitting] = useState(false);
  const [submitResult, setSubmitResult] = useState<EscalationSubmitResponse | null>(null);

  const [owner, setOwner] = useState("");
  const [preparingId, setPreparingId] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [txHash, setTxHash] = useState("");
  const [saving, setSaving] = useState(false);
  const busy = loading || submitting || preparingId !== null || saving;
  const sequence = useRef(0);
  const ownerEdited = useRef(false);
  const selectRequest = (id: string | null) => {
    setSelectedId(id);
    setTxHash("");
  };

  useEffect(() => {
    if (!ownerEdited.current && live?.owner) setOwner(live.owner);
  }, [live?.owner]);

  const load = useCallback(async () => {
    const request = ++sequence.current;
    setLoading(true);
    setError(null);
    try {
      const requests = await endpoints.escalations();
      if (request === sequence.current) setQueue(requests);
    } catch (err) {
      if (request === sequence.current) {
        setQueue(null);
        setError(String(err));
      }
    } finally {
      if (request === sequence.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const submitRequest = async () => {
    setSubmitting(true);
    setError(null);
    setSubmitResult(null);
    try {
      const result = await endpoints.submitEscalation({ agent_id: agentId, merchant_id: merchantId, amount_xlm: amountXlm });
      setSubmitResult(result);
      if (result.item) selectRequest(result.item.id);
      await load();
    } catch (err) {
      setError(`${t("esc.error")} — ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSubmitting(false);
    }
  };

  const prepare = async (item: EscalationItem) => {
    setPreparingId(item.id);
    setError(null);
    try {
      await endpoints.prepareEscalation(item.id, { owner: owner.trim() });
      selectRequest(item.id);
      await load();
    } catch (err) {
      setError(`${t("esc.error")} — ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setPreparingId(null);
    }
  };

  const updateQueue = async (change: () => Promise<unknown>) => {
    setSaving(true);
    setError(null);
    try {
      await change();
      setTxHash("");
      await load();
    } catch (err) {
      setError([t("esc.error"), String(err)].join(" — "));
    } finally {
      setSaving(false);
    }
  };

  const resetQueue = () => {
    if (!window.confirm(lang === "ko"
      ? "처리 이력을 포함한 대기열 전체를 삭제할까요? 되돌릴 수 없습니다."
      : "Delete all requests and their history? This cannot be undone.")) return;
    void updateQueue(async () => {
      setQueue(await endpoints.resetEscalations());
      selectRequest(null);
      setSubmitResult(null);
    });
  };

  const items = queue?.items ?? [];
  const selected = useMemo(() => items.find((item) => item.id === selectedId) ?? null, [items, selectedId]);
  const counts = queue?.counts ?? {};

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">Human-in-the-loop · update_policy · audit export</div>
          <h1 className="page-title">{t("esc.title")}</h1>
          <p className="page-sub">{t("esc.sub")}</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn" onClick={() => { setAuditRefresh((n) => n + 1); void load(); }} disabled={busy}>
            <RefreshCw size={13} className={loading ? "spin" : ""} />
            {t("esc.refresh")}
          </button>
          <button type="button" className="btn" onClick={resetQueue} disabled={busy || items.length === 0}>
            <Inbox size={13} />
            {t("esc.reset")}
          </button>
        </div>
      </div>

      {error && <Callout tone="err">{error}</Callout>}

      <div className="stack">
        <Panel title={t("esc.sim.title")} sub={t("esc.sim.sub")}>
          <div className="preview-form esc-form">
            <label className="field">
              <span className="field-label">{t("esc.sim.agent")}</span>
              <select className="input" disabled={submitting} value={agentId} onChange={(e) => { setSubmitResult(null); setAgentId(e.target.value); }}>
                {AGENTS.map((agent) => (
                  <option key={agent} value={agent}>
                    {agent}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">{t("esc.sim.merchant")}</span>
              <select className="input" disabled={submitting} value={merchantId} onChange={(e) => { setSubmitResult(null); setMerchantId(e.target.value); }}>
                {MERCHANTS.map((merchant) => (
                  <option key={merchant} value={merchant}>
                    {merchant}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span className="field-label">{t("esc.sim.amount")}</span>
              <input className="input mono" disabled={submitting} value={amountXlm} onChange={(e) => { setSubmitResult(null); setAmountXlm(e.target.value); }} inputMode="decimal" />
            </label>
            <div className="field field-action">
              <button type="button" className="btn primary" onClick={submitRequest} disabled={busy}>
                <Send size={13} />
                {submitting ? t("esc.sim.submitting") : t("esc.sim.submit")}
              </button>
            </div>
          </div>

          {submitResult && (
            <div className={`result-box ${submitResult.outcome === "escalated" || submitResult.outcome === "approved" ? "ok" : "err"}`}>
              <div className="result-title">{t("esc.sim.result")}</div>
              <div className="result-note">
                {submitResult.outcome === "escalated"
                  ? t(submitResult.deduplicated ? "esc.sim.dedup" : "esc.sim.queued", { id: submitResult.item?.id ?? "" })
                  : submitResult.outcome === "approved"
                    ? t("esc.sim.approved")
                    : submitResult.outcome === "queue_full"
                      ? (lang === "ko" ? "대기열이 가득 찼습니다. 기존 요청을 처리한 뒤 다시 시도하세요." : submitResult.detail)
                      : t("esc.sim.notEscalatable", { detail: submitResult.detail })}
              </div>
              {submitResult.decision && (
                <div className="result-grid">
                  <div>
                    <div className="metric-k">decision</div>
                    <div className="metric-v mono">{submitResult.decision.approved ? "approved" : submitResult.decision.reason}</div>
                  </div>
                  <div>
                    <div className="metric-k">daily_remaining</div>
                    <div className="metric-v mono">{formatXlm(submitResult.decision.daily_remaining)}</div>
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="esc-owner">
            <label className="field">
              <span className="field-label">{t("esc.owner")}</span>
              <input
                className="input mono"
                value={owner}
                disabled={busy}
                onChange={(e) => { ownerEdited.current = true; setOwner(e.target.value); }}
                placeholder="G…"
                spellCheck={false}
              />
            </label>
            <p className="metric-note">{t("esc.owner.hint")}</p>
          </div>
        </Panel>

        <Panel
          title={t("esc.queue.title")}
          actions={
            <span className="muted small">
              {t("esc.queue.counts", {
                open: counts.open ?? 0,
                prepared: counts.prepared ?? 0,
                resolved: counts.resolved ?? 0,
                dismissed: counts.dismissed ?? 0,
              })}
            </span>
          }
        >
          {!queue && !loading ? (
            <p>{lang === "ko" ? "대기열 조회 실패" : "Queue unavailable"}</p>
          ) : loading && !queue ? (
            <Spinner label={t("common.loading")} />
          ) : items.length === 0 ? (
            <p className="muted">{t("esc.queue.empty")}</p>
          ) : (
            <div className="table-wrap">
              <table className="table esc-table">
                <thead>
                  <tr>
                    <th>{t("esc.col.id")}</th>
                    <th>{t("esc.col.amount")}</th>
                    <th>{t("esc.col.reason")}</th>
                    <th>{t("esc.col.changes")}</th>
                    <th>{t("esc.col.status")}</th>
                    <th>{t("esc.col.actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr key={item.id} className={item.id === selected?.id ? "rt-row selected" : "rt-row"} onClick={() => !busy && selectRequest(item.id)}>
                      <td className="mono nowrap">
                        <button type="button" className="btn sm ghost" disabled={busy} onClick={(e) => { e.stopPropagation(); selectRequest(item.id); }}>{item.id}</button>
                        <div className="cell-sub">{fmtUtc(item.created_at)}</div>
                        {item.contract_id && <div className="cell-sub" title={item.contract_id}>{shortId(item.contract_id, 8, 6)}</div>}
                      </td>
                      <td className="nowrap">
                        <div className="cell-main mono">{formatXlm(item.amount)}</div>
                        <div className="cell-sub mono">
                          {item.agent_id} → {item.merchant_id}
                        </div>
                      </td>
                      <td>
                        <div className="cell-main">{item.reason}</div>
                        <div className="cell-sub">{item.reason_label}</div>
                      </td>
                      <td className="small">
                        {item.analysis_error ? t("esc.invalidSnapshot") : item.proposal.changes.map((change) => (
                          <div key={change.field} className="esc-change">
                            {change.display}
                          </div>
                        ))}
                      </td>
                      <td>
                        <Badge tone={statusTone(item.status)} mono>
                          {t(`esc.status.${item.status}`)}
                        </Badge>
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <div className="esc-actions">
                          {!item.contract_id && item.status === "open" && <span className="small">{t("esc.previewOnly")}</span>}
                          {item.contract_id && !item.analysis_error && (item.status === "open" || item.status === "prepared") && (
                            <button
                              type="button"
                              className="btn sm"
                              onClick={() => prepare(item)}
                              disabled={busy || owner.trim().length === 0}
                            >
                              {preparingId === item.id ? t("esc.action.preparing") : t("esc.action.prepare")}
                            </button>
                          )}
                          {(item.status === "open" || item.status === "prepared") && (
                            <button type="button" className="btn sm ghost" disabled={busy} onClick={() => updateQueue(() => endpoints.dismissEscalation(item.id))}>
                              {t("esc.action.dismiss")}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {selected && (
            <div className="esc-detail">
              {selected.resolution && (
                <div className="kv-list">
                  <KeyValue label={t("esc.col.status")}>
                    {t(`esc.status.${selected.resolution.status}`)} · {fmtUtc(selected.resolution.at)}
                  </KeyValue>
                  {selected.resolution.tx_hash && (
                    <KeyValue label={lang === "ko" ? "입력된 거래 해시" : "Reported transaction hash"}>
                      <span className="mono small" style={{ overflowWrap: "anywhere" }}>{selected.resolution.tx_hash}</span>
                    </KeyValue>
                  )}
                  {selected.resolution.note && <p>{selected.resolution.note}</p>}
                </div>
              )}
              {(selected.status === "prepared" || selected.status === "resolved") && (
                <p className="metric-note">{lang === "ko"
                  ? "해결 처리는 대기열에만 기록됩니다. 온체인 거래 성공 여부는 별도로 확인하세요."
                  : "Marking resolved updates the queue only. Verify the transaction separately on-chain."}</p>
              )}
              {!selected.analysis_error && selected.status === "prepared" && selected.prepared?.xdr ? (
                <>
                  <div className="subhead">{t("esc.prepared.title", { id: selected.id })}</div>
                  <div className="kv-list">
                    <KeyValue label={t("esc.prepared.method")}>
                      <span className="mono">{selected.prepared.method}</span>
                    </KeyValue>
                    <KeyValue label={t("esc.prepared.owner")}>
                      <span className="mono small">{selected.prepared.owner}</span>
                    </KeyValue>
                    <KeyValue label={t("esc.prepared.contract")}>
                      <span className="mono small">{selected.prepared.contract_id}</span>
                    </KeyValue>
                  </div>
                  <div className="xdr-head">
                    <span className="field-label">{t("esc.prepared.xdr")}</span>
                    <CopyButton value={selected.prepared.xdr} label={t("common.copy")} lang={lang} />
                  </div>
                  <pre className="codeblock xdr-block">{selected.prepared.xdr}</pre>
                  <p className="metric-note">{t("esc.prepared.note")}</p>
                  {selected.status === "prepared" && (
                    <div className="esc-resolve">
                      <input
                        className="input mono"
                        disabled={busy}
                        value={txHash}
                        onChange={(e) => setTxHash(e.target.value)}
                        placeholder={t("esc.action.resolve.placeholder")}
                        aria-label={t("esc.action.resolve.tx")}
                        spellCheck={false}
                      />
                      <button type="button" className="btn sm" disabled={busy} onClick={() => updateQueue(() => endpoints.resolveEscalation(selected.id, { tx_hash: txHash.trim() || undefined }))}>
                        <ShieldCheck size={13} />
                        {t("esc.action.resolve")}
                      </button>
                    </div>
                  )}
                </>
              ) : (
                <>
                  <div className="subhead">{selected.id} — {selected.reason_label}</div>
                  <div className="kv-list">
                    {selected.contract_id && (
                      <KeyValue label={t("esc.prepared.contract")}>
                        <span className="mono small">{selected.contract_id}</span>
                      </KeyValue>
                    )}
                    <KeyValue label={t("esc.col.agent")}>
                      <span className="mono small">{selected.agent_address}</span>
                    </KeyValue>
                    <KeyValue label={t("esc.col.merchant")}>
                      <span className="mono small">{shortId(selected.merchant_address, 10, 6)} · {selected.merchant_id}</span>
                    </KeyValue>
                  </div>
                </>
              )}
              {selected.analysis_error ? <Callout tone="err">{t("esc.invalidSnapshot")}</Callout> : (
                <>
                  <div className="subhead">{t("esc.col.changes")}</div>
                  <JsonBlock value={selected.proposal.params.policy} maxHeight={180} />
                  {(selected.policy_diff ?? selected.prepared?.policy_diff) &&
                    (selected.blast_radius ?? selected.prepared?.blast_radius) && (
                      <PolicyDiffCard
                        diff={(selected.policy_diff ?? selected.prepared?.policy_diff) as PolicyDiff}
                        blast={(selected.blast_radius ?? selected.prepared?.blast_radius) as BlastRadius}
                        t={t}
                      />
                    )}
                  <Callout tone="ok">
                    {t("esc.prepared.projected", {
                      date: budgetDay(selected.proposal.projected_decision.day),
                      spent: formatXlm(selected.proposal.projected_decision.spent_today),
                      remaining: formatXlm(selected.proposal.projected_decision.daily_remaining),
                    })}
                  </Callout>
                </>
              )}
            </div>
          )}
        </Panel>
      </div>

      <AuditPanel lang={lang} refresh={auditRefresh} />
    </div>
  );
}
