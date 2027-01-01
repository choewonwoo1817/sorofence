import { TestnetRecords } from "./TestnetRecords";
import { useEffect, useMemo, useRef, useState } from "react";
import { Check, Play, RotateCcw, X } from "lucide-react";
import {
  endpoints,
  type CatalogResource,
  type CatalogResponse,
  type RegistryStats,
  type ScenarioResult,
  type ScenarioStep,
} from "../api";
import { paymentDisplay } from "../paymentDisplay";
import type { Lang } from "../i18n";
import { formatXlm, shortId, interpolate, translate } from "../i18n";
import { Badge, Callout, ExternalLink, JsonBlock, Panel, Spinner, type BadgeTone } from "./primitives";

interface X402LabProps {
  lang: Lang;
  catalogError: boolean;
  catalog: CatalogResponse | null;
  onCatalogChange: () => void;
}

function resTitle(lang: Lang, r: CatalogResource): string {
  return (lang === "ko" && r.title_ko) || r.title;
}

function resDescription(lang: Lang, r: CatalogResource): string {
  return (lang === "ko" && r.description_ko) || r.description;
}

function stepTone(status: string): BadgeTone {
  if (status === "200" || status === "approved") return "ok";
  if (status === "403" || status === "denied") return "err";
  if (status === "402") return "info";
  if (status === "unavailable" || status === "missing" || status === "skipped") return "warn";
  return /^[45][0-9]{2}$/.test(status) ? "warn" : "neutral";
}

function findStep(result: ScenarioResult | null, id: string): ScenarioStep | undefined {
  return result?.steps.find((s) => s.id === id);
}

export function X402Lab({ lang, catalog, catalogError, onCatalogChange }: X402LabProps) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);

  const [selected, setSelected] = useState<string>("normal");
  const [result, setResult] = useState<ScenarioResult | null>(null);
  const [selectedStepId, setSelectedStepId] = useState<string | null>(null);
  const [running, setRunning] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [registry, setRegistry] = useState<RegistryStats | null>(null);
  const [batch, setBatch] = useState<ScenarioResult[] | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  function showResult(record: ScenarioResult) {
    setSelected(record.scenario);
    setResult(record);
    setSelectedStepId(record.steps.find((step) => !step.ok)?.id ?? "settle");
  }

  useEffect(() => {
    if (catalog?.registry) setRegistry(catalog.registry);
  }, [catalog]);

  const scenarios = catalog?.scenarios ?? [];
  const resourceById = useMemo(() => {
    const map = new Map<string, CatalogResource>();
    for (const r of catalog?.resources ?? []) map.set(r.id, r);
    return map;
  }, [catalog]);

  const selectedMeta = scenarios.find((s) => s.id === selected);
  const selectedResource = selectedMeta ? resourceById.get(selectedMeta.resource) : undefined;

  const normalScenarios = scenarios.filter((s) => resourceById.get(s.resource)?.scenario === "normal");
  const rogueScenarios = scenarios.filter((s) => resourceById.get(s.resource)?.scenario === "rogue");

  const runOne = async (scenarioId: string, reset = true) => {
    setSelected(scenarioId);
    setRunning(scenarioId);
    setBatch(null);
    setError(null);
    setResult(null);
    setSelectedStepId(null);
    try {
      const res = await endpoints.runScenario(scenarioId, reset);
      showResult(res.result);
      setRegistry(res.registry);
      onCatalogChange();
    } catch (err) {
      setError(String(err));
    } finally {
      setRunning(null);
    }
  };

  const runAll = async () => {
    setRunning("all");
    setError(null);
    setBatch([]);
    setResult(null);
    try {
      for (const meta of scenarios) {
        if (!mounted.current) return;
        const res = await endpoints.runScenario(meta.id, true);
        setBatch((previous) => [...(previous ?? []), res.result]);
        setRegistry(res.registry);
        if (meta === scenarios[0]) showResult(res.result);
      }
      onCatalogChange();
    } catch (err) {
      setError(String(err));
    } finally {
      setRunning(null);
    }
  };

  const resetRegistry = () => {
    setRegistry(catalog?.registry ?? null);
    setResult(null);
    setSelectedStepId(null);
    setBatch(null);
    setError(null);
  };

  const retry = (
    <button className="btn" type="button" onClick={onCatalogChange} disabled={!!running}>
      {lang === "ko" ? "다시 불러오기" : "Retry"}
    </button>
  );
  const loadWarning = catalogError && (
    <Callout tone="warn">
      {lang === "ko" ? "결제 목록을 갱신하지 못했습니다." : "Could not refresh the payment catalog."} {retry}
    </Callout>
  );
  if (!catalog) {
    return <div className="page">{loadWarning || <Spinner label={t("common.loading")} />}</div>;
  }
  if (!catalog.available) {
    return (
      <div className="page">
        <Callout tone="warn">
          {lang === "ko" ? "배포 증빙이 없어 결제 데모를 사용할 수 없습니다." : "Missing deployment evidence for the x402 demo."} {retry}
        </Callout>
      </div>
    );
  }

  const requestStep = findStep(result, "request");
  const preflightStep = findStep(result, "preflight");
  const settleStep = findStep(result, "settle");
  const replaySteps = (result?.steps ?? []).filter((s) => s.id.startsWith("replay-"));
  const selectedStep = result?.steps.find((s) => s.id === selectedStepId) ?? null;
  const payment = requestStep?.data?.payment as Record<string, unknown> | undefined;
  const { checks, outcome } = paymentDisplay(result);
  const receipt = result?.receipt;
  const batchOutcomes = batch?.map((entry) => paymentDisplay(entry).outcome) ?? [];
  const settled = batchOutcomes.filter((value) => value === "settled").length;
  const denied = batchOutcomes.filter((value) => value === "policy_denied").length;
  const unconfirmed = batchOutcomes.length - settled - denied;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">HTTP 402 · stellar:testnet</div>
          <h1 className="page-title">{t("x402.title")}</h1>
          <p className="page-sub">{t("x402.sub")}</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn" onClick={runAll} disabled={running !== null}>
            <Play size={13} />
            {running === "all" ? t("x402.running") : t("x402.runAll")}
          </button>
          <button type="button" className="btn" onClick={resetRegistry} disabled={running !== null}>
            <RotateCcw size={13} />
            {t("x402.reset")}
          </button>
        </div>
      </div>

      <p className="note-line">{t("x402.proofNote")}</p>
      <TestnetRecords lang={lang} payment />
      {loadWarning}
      {error && <Callout tone="err">{t("x402.errorPrefix")} — {error}</Callout>}
      {running === "all" && <Spinner label={t("x402.running")} />}

      <div className="x402-grid">
        <div className="stack">
          <Panel title={t("x402.scenarios")} actions={<span className="muted small mono">{catalog.resources.length} endpoints</span>}>
            <ScenarioGroup
              title={t("x402.scenarios.normal")}
              metas={normalScenarios}
              resourceById={resourceById}
              lang={lang}
              selected={selected}
              running={running}
              onPick={(id) => {
                setSelected(id);
                setResult(null);
                setSelectedStepId(null);
                setError(null);
              }}
            />
            <ScenarioGroup
              title={t("x402.scenarios.rogue")}
              metas={rogueScenarios}
              resourceById={resourceById}
              lang={lang}
              selected={selected}
              running={running}
              onPick={(id) => {
                setSelected(id);
                setResult(null);
                setSelectedStepId(null);
                setError(null);
              }}
            />
          </Panel>

          <Panel title={t("x402.registry.title")}>
            {registry ? (
              <div className="kv-list compact">
                <div className="kv-row">
                  <span className="kv-k">{t("x402.registry.redeemed")}</span>
                  <span className="kv-v mono">{registry.redeemed_count}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">{t("x402.registry.open")}</span>
                  <span className="kv-v mono">{registry.open_challenges}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">{t("x402.registry.issued")}</span>
                  <span className="kv-v mono">{registry.issued_total}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">{t("x402.registry.ttl")}</span>
                  <span className="kv-v mono">{registry.ttl_seconds}s</span>
                </div>
              </div>
            ) : (
              <span className="muted small">—</span>
            )}
            <p className="panel-note">{t("x402.registry.note")}</p>
          </Panel>
        </div>

        <div className="stack">
          <Panel
            title={selectedResource ? resTitle(lang, selectedResource) : t("x402.selectHint")}
            sub={selectedResource ? resDescription(lang, selectedResource) : undefined}
            actions={
              <>
                {selectedResource && (
                  <Badge tone={selectedResource.approved ? "ok" : "err"} mono>
                    {selectedResource.approved ? t("x402.expected200") : t("x402.expected403", { reason: selectedResource.reason })}
                  </Badge>
                )}
                <button
                  type="button"
                  className="btn primary"
                  onClick={() => runOne(selected)}
                  disabled={running !== null || !selectedResource}
                >
                  <Play size={13} />
                  {running === selected ? t("common.running") : t("x402.run")}
                </button>
              </>
            }
          >
            {selectedResource && (
              <div className="req-summary">
                <div className="req-cell">
                  <div className="metric-k">scheme</div>
                  <div className="metric-v mono">{selectedResource.amount ? "exact" : "—"}</div>
                </div>
                <div className="req-cell">
                  <div className="metric-k">network</div>
                  <div className="metric-v mono">stellar:testnet</div>
                </div>
                <div className="req-cell">
                  <div className="metric-k">amount</div>
                  <div className="metric-v mono">{formatXlm(selectedResource.amount)}</div>
                </div>
                <div className="req-cell">
                  <div className="metric-k">agent → merchant</div>
                  <div className="metric-v mono small">
                    {selectedResource.agent_id} → {selectedResource.merchant_id}
                  </div>
                </div>
                <div className="req-cell req-cell-wide">
                  <div className="metric-k">contract</div>
                  <div className="metric-v mono small" title={catalog.contract_id}>
                    {shortId(catalog.contract_id, 10, 8)}
                  </div>
                </div>
              </div>
            )}
            {running && running !== "all" && <Spinner label={t("x402.running")} />}
            {!result && !running && <div className="muted small">{t("x402.selectHint")}</div>}

            {result && (
              <>
                <div className="outcome-strip">
                  <Badge tone={outcome === "unconfirmed" ? "warn" : stepTone(String(result.http_status))} mono>
                    {result.http_status} {result.code === "settled" ? "OK" : result.code}
                  </Badge>
                  <span className="outcome-label">
                    {outcome === "settled"
                      ? t("x402.outcome.settled")
                      : outcome === "policy_denied"
                        ? t("x402.outcome.policy_denied")
                        : lang === "ko" ? "결제 결과 미확인" : "Payment unconfirmed"}
                  </span>
                  <span>
                    <Badge tone={result.passed ? "ok" : "warn"}>
                      {result.passed
                        ? (lang === "ko" ? "시나리오 통과" : "Scenario passed")
                        : (lang === "ko" ? "시나리오 미통과" : "Scenario did not pass")}
                    </Badge>
                  </span>
                  {typeof receipt?.reason === "string" && receipt.reason ? (
                    <span className="muted small mono">{String(receipt.reason)}</span>
                  ) : null}
                  {result.tx?.hash && result.tx.explorer_url && (
                    <ExternalLink href={result.tx.explorer_url}>
                      <span className="mono">{shortId(result.tx.hash, 10, 8)}</span>
                    </ExternalLink>
                  )}
                  {result.tx?.ledger != null && (
                    <span className="muted small mono">
                      {t("x402.ledger")} {result.tx.ledger}
                    </span>
                  )}
                  <span className="muted small">
                    · {t("x402.expected")}: {result.expected_http === 200 ? t("x402.expected200") : `403 ${resourceById.get(result.resource_id)?.reason ?? ""}`}
                  </span>
                </div>

                <div className="step-rail" aria-label="x402 payment sequence">
                  <RailNode
                    index={1}
                    title={t("x402.step.request")}
                    step={requestStep}
                    detail={
                      requestStep && payment
                        ? `${String(payment?.nonce ?? "").slice(0, 12)}… · ${payment?.amount_xlm ?? ""} XLM`
                        : t("x402.step.noData")
                    }
                  />
                  <RailNode
                    index={2}
                    title={t("x402.step.preflight")}
                    step={preflightStep}
                    detail={preflightStep?.summary ?? t("x402.step.noData")}
                  />
                  <RailNode
                    index={3}
                    title={t("x402.step.settle")}
                    step={settleStep}
                    detail={settleStep?.summary ?? t("x402.step.noData")}
                  />
                  <RailNode
                    index={4}
                    title={t("x402.step.outcome")}
                    step={{
                      id: "outcome",
                      title: t("x402.step.outcome"),
                      status: String(result.http_status),
                      ok: outcome !== "unconfirmed",
                      summary: result.code,
                      http_status: result.http_status,
                      data: {},
                    }}
                    detail={[result.http_status, receipt?.reason ?? result.code].join(" · ")}
                  />
                </div>

                {replaySteps.length > 0 && (
                  <div className="replay-row">
                    <span className="subhead-inline">{t("x402.replay.title")}</span>
                    {replaySteps.map((step) => (
                      <div className="replay-item" key={step.id}>
                        <Badge tone={step.ok ? "ok" : "err"} mono>
                          {step.http_status} {String((step.data?.response as Record<string, unknown> | undefined)?.error ?? "")}
                        </Badge>
                        <span className="small">
                          {step.id === "replay-same-proof" ? t("x402.replay.same") : t("x402.replay.newNonce")}
                        </span>
                        <span className="muted small">{step.ok ? t("x402.replay.blocked") : step.summary}</span>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </Panel>

          {result && (
            <div className="grid-2">
              <Panel title={t("x402.steps.title")}>
                <div className="step-list">
                  {result.steps.map((step) => (
                    <button
                      type="button"
                      key={step.id}
                      className={`step-row${selectedStepId === step.id ? " selected" : ""}`}
                      onClick={() => setSelectedStepId(step.id)}
                    >
                      <Badge tone={stepTone(step.status)} mono>
                        {step.status}
                      </Badge>
                      <span className="step-id mono">{step.id}</span>
                      <span className={`step-summary${step.ok ? "" : " fail"}`}>{step.summary}</span>
                      {step.ok ? <Check size={13} className="ok-icon" /> : <X size={13} className="err-icon" />}
                    </button>
                  ))}
                </div>
              </Panel>

              <Panel title={t("x402.payload.title")}>
                {!selectedStep ? (
                  <div className="muted small">{t("x402.payload.select")}</div>
                ) : (
                  <div className="payload-stack">
                    <div className="payload-head">
                      <Badge tone={stepTone(selectedStep.status)} mono>
                        {selectedStep.status}
                      </Badge>
                      <span className="mono small">{selectedStep.id}</span>
                    </div>
                    <p className="small muted">{selectedStep.summary}</p>
                    {selectedStep.id === "request" && selectedStep.data?.payment_required != null && (
                      <>
                        <div className="subhead">{t("x402.payload.required")}</div>
                        <JsonBlock value={selectedStep.data.payment_required} maxHeight={230} />
                      </>
                    )}
                    {selectedStep.id === "settle" && (
                      <>
                        <div className="subhead">{t("x402.payload.payment")}</div>
                        <JsonBlock value={selectedStep.data?.payload} maxHeight={200} />
                        {selectedStep.data?.settlement != null && (
                          <>
                            <div className="subhead">{t("x402.payload.response")}</div>
                            <JsonBlock value={selectedStep.data?.settlement} maxHeight={110} />
                          </>
                        )}
                      </>
                    )}
                    {selectedStep.id !== "request" && selectedStep.id !== "settle" && (
                      <JsonBlock value={selectedStep.data} maxHeight={230} />
                    )}
                  </div>
                )}
              </Panel>
            </div>
          )}

          {result && (
            <div className="grid-2">
              <Panel title={t("x402.checks.title")}
                sub={lang === "ko"
                  ? "결제 승인 여부는 위의 결제 결과에 별도로 표시됩니다."
                  : "The payment decision is shown separately in the outcome above."}
                actions={<Badge tone={checks.length > 0 && checks.every((c) => c.ok) ? "ok" : "neutral"} mono>{checks.filter((c) => c.ok).length}/{checks.length}</Badge>}>
                {checks.length === 0 ? (
                  <div className="muted small">{t("x402.noChecks")}</div>
                ) : (
                  <div className="check-list">
                    {checks.map((c) => (
                      <div className={`check-row${c.ok ? "" : " fail"}`} key={c.id}>
                        {c.ok ? <Check size={13} className="ok-icon" /> : <X size={13} className="err-icon" />}
                        <span className="mono check-id">{c.id}</span>
                        <span className="check-detail">{c.detail}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>

              <Panel title={t("x402.receipt.title")}>
                {receipt && outcome === "unconfirmed" && (
                  <Callout tone="warn">{lang === "ko" ? "영수증 미확인" : "Unconfirmed receipt"}</Callout>
                )}
                {receipt ? (
                  <div className="kv-list compact">
                    <div className="kv-row">
                      <span className="kv-k">transaction</span>
                      <span className="kv-v mono small">{shortId(String(receipt.transaction ?? ""), 14, 10)}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-k">event</span>
                      <span className="kv-v">
                        <Badge tone={outcome === "unconfirmed" ? "warn" : receipt.approved ? "ok" : "err"} mono>
                          {String(receipt.policy_event ?? "")}
                        </Badge>
                        {receipt.reason ? <span className="small muted"> · {String(receipt.reason)}</span> : null}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-k">payer</span>
                      <span className="kv-v mono small">{String(receipt.payer ?? "").slice(0, 16)}…</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-k">merchant</span>
                      <span className="kv-v mono small">{String(receipt.merchant_id ?? "")}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-k">amount</span>
                      <span className="kv-v mono small">{String(receipt.amount_xlm ?? "")} XLM</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-k">nonce</span>
                      <span className="kv-v mono small">{String(receipt.nonce ?? "")}</span>
                    </div>
                  </div>
                ) : (
                  <div className="muted small">—</div>
                )}
              </Panel>
            </div>
          )}
        </div>
      </div>

      {batch && (
        <Panel title={[
          t("x402.runAll"),
          (lang === "ko" ? "통과 " : "Passed ") + batch.filter((b) => b.passed).length + "/" + scenarios.length,
          (lang === "ko" ? "완료 " : "Completed ") + batch.length + "/" + scenarios.length,
        ].join(" · ")} sub={lang === "ko"
          ? `정산 ${settled}건 · 정책 거절 ${denied}건 · 미확인 ${unconfirmed}건`
          : `Settled ${settled} · Policy denied ${denied} · Unconfirmed ${unconfirmed}`}>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{lang === "ko" ? "시나리오" : "Scenario"}</th>
                  <th>{t("x402.expected")}</th>
                  <th>HTTP</th>
                  <th>{t("x402.outcomeLabel")}</th>
                  <th>{lang === "ko" ? "거래" : "Transaction"}</th>
                  <th>{lang === "ko" ? "시나리오 통과" : "Scenario passed"}</th>
                </tr>
              </thead>
              <tbody>
                {batch.map((b, index) => (
                  <tr key={b.scenario}>
                    <td><button type="button" className="btn" disabled={!!running} onClick={() => {
                      showResult(b);
                      requestAnimationFrame(() => document.querySelector(".outcome-strip")?.scrollIntoView({ block: "center" }));
                    }}>{lang === "ko" ? b.title_ko || b.title : b.title}</button></td>
                    <td className="mono small">{b.expected_http}</td>
                    <td className="mono small">{b.http_status}</td>
                    <td className="mono small">{batchOutcomes[index] === "unconfirmed"
                      ? (lang === "ko" ? "미확인" : "Unconfirmed") : b.outcome}</td>
                    <td className="mono small">{shortId(b.tx?.hash, 10, 6)}</td>
                    <td>{b.passed ? (lang === "ko" ? "예" : "Yes") : (lang === "ko" ? "아니요" : "No")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}

function ScenarioGroup({
  title,
  metas,
  resourceById,
  lang,
  selected,
  running,
  onPick,
}: {
  title: string;
  metas: Array<{ id: string; resource: string }>;
  resourceById: Map<string, CatalogResource>;
  lang: Lang;
  selected: string;
  running: string | null;
  onPick: (id: string) => void;
}) {
  if (!metas.length) return null;
  return (
    <div className="scenario-group">
      <div className="subhead">{title}</div>
      <div className="scenario-list">
        {metas.map((meta) => {
          const r = resourceById.get(meta.resource);
          if (!r) return null;
          return (
            <button
              type="button"
              key={meta.id}
              className={`scenario-item${selected === meta.id ? " selected" : ""}`}
              onClick={() => onPick(meta.id)}
              disabled={running !== null}
              title={resDescription(lang, r)}
            >
              <div className="scenario-top">
                <span className="scenario-title">{resTitle(lang, r)}</span>
                <Badge tone={r.approved ? "ok" : "err"} mono>
                  {r.approved ? "200" : "403"}
                </Badge>
              </div>
              <div className="scenario-meta mono">
                {r.agent_id} → {r.merchant_id} · {r.amount_xlm} XLM
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}

function RailNode({
  index,
  title,
  step,
  detail,
}: {
  index: number;
  title: string;
  step?: ScenarioStep;
  detail: string;
}) {
  const tone = step ? stepTone(step.status) : "neutral";
  const stateClass = !step ? "idle" : step.ok ? "done" : "failed";
  return (
    <div className={`rail-node ${stateClass}`}>
      <div className="rail-head">
        <span className={`rail-index${step ? ` tone-${tone}` : ""}`}>{index}</span>
        <span className="rail-title">{title}</span>
        {step ? (
          <Badge tone={tone} mono>
            {step.status}
          </Badge>
        ) : (
          <Badge tone="muted" mono>
            —
          </Badge>
        )}
      </div>
      <div className="rail-detail small">{detail}</div>
    </div>
  );
}
