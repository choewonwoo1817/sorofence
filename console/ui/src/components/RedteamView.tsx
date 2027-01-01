import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Play, RefreshCw } from "lucide-react";
import {
  endpoints,
  type RedteamLiveReport,
  type RedteamLiveReplayStep,
  type RedteamLiveScenario,
  type RedteamProbe,
  type RedteamReport,
  type RedteamScenario,
} from "../api";
import type { Lang } from "../i18n";
import { fmtUtc, interpolate, shortId, translate } from "../i18n";
import { Badge, Callout, ExternalLink, JsonBlock, KeyValue, Panel, Spinner, type BadgeTone } from "./primitives";

function outcomeTone(outcome: string): BadgeTone {
  if (outcome === "blocked") return "ok";
  if (outcome === "partial") return "warn";
  if (outcome === "bypassed") return "err";
  return "neutral";
}

function LiveTestnetSection({
  report,
  t,
}: {
  report: RedteamLiveReport | null | undefined;
  t: (key: string, vars?: Record<string, string | number>) => string;
}) {
  const live = report;
  const summaryValue = live?.summary;
  const scenariosValue = live?.scenarios;
  if (!live?.available || !summaryValue || !scenariosValue) {
    return (
      <Panel title={t("rt.live.title")}>
        <Callout tone="warn">{t("rt.live.unavailable")}</Callout>
      </Panel>
    );
  }
  const summary = summaryValue;
  const scenarios: RedteamLiveScenario[] = scenariosValue;
  const steps: RedteamLiveReplayStep[] = live.x402_replay ?? [];
  const phaseLabel = (phase: string) => {
    const key = `rt.live.phase.${phase}`;
    const text = t(key);
    return text === key ? phase : text;
  };
  const stepLabel = (step: string) => {
    const key = `rt.live.step.${step}`;
    const text = t(key);
    return text === key ? step : text;
  };
  return (
    <div id="redteam-live-testnet" className="rt-live">
      <div className="stat-strip cols-4">
        <div className="stat-cell">
          <div className="stat-label">{t("rt.live.stat.total")}</div>
          <div className="stat-value mono">{summary.total}</div>
          <div className="stat-sub">{t("rt.live.stat.totalSub")}</div>
        </div>
        <div className="stat-cell">
          <div className="stat-label">{t("rt.live.stat.blocked")}</div>
          <div className={`stat-value mono${summary.blocked === summary.total ? " ok-text" : ""}`}>
            {summary.blocked}/{summary.total}
          </div>
          <div className="stat-sub">{t("rt.live.stat.blockedSub")}</div>
        </div>
        <div className="stat-cell">
          <div className="stat-label">{t("rt.live.stat.normal")}</div>
          <div className="stat-value mono">{summary.normal_settlement_approved ? t("rt.live.yes") : t("rt.live.no")}</div>
          <div className="stat-sub">{t("rt.live.stat.normalSub")}</div>
        </div>
        <div className="stat-cell">
          <div className="stat-label">{t("rt.live.stat.storage")}</div>
          <div className="stat-value mono">{summary.sqlite_wal_mode.toUpperCase()}</div>
          <div className="stat-sub">{t(summary.sqlite_replay_survived_restart ? "rt.live.stat.storageSub" : "rt.live.storageUnconfirmed")}</div>
        </div>
      </div>

      <Panel
        title={
          <>
            {t("rt.live.title")} <Badge tone="neutral" mono>{t("rt.live.badge")}</Badge>
          </>
        }
        actions={
          live.contract_explorer_url ? (
            <ExternalLink className="btn" href={live.contract_explorer_url}>
              {t("rt.live.explorer")}
            </ExternalLink>
          ) : null
        }
      >
        <p className="note-line">
          {t("rt.live.contract")}:{" "}
          {live.contract_explorer_url ? (
            <ExternalLink className="mono" href={live.contract_explorer_url}>
              {live.contract_id}
            </ExternalLink>
          ) : (
            <span className="mono">{live.contract_id}</span>
          )}
          {live.network ? ` · ${t("rt.live.network")}: ${live.network}` : ""}
          {live.wasm?.sha256 ? ` · ${t("rt.live.wasm")}: ${shortId(live.wasm.sha256, 12, 8)}` : ""}
          {live.generated_at ? ` · ${t("rt.live.generated", { time: fmtUtc(Date.parse(live.generated_at) / 1000) })}` : ""}
        </p>
        <p className="note-line">{t("rt.live.sub")}</p>

        <div className="table-wrap">
          <table className="table rt-table">
            <thead>
              <tr>
                <th>{t("rt.live.col.id")}</th>
                <th>{t("rt.live.col.attack")}</th>
                <th>{t("rt.live.col.expected")}</th>
                <th>{t("rt.live.col.outcome")}</th>
                <th>{t("rt.live.col.evidence")}</th>
              </tr>
            </thead>
            <tbody>
              {scenarios.map((scenario) => (
                <tr key={scenario.id}>
                  <td className="mono nowrap">{scenario.id}</td>
                  <td>
                    <div className="cell-main">{scenarioText(scenario.title)}</div>
                    <div className="cell-sub small">{scenarioText(scenario.attack)}</div>
                  </td>
                  <td className="small">{scenarioText(scenario.expected)}</td>
                  <td>
                    <Badge tone={scenario.outcome === "blocked" ? "ok" : "err"} mono>
                      {t(`rt.outcome.${scenario.outcome}`)}
                    </Badge>
                  </td>
                  <td className="small">
                    {scenario.tx_hash && scenario.explorer_url ? (
                      <ExternalLink className="mono" href={scenario.explorer_url}>
                        {t("rt.live.tx")} {shortId(scenario.tx_hash, 10, 6)}
                      </ExternalLink>
                    ) : (
                      <span className="mono">{scenario.tx_hash ? shortId(scenario.tx_hash, 10, 6) : t("rt.live.noTx")}</span>
                    )}
                    {scenario.ledger ? (
                      <span className="mono muted">
                        {" "}
                        · {t("rt.live.ledger")} {scenario.ledger}
                      </span>
                    ) : null}
                    <div className="cell-sub small">{scenarioText(scenario.observed)}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {steps.length > 0 && (
          <div className="rt-probes">
            <div className="subhead">{t("rt.live.replay.title")}</div>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>{t("rt.live.replay.phase")}</th>
                    <th>{t("rt.live.replay.step")}</th>
                    <th>{t("rt.live.replay.http")}</th>
                    <th>{t("rt.live.replay.detail")}</th>
                  </tr>
                </thead>
                <tbody>
                  {steps.map((step, index) => (
                    <tr key={`${step.phase}-${step.step}-${index}`}>
                      <td className="small">{phaseLabel(step.phase)}</td>
                      <td className="small">{stepLabel(step.step)}</td>
                      <td className="mono">{step.http_status}</td>
                      <td className="mono small">{step.error ?? step.code}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        <p className="muted small mono">
          {t("rt.live.source")}: {live.source ?? "redteam/results/testnet_live.json"}
        </p>
      </Panel>
    </div>
  );
}

function probesOf(scenario: RedteamScenario | null): RedteamProbe[] {
  const raw = scenario?.evidence?.probes;
  if (!Array.isArray(raw)) return [];
  return raw.filter((item): item is RedteamProbe => {
    if (typeof item !== "object" || item === null) return false;
    const record = item as Record<string, unknown>;
    return typeof record.probe === "string" && typeof record.detected === "boolean" &&
      typeof record.expected_detected === "boolean" && typeof record.technique === "string" &&
      Array.isArray(record.rules) && record.rules.every((rule) => typeof rule === "string");
  });
}

export function RedteamView({ lang }: { lang: Lang }) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);
  const [report, setReport] = useState<RedteamReport | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const recorded = useRef<HTMLDivElement>(null);
  const details = useRef<HTMLDivElement>(null);
  const loadId = useRef(0);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const id = ++loadId.current;
    setLoading(true);
    setError(null);
    try {
      const data = await endpoints.redteam();
      if (id === loadId.current) setReport(data);
    } catch (err) {
      if (id === loadId.current) setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (id === loadId.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => { loadId.current++; };
  }, [load]);

  const run = async () => {
    setRunning(true);
    setError(null);
    try {
      const data = await endpoints.runRedteam();
      setReport(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const scenarios = useMemo(() => report?.scenarios ?? [], [report]);
  const selected = useMemo(
    () => scenarios.find((s) => s.id === selectedId) ?? scenarios[0] ?? null,
    [scenarios, selectedId],
  );
  const summary = report?.summary;
  const probes = probesOf(selected);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">{t("rt.kicker")}</div>
          <h1 className="page-title">{t("rt.title")}</h1>
          <p className="page-sub">{t("rt.sub")}</p>
        </div>
        <div className="page-actions">
          {report?.live_testnet?.available && report.available && (
            <button type="button" className="btn" onClick={() => {
              recorded.current?.focus({ preventScroll: true });
              recorded.current?.scrollIntoView({ block: "start" });
            }}>
              {t("rt.live.title")}
            </button>
          )}
          <button type="button" className="btn" onClick={() => load()} disabled={loading || running}>
            <RefreshCw size={13} className={loading ? "spin" : ""} />
            {t("rt.refresh")}
          </button>
          <button type="button" className="btn primary" onClick={run} disabled={loading || running}>
            <Play size={13} />
            {running ? t("rt.running") : t("rt.run")}
          </button>
        </div>
      </div>

      {error && <Callout tone="err">{t("rt.error")} — {error}</Callout>}

      {loading && !report ? (
        <Spinner label={t("common.loading")} />
      ) : !report && error ? null : !report?.available || !summary ? (
        <Callout tone="warn">{t("rt.unavailable")}</Callout>
      ) : (
        <>
          <div className="stat-strip">
            <div className="stat-cell">
              <div className="stat-label">{t("rt.stat.total")}</div>
              <div className="stat-value mono">{summary.total}</div>
              <div className="stat-sub">{t("rt.stat.totalSub")}</div>
            </div>
            <div className="stat-cell">
              <div className="stat-label">{t("rt.stat.blocked")}</div>
              <div className="stat-value mono ok-text">{summary.blocked}</div>
              <div className="stat-sub">{t("rt.stat.blockedSub")}</div>
            </div>
            <div className="stat-cell">
              <div className="stat-label">{t("rt.stat.partial")}</div>
              <div className="stat-value mono">{summary.partial}</div>
              <div className="stat-sub">{t("rt.stat.partialSub")}</div>
            </div>
            <div className="stat-cell">
              <div className="stat-label">{t("rt.stat.bypassed")}</div>
              <div className={`stat-value mono${summary.bypassed > 0 ? " err-text" : ""}`}>{summary.bypassed}</div>
              <div className="stat-sub">{t("rt.stat.bypassedSub")}</div>
            </div>
            <div className="stat-cell">
              <div className="stat-label">{t("rt.stat.rate")}</div>
              <div className="stat-value mono">{Math.round(summary.block_rate * 1000) / 10}%</div>
              <div className="stat-sub">{t("rt.stat.rateSub", { blocked: summary.blocked, total: summary.total - (summary.record_verified ?? 0) })}</div>
            </div>
          </div>

          <p className="note-line">
            {t("rt.fixture")}: {report.target?.fixture}
            {report.generated_at ? ` · ${t("rt.generated", { time: fmtUtc(Date.parse(report.generated_at) / 1000) })}` : ""}
            {report.harness ? ` · ${report.harness}` : ""}
          </p>

          <Panel
            title={t("rt.title")}
            actions={<span className="muted small mono">{report.source ?? "redteam/results/latest.json"}</span>}
          >
            <div className="table-wrap">
              <table className="table rt-table">
                <thead>
                  <tr>
                    <th>{t("rt.col.id")}</th>
                    <th>{t("rt.col.attack")}</th>
                    <th>{t("rt.col.layer")}</th>
                    <th>{t("rt.col.outcome")}</th>
                    <th>{t("rt.col.observed")}</th>
                  </tr>
                </thead>
                <tbody>
                  {scenarios.map((scenario) => {
                    const active = selected?.id === scenario.id;
                    return (
                      <tr
                        key={scenario.id}
                        className={active ? "rt-row selected" : "rt-row"}
                        onClick={() => setSelectedId(scenario.id)}
                      >
                        <td className="mono nowrap">
                          <button type="button" className="btn mono" aria-pressed={active}
                            aria-controls="recorded-case-detail" onClick={() => {
                              setSelectedId(scenario.id);
                              requestAnimationFrame(() => {
                                details.current?.focus({ preventScroll: true });
                                details.current?.scrollIntoView({ block: "start" });
                              });
                            }}>
                            {scenario.id}
                          </button>
                        </td>
                        <td>
                          <div className="cell-main">{scenarioText(scenario.title)}</div>
                          <div className="cell-sub mono">{scenario.category}</div>
                        </td>
                        <td className="small">{scenarioText(scenario.defense_layer)}</td>
                        <td>
                          <Badge tone={outcomeTone(scenario.outcome)} mono>
                            {t(`rt.outcome.${scenario.outcome}`)}
                          </Badge>
                        </td>
                        <td className="mono small">{scenarioText(scenario.observed)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>

          <div id="recorded-case-detail" ref={details} tabIndex={-1} className="rt-jump">
            <Panel
              title={
                selected
                  ? `${t("rt.detail.title")} — ${selected.id} ${scenarioText(selected.title)}`
                  : t("rt.detail.title")
              }
              actions={selected ? <Badge tone={outcomeTone(selected.outcome)} mono>{t(`rt.outcome.${selected.outcome}`)}</Badge> : null}
            >
              {!selected ? (
                <p className="muted">{t("rt.detail.select")}</p>
              ) : (
                <>
                  <div className="kv-list">
                    <KeyValue label={t("rt.detail.category")}>
                      <span className="mono">{selected.category}</span>
                    </KeyValue>
                    <KeyValue label={t("rt.detail.layer")}>{scenarioText(selected.defense_layer)}</KeyValue>
                    <KeyValue label={t("rt.detail.expected")}>{scenarioText(selected.expected)}</KeyValue>
                    <KeyValue label={t("rt.detail.attack")}>{scenarioText(selected.attack)}</KeyValue>
                  </div>

                  {probes.length > 0 && (
                    <div className="rt-probes">
                      <div className="subhead">{t("rt.probes.title")}</div>
                      <div className="table-wrap">
                        <table className="table">
                          <thead>
                            <tr>
                              <th>{t("rt.probes.col.probe")}</th>
                              <th>{t("rt.probes.col.technique")}</th>
                              <th>{t("rt.probes.col.expected")}</th>
                              <th>{t("rt.probes.col.detected")}</th>
                              <th>{t("rt.probes.col.rules")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {probes.map((probe) => {
                              const clean = !probe.expected_detected;
                              const mismatch = probe.expected_detected !== probe.detected;
                              return (
                                <tr key={probe.probe}>
                                  <td className="mono small">{probe.probe}</td>
                                  <td className="small">{probe.technique}</td>
                                  <td>{probe.expected_detected ? t("rt.probes.yes") : t("rt.probes.no")}</td>
                                  <td>
                                    <Badge tone={mismatch ? (clean ? "warn" : "err") : "ok"} mono>
                                      {probe.detected ? t("rt.probes.yes") : t("rt.probes.no")}
                                    </Badge>
                                  </td>
                                  <td className="mono small">{probe.rules.join(", ") || "—"}</td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  <div className="grid-2 rt-detail-grid">
                    <div>
                      <div className="subhead">{t("rt.detail.payload")}</div>
                      <JsonBlock value={selected.payload} maxHeight={320} />
                    </div>
                    <div>
                      <div className="subhead">{t("rt.detail.evidence")}</div>
                      <JsonBlock value={selected.evidence} maxHeight={320} />
                    </div>
                  </div>

                </>
              )}
            </Panel>
          </div>
        </>
      )}

      {report && (
        <div ref={recorded} tabIndex={-1} className="rt-jump">
          <LiveTestnetSection report={report.live_testnet} t={t} />
        </div>
      )}
    </div>
  );
}

// Keep identifiers in the raw evidence and use feature names in the table.
function scenarioText(text: string): string {
  return text
    .replace("SF_MERKLE_LEAF_V1/NODE_V1", "leaf and node hashes")
    .replace("SF_COSIGN_V1", "Co-signature")
    .replace(/\s+v\d+(?:\.\d+)*(?:[–/]v\d+)?\b/gi, "");
}
