import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw } from "lucide-react";
import { endpoints, type ScanResponse } from "../api";
import type { Lang } from "../i18n";
import { interpolate, translate } from "../i18n";
import { Badge, Callout, JsonBlock, Panel, Segmented, Spinner, type BadgeTone } from "./primitives";

type ScanTarget = "contract" | "smart-account" | "zk-budget" | "immune-registry" | "vulnerable";

function sevTone(sev: string): BadgeTone {
  if (sev === "critical" || sev === "high") return "err";
  if (sev === "medium") return "warn";
  if (sev === "low") return "info";
  return "neutral";
}

export function GuardLintView({ lang }: { lang: Lang }) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);
  const [target, setTarget] = useState<ScanTarget>("contract");
  const [data, setData] = useState<ScanResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reqIdRef = useRef(0);

  const load = useCallback(async (next: ScanTarget) => {
    const reqId = ++reqIdRef.current;
    // Switch the selection and clear its previous report in the same render.
    setTarget(next);
    setData(null);
    setLoading(true);
    setError(null);
    try {
      const res = await endpoints.scan(next);
      if (reqId === reqIdRef.current) setData(res);
    } catch (err) {
      if (reqId === reqIdRef.current) setError(String(err));
    } finally {
      if (reqId === reqIdRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load("contract");
    return () => { reqIdRef.current += 1; };
  }, [load]);

  const clean = data && data.findings.length === 0;
  const grade = data?.risk.grade ?? "?";
  const summary = data?.summary;
  const cliOutput = data
    ? [
        `cd guardlint\npython3 -m guardlint scan ../${data.scan_path} --no-color`,
        `Scanned ${data.file_count} file(s) with ${data.rule_count} rule(s): ${summary?.critical ?? 0} critical, ${summary?.high ?? 0} high, ${summary?.medium ?? 0} medium, ${summary?.low ?? 0} low`,
        `Risk score: ${data.risk.score}/100 (grade ${data.risk.grade})`,
        clean ? "No findings." : `${data.findings.length} finding(s). Rule catalog: guardlint rules or guardlint explain OG0xx.`,
      ].join("\n")
    : "";

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">{lang === "ko" ? "정적 분석 · Soroban Rust" : "Static analysis · Soroban Rust"}</div>
          <h1 className="page-title">{t("guard.title")}</h1>
          <p className="page-sub">{t("guard.sub")}</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn" onClick={() => load(target)} disabled={loading}>
            <RefreshCw size={13} className={loading ? "spin" : ""} />
            {t("guard.rerun")}
          </button>
        </div>
      </div>

      {error && <Callout tone="err">{t("guard.scanError")} — {error}</Callout>}

      <Panel
        title={t("guard.result.title")}
        actions={
          <Segmented<ScanTarget>
            value={target}
            onChange={(next) => { if (next !== target) void load(next); }}
            options={[
              { value: "contract", label: t("guard.target.contract") },
              { value: "smart-account", label: t("guard.target.smartAccount") },
              { value: "zk-budget", label: t("guard.target.zkBudget") },
              { value: "immune-registry", label: t("guard.target.immuneRegistry") },
              { value: "vulnerable", label: t("guard.target.vulnerable") },
            ]}
          />
        }
      >
        {loading ? (
          <Spinner label={t("common.loading")} />
        ) : data ? (
          <>
            <div className="scan-summary">
              <div className={`grade-box${data.risk.score > 0 ? " bad" : ""}`}>
                <div className="grade-letter">{grade}</div>
                <div className="grade-caption">{lang === "ko" ? "등급" : "grade"}</div>
              </div>
              <div className="scan-metrics">
                <div>
                  <div className="metric-k">{t("guard.risk")}</div>
                  <div className="metric-v mono">{data.risk.score} / 100</div>
                  <div className="metric-note">{t("guard.scoreNote")}</div>
                </div>
                <div>
                  <div className="metric-k">{t("guard.findings")}</div>
                  <div className="metric-v mono">{data.findings.length}</div>
                  <div className="metric-note">{t("guard.summary", { critical: summary?.critical ?? 0, high: summary?.high ?? 0, medium: summary?.medium ?? 0, low: summary?.low ?? 0 })}</div>
                </div>
                <div className="scan-file">
                  <div className="metric-k">{lang === "ko" ? "검사 범위" : "Scan path"}</div>
                  <div className="mono small">{data.scan_path}</div>
                  <div className="metric-note">{data.file_count} {lang === "ko" ? "개 파일" : data.file_count === 1 ? "file" : "files"} · {data.rule_count} {lang === "ko" ? "개 규칙" : "rules"}</div>
                </div>
              </div>
            </div>

            <div className="sev-row">
              {(["critical", "high", "medium", "low"] as const).map((sev) => (
                <span key={sev} className={`sev-pill tone-${sevTone(sev)}`}>
                  <span className="sev-count mono">{summary?.[sev] ?? 0}</span>
                  <span className="sev-name">{lang === "ko" ? ({ critical: "치명적", high: "높음", medium: "중간", low: "낮음" }[sev]) : sev}</span>
                </span>
              ))}
            </div>

            {clean ? (
              <Callout tone="ok">{t("guard.clean")}</Callout>
            ) : (
              <div className="finding-list">
                {data.findings.map((f, i) => (
                  <div className="finding" key={`${f.rule_id}-${f.line}-${i}`}>
                    <div className="finding-head">
                      <Badge tone={sevTone(f.severity)} mono>
                        {f.rule_id}
                      </Badge>
                      <Badge tone={sevTone(f.severity)} mono>
                        {lang === "ko" ? ({ critical: "치명적", high: "높음", medium: "중간", low: "낮음" }[f.severity] ?? f.severity) : f.severity}
                      </Badge>
                      <span className="finding-title">{f.title}</span>
                      <span className="finding-loc mono small">
                        {f.file}:{f.line}:{f.column}
                      </span>
                    </div>
                    <div className="finding-msg">{f.message}</div>
                    {f.snippet && <pre className="finding-snippet">{f.snippet}</pre>}
                    <div className="finding-fix">
                      <span className="muted small">{t("guard.col.fix")}:</span> {f.remediation}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </>
        ) : null}
      </Panel>

      {data && (
        <div className="grid-2">
          <Panel title={t("guard.cli")}>
            <JsonBlock value={cliOutput} maxHeight={160} />
            <p className="panel-note">{t("guard.cliNote")}</p>
          </Panel>
          <Panel title={t("guard.ruleCatalog")} actions={<span className="muted small mono">{data.rule_catalog.length} {lang === "ko" ? "규칙" : "rules"}</span>}>
            <div className="table-wrap">
              <table className="table rules-table">
                <thead>
                  <tr>
                    <th>{t("guard.col.rule")}</th>
                    <th>{t("guard.col.severity")}</th>
                    <th>{t("guard.col.title")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.rule_catalog.map((rule) => (
                    <tr key={rule.id}>
                      <td className="mono small">{rule.id}</td>
                      <td>
                        <Badge tone={sevTone(rule.severity)} mono>
                          {lang === "ko" ? ({ critical: "치명적", high: "높음", medium: "중간", low: "낮음" }[rule.severity] ?? rule.severity) : rule.severity}
                        </Badge>
                      </td>
                      <td>
                        <div className="cell-main">{rule.title}</div>
                        <div className="cell-sub">{rule.description}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
