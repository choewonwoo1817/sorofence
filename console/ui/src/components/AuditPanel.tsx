import { useEffect, useState } from "react";
import { Download } from "lucide-react";
import { endpoints, type AuditFilter, type AuditReceiptsResponse } from "../api";
import { fmtUtc, formatXlm, interpolate, shortId, translate, type Lang } from "../i18n";
import { Badge, ExternalLink, Panel, Spinner } from "./primitives";

const PAGE_SIZE = 25;
const filters: Record<AuditFilter, string> = {
  all: "audit.all", settled: "audit.outcome.settled", denied: "audit.outcome.denied", verified: "audit.verified",
};

export function AuditPanel({ lang, refresh }: { lang: Lang; refresh: number }) {
  const t = (key: string, vars?: Record<string, number | string>) => interpolate(translate(lang, key), vars);
  const [{ status, offset }, setPage] = useState<{ status: AuditFilter; offset: number }>({ status: "all", offset: 0 });
  const [data, setData] = useState<AuditReceiptsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    endpoints.auditReceipts(status, PAGE_SIZE, offset).then((result) => {
      if (!active) return;
      if (offset && offset >= result.matched) {
        setPage({ status, offset: 0 });
        return;
      }
      setData(result);
      setLoading(false);
    }).catch(() => {
      if (!active) return;
      setData(null);
      setLoading(false);
    });
    return () => { active = false; };
  }, [status, offset, refresh, retry]);

  function go(filter: AuditFilter, start: number) {
    if (filter === status && start === offset) return;
    setLoading(true);
    setPage({ status: filter, offset: start });
  }

  const last = offset + (data?.receipts.length ?? 0);
  return (
    <Panel title={t("audit.title")} sub={t("audit.sub", { source: data?.source ?? "—" })}>
      {data?.available && (
        <div className="audit-bar">
          <div role="group" aria-label={t("audit.filter")} className="audit-options">
            {(Object.keys(filters) as AuditFilter[]).map((key) => (
              <button key={key} type="button" className={key === status ? "btn sm primary" : "btn sm"}
                aria-pressed={key === status} onClick={() => go(key, 0)}>
                {t(filters[key])} {data.counts[key === "all" ? "total" : key]}
              </button>
            ))}
          </div>
          {!loading && data.matched > 0 && (
            <div className="audit-options">
              <span className="muted small">{t("audit.download", { total: data.matched })}</span>
              {(["json", "csv"] as const).map((format) => (
                <a key={format} className="btn sm" href={`/api/audit/export?format=${format}&status=${status}`} download>
                  <Download size={13} />{t(`audit.export.${format}`)}
                </a>
              ))}
            </div>
          )}
        </div>
      )}
      {loading ? <Spinner label={t("common.loading")} /> : !data ? (
        <button type="button" className="btn" onClick={() => setRetry((n) => n + 1)}>{t("audit.retry")}</button>
      ) : !data.available || !data.receipts.length ? (
        <p role="status" className="muted">{t(data.available ? "audit.none" : "audit.empty")}</p>
      ) : (
        <>
          <div className="audit-bar">
            <span role="status" className="muted small">{t("audit.range", { first: offset + 1, last, total: data.matched })}</span>
            {data.matched > PAGE_SIZE && (
              <div className="audit-options">
                <button className="btn sm" disabled={!offset} onClick={() => go(status, offset - PAGE_SIZE)}>{t("audit.previous")}</button>
                <button className="btn sm" disabled={last >= data.matched} onClick={() => go(status, last)}>{t("audit.next")}</button>
              </div>
            )}
          </div>
          <div className="table-wrap">
            <table className="table audit-table">
              <thead>
                <tr>
                  {["resource", "amount", "outcome", "verified", "agent", "merchant", "tx", "ledger", "time", "replays"].map(
                    (field) => <th key={field}>{t(`audit.col.${field}`)}</th>
                  )}
                </tr>
              </thead>
              <tbody>
                {data.receipts.map((row, i) => (
                  <tr key={`${row.tx_hash}-${offset + i}`}>
                    <td className="mono small">{row.resource_id}</td>
                    <td className="mono nowrap">{formatXlm(row.amount)}</td>
                    <td>
                      <Badge tone={row.outcome === "settled" ? "ok" : "err"} mono>
                        {row.outcome === "settled" || row.outcome === "denied" ? t(`audit.outcome.${row.outcome}`) : row.outcome}
                      </Badge>
                      {row.reason && row.reason !== "None" && <div className="cell-sub">{t("audit.reason")} · {row.reason}</div>}
                    </td>
                    <td>
                      {row.verified ? <Badge tone="ok" mono>{t("audit.verified")}</Badge>
                        : row.outcome === "settled" ? <Badge tone="warn">{t("audit.review")}</Badge>
                        : <Badge tone="muted">{t("audit.unverified")}</Badge>}
                    </td>
                    <td className="small">{row.agent_id}</td>
                    <td className="small">{row.merchant_id}</td>
                    <td className="mono nowrap">
                      {row.explorer_url ? <ExternalLink href={row.explorer_url}>{shortId(row.tx_hash, 8, 6)}</ExternalLink> : shortId(row.tx_hash, 8, 6)}
                    </td>
                    <td className="mono">{row.ledger ?? "—"}</td>
                    <td className="nowrap small">{fmtUtc(row.created_at)}</td>
                    <td className="mono">{row.replays_blocked}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </Panel>
  );
}
