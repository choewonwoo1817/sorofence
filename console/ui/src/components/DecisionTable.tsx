import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import { endpoints, type DecisionEvent, type LiveEventsResponse, type StateResponse } from "../api";
import type { Lang } from "../i18n";
import { fmtTimeShort, fmtUtc, formatXlm, pickLabel, shortId, interpolate, translate } from "../i18n";
import { Badge, Callout, ExternalLink, Mono, Panel, Segmented, Spinner, StatusDot } from "./primitives";

type Filter = "all" | "approved" | "denied";

export function DecisionTable({ lang, state, refreshKey }: { lang: Lang; state: StateResponse | null; refreshKey: number }) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);
  const [source, setSource] = useState<"live" | "recorded" | null>(null);
  const requestId = useRef(0);
  const [data, setData] = useState<LiveEventsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");

  const load = useCallback(
    async (force = false) => {
      const id = ++requestId.current;
      setLoading(true);
      setError(null);
      try {
        const result = await endpoints.liveEvents(25, force);
        if (id === requestId.current) setData(result);
      } catch (err) {
        if (id !== requestId.current) return;
        setData(null);
        setError(String(err));
      } finally {
        if (id === requestId.current) setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    void load(false);
    return () => { requestId.current++; };
  }, [load, refreshKey]);

  const simulation = state?.mode === "simulation";
  const recorded = useMemo(() => {
    if (state?.mode === "simulation") return [...state.decisions].reverse();
    if (state?.mode === "testnet" && state.evidence.status === "DEPLOYED" &&
        (!data || state.evidence.contract_id === data.contract_id)) {
      return [...state.decisions].reverse();
    }
    return data?.source === "evidence" ? data.events : [];
  }, [data, state]);
  const live = data?.ok ? data.events : [];
  const showRecorded = recorded.length > 0 && (source === "recorded" || (source === null && (simulation || !live.length)));
  const showSimulation = showRecorded && simulation;
  const title = t(showSimulation ? "decisions.simulatedTitle" : "decisions.title");
  const events = showRecorded ? recorded : live;
  const showTime = events.some((ev) => ev.timestamp != null);
  const recordedAt = data?.recorded_at ?? state?.evidence.generated_at;
  const unavailable = Boolean(error || (data && !data.ok));
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((ev) => {
      if (filter === "approved" && !ev.approved) return false;
      if (filter === "denied" && ev.approved) return false;
      if (!q) return true;
      const reasonKey = `reason.${ev.approved ? "None" : ev.reason}`;
      const fields = [
        ev.agent && shortId(ev.agent), ev.merchant && shortId(ev.merchant),
        ev.tx_hash && shortId(ev.tx_hash, 6, 4),
        ev.agent_id, ev.agent_label, ev.agent_label_ko, ev.agent,
        ev.merchant_id, ev.merchant_label, ev.merchant_label_ko, ev.merchant,
        ev.event, ev.reason, translate("en", reasonKey), translate("ko", reasonKey),
        ev.tx_hash, ev.sim_tx, ev.amount_xlm, formatXlm(ev.amount), ev.ledger,
        ev.timestamp == null ? null : fmtUtc(ev.timestamp),
      ];
      return fields.some((field) => field != null && String(field).toLowerCase().includes(q));
    });
  }, [events, filter, query]);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">{showSimulation ? "SIM · " : ""}SpendApproved · SpendDenied</div>
          <h1 className="page-title">{title}</h1>
          <p className="page-sub">{t(showSimulation ? "decisions.simulatedSub" : "decisions.sub")}</p>
        </div>
        <div className="page-actions">
          <Segmented<"live" | "recorded">
            ariaLabel={t("decisions.source")}
            value={showRecorded ? "recorded" : "live"}
            onChange={setSource}
            options={[
              { value: "live", label: t("decisions.live", { count: unavailable || !data ? "—" : live.length }) },
              ...(recorded.length ? [{ value: "recorded" as const, label: t(simulation ? "decisions.simulated" : "decisions.recorded", { count: recorded.length }) }] : []),
            ]}
          />
          <button type="button" className="btn" onClick={() => load(true)} disabled={loading}>
            <RefreshCw size={13} className={loading ? "spin" : ""} />
            {t("common.refresh")}
          </button>
        </div>
      </div>

      <div className="source-chip" role="status">
        <StatusDot tone={showRecorded ? "muted" : unavailable ? "warn" : data ? "ok" : "muted"} />
        {showRecorded
          ? simulation ? t("decisions.simulatedNote") : [t("common.recordedSnapshot"), recordedAt].filter(Boolean).join(" · ")
          : unavailable ? t("top.rpc.degraded") : data?.fetched_at
            ? t("common.updated", { time: fmtTimeShort(data.fetched_at) }) : t("common.loading")}
      </div>
      {unavailable && !(showRecorded && simulation) && <Callout tone="warn">{t("top.rpc.degraded")} — {error ?? data?.error}</Callout>}
      {showRecorded && !simulation && data?.ok && !live.length && (
        <Callout tone="neutral">{t("decisions.showingArchive")}</Callout>
      )}

      <Panel
        title={
          <span className="table-title">
            {title}
            <span className="muted small">
              {t("decisions.count", { shown: filtered.length, total: events.length })}
            </span>
          </span>
        }
        actions={
          <div className="table-actions">
            <div className="search-box">
              <Search size={13} />
              <input
                className="search-input"
                aria-label={t(showSimulation ? "decisions.simulatedSearch" : "decisions.search")}
                placeholder={t(showSimulation ? "decisions.simulatedSearch" : "decisions.search")}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <Segmented<Filter>
              ariaLabel={t("decisions.filter")}
              value={filter}
              onChange={setFilter}
              options={[
                { value: "all", label: t("common.all") },
                { value: "approved", label: t("common.approved") },
                { value: "denied", label: t("common.denied") },
              ]}
            />
          </div>
        }
      >
        {loading && !data && !showRecorded ? (
          <Spinner label={t("common.loading")} />
        ) : (
          <div className="table-wrap">
            <table className="table decisions-table">
              <thead>
                <tr>
                  <th>{t("decisions.col.event")}</th>
                  {showTime && <th>{t("decisions.col.time")}</th>}
                  <th>{t("decisions.col.agent")}</th>
                  <th>{t("decisions.col.merchant")}</th>
                  <th className="num">{t("decisions.col.amount")}</th>
                  <th>{t("decisions.col.reason")}</th>
                  <th className="num">{t("decisions.col.spent")}</th>
                  <th className="num">{t("decisions.col.remaining")}</th>
                  <th className="num">{t("decisions.col.ledger")}</th>
                  <th>{t(showSimulation ? "decisions.simulatedId" : "decisions.col.tx")}</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={showTime ? 10 : 9} className="empty-cell">
                      {events.length ? t("decisions.empty") : unavailable ? t("top.rpc.degraded") : t("decisions.noRecent")}
                    </td>
                  </tr>
                ) : (
                  filtered.map((ev, index) => <EventRow key={`${ev.tx_hash}-${ev.event}-${ev.ledger}-${index}`} ev={ev} lang={lang} showTime={showTime} />)
                )}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

function EventRow({ ev, lang, showTime }: { ev: DecisionEvent; lang: Lang; showTime: boolean }) {
  const reason = ev.approved ? "None" : ev.reason;
  const reasonKey = `reason.${reason}`;
  const label = translate(lang, reasonKey);
  return (
    <tr>
      <td>
        <Badge tone={ev.approved ? "ok" : "err"} mono>
          {ev.approved ? "SpendApproved" : "SpendDenied"}
        </Badge>
      </td>
      {showTime && <td className="mono small nowrap">{fmtUtc(ev.timestamp)}</td>}
      <td>
        <div className="cell-main">{pickLabel(lang, { label: ev.agent_label, label_ko: ev.agent_label_ko })}</div>
        <div className="cell-sub mono">{ev.agent_id}</div>
        {ev.agent && (
          <Mono copy={ev.agent} title={ev.agent} copyLabel={translate(lang, "decisions.copy.agent")} lang={lang} className="small">
            {shortId(ev.agent)}
          </Mono>
        )}
      </td>
      <td>
        <div className="cell-main">{pickLabel(lang, { label: ev.merchant_label, label_ko: ev.merchant_label_ko })}</div>
        <div className="cell-sub mono">{ev.merchant_id}</div>
        {ev.merchant && (
          <Mono copy={ev.merchant} title={ev.merchant} copyLabel={translate(lang, "decisions.copy.merchant")} lang={lang} className="small">
            {shortId(ev.merchant)}
          </Mono>
        )}
      </td>
      <td className="num mono">{formatXlm(ev.amount)}</td>
      <td className="small">{label === reasonKey ? reason : label}</td>
      <td className="num mono small">{ev.spent_today != null ? formatXlm(ev.spent_today) : "—"}</td>
      <td className="num mono small">{ev.daily_remaining != null ? formatXlm(ev.daily_remaining) : "—"}</td>
      <td className="num mono small">{ev.ledger ?? "—"}</td>
      <td className="mono small">
        {ev.tx_hash && ev.explorer_url ? (
          <span title={ev.tx_hash}>
            <ExternalLink href={ev.explorer_url}>{shortId(ev.tx_hash, 6, 4)}</ExternalLink>
          </span>
        ) : (
          ev.sim_tx ?? "—"
        )}
      </td>
    </tr>
  );
}
