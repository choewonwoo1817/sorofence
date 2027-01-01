import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, ChevronDown, ChevronUp, RefreshCw } from "lucide-react";
import {
  endpoints,
  type CatalogResponse,
  type DecisionEvent,
  type LiveAgent,
  type LiveAgentResponse,
  type LivePreviewResponse,
  type LiveStatus,
  type StateResponse,
  type RecordedQuorum,
} from "../api";
import type { Lang } from "../i18n";
import { budgetDay, budgetPercent, fmtTimeShort, fmtUtc, formatUnits, formatXlm, interpolate, pickLabel, shortId, translate } from "../i18n";
import { Badge, Callout, ExternalLink, KeyValue, Mono, Panel, Segmented, Spinner, StatusDot } from "./primitives";
import { BudgetComparison } from "./BudgetComparison";
import type { SectionId } from "./Shell";

interface OverviewProps {
  lang: Lang;
  live: LiveStatus | null;
  state: StateResponse | null;
  stateError: boolean;
  catalog: CatalogResponse | null;
  loading: boolean;
  refreshing: boolean;
  onRefresh: () => void;
  onNavigate: (section: SectionId) => void;
}

function statusTone(status: string): "ok" | "err" | "warn" | "neutral" {
  if (status === "active") return "ok";
  if (status === "revoked") return "err";
  if (status === "expired") return "warn";
  return "neutral";
}

export function Overview({ lang, live, state, stateError, catalog, loading, refreshing, onRefresh, onNavigate }: OverviewProps) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);
  const degraded = Boolean(live && !live.ok);
  const trial = state?.recovery_timeline?.steps;
  const gap = trial && trial.length >= 3
    ? [trial[1].ledger - trial[0].ledger, trial[2].ledger - trial[0].ledger] : null;
  const sourceLabel = !live ? t("common.loading") : live.ok ? t("common.liveRpc")
    : live.snapshot ? t("common.recordedSnapshot") : t("top.rpc.degraded");

  const subtitle = !live ? "common.loading" : live.ok ? "overview.sub"
    : live.snapshot ? "overview.snapshotSub" : "overview.unavailableSub";
  const protocol = live?.ok ? live.latest_ledger?.protocol_version : undefined;

  // Normalise live or recorded-snapshot data into one view model.
  const view = useMemo(() => {
    if (!live) return null;
    if (live.ok) {
      return {
        vault_balance: live.vault_balance,
        paused: live.paused,
        stats: live.stats ?? {},
        agents: (live.agents ?? []) as LiveAgent[],
      };
    }
    const snap = live.snapshot;
    if (!snap) return null;
    return {
      vault_balance: snap.vault_balance,
      paused: snap.paused,
      stats: snap.stats,
      agents: (snap.agents ?? []).map((a) => {
        const raw = a as unknown as LiveAgent;
        return {
          ...raw,
          policy: raw.policy ?? null,
          merchant_labels: raw.merchant_labels ?? [],
          status: raw.status ?? "unregistered",
        } as LiveAgent;
      }),
    };
  }, [live]);

  const stats = view?.stats ?? {};
  const agents = view?.agents ?? [];
  const recorded = state?.mode === "testnet" && state.evidence.status === "DEPLOYED" &&
    state.evidence.contract_id && state.evidence.contract_id === live?.contract_id ? state : null;
  const activeCount = agents.filter((a) => a.status === "active").length;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">{t("overview.kicker")}</div>
          <h1 className="page-title">{t("overview.title")}</h1>
          <p className="page-sub">{t(subtitle)}</p>
        </div>
        <div className="page-actions">
          <span className="source-chip">
            <StatusDot tone={live === null ? "muted" : degraded ? "warn" : "ok"} pulse={!degraded && live !== null} />
            {sourceLabel}
          </span>
          {live?.ok && live.fetched_at && <span className="muted small">{t("common.updated", { time: fmtTimeShort(live.fetched_at) })}</span>}
          <button type="button" className="btn" onClick={onRefresh} disabled={refreshing}>
            <RefreshCw size={13} className={refreshing ? "spin" : ""} />
            {t("common.refresh")}
          </button>
        </div>
      </div>

      {stateError && <Callout tone="warn">{t("overview.evidence.unavailable")}</Callout>}
      {state && !state.parity.ready && (
        <Callout tone="err">
          {t("overview.evidence.parityWarning", {
            expected: state.parity.expected, total: state.parity.total, passed: state.parity.passed,
          })}
        </Callout>
      )}
      {state && (state.quorum_timeline || state.recovery_timeline) && (
        <QuorumTimeline state={state} lang={lang} onDecisions={() => onNavigate("decisions")} />
      )}

      <BudgetComparison lang={lang} />

      <Panel
        title={
          lang === "ko"
            ? "에이전트 결제 보호"
            : "Agent payment controls"
        }
        sub={
          lang === "ko"
            ? "정족수 1과 2는 서로 다른 레지스트리에서 실험했습니다. 원장 간격은 해당 거래에서 관측한 값입니다."
            : "The trials used separate registries. Ledger gaps describe these transactions only."
        }
        actions={
          <div style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}>
            <button type="button" className="btn primary" onClick={() => onNavigate("arena")}>
              {lang === "ko" ? "거래 기록과 ZK·패스키 시연" : "View recorded decisions and demos"}
              <ArrowRight size={13} />
            </button>
            <button type="button" className="btn" onClick={() => onNavigate("guardlint")}>
              GuardLint
            </button>
          </div>
        }
      >
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
            gap: "10px",
          }}
        >
          <div className="stat-card" style={{ padding: "10px 12px" }}>
            <div className="metric-k">{lang === "ko" ? "공동 차단" : "Shared merchant block"}</div>
            <div className="metric-v mono">{gap ? `B +${gap[0]} · D +${gap[1]}` : "—"}</div>
            <div className="metric-note">
              {lang === "ko" ? "정족수 1 실험에서 A의 보고부터 각 결제 거절까지의 원장 간격" : "Ledgers from A’s report to each denial in the single-report trial"}
            </div>
          </div>
          <div className="stat-card" style={{ padding: "10px 12px" }}>
            <div className="metric-k">{lang === "ko" ? "비공개 일일 한도" : "Private daily budget"}</div>
            <div className="metric-v mono">{lang === "ko" ? "평문 0 B" : "0 B Plaintext"}</div>
            <div className="metric-note">
              {lang === "ko" ? "계약이 BN254 증명으로 일일 한도 준수 여부를 확인합니다." : "The contract checks the daily limit using a BN254 proof."}
            </div>
          </div>
          <div className="stat-card" style={{ padding: "10px 12px" }}>
            <div className="metric-k">{lang === "ko" ? "가맹점 허용 목록과 패스키" : "Merchant allowlist and passkeys"}</div>
            <div className="metric-v mono">{lang === "ko" ? "깊이 20 · P-256" : "Depth 20 · P-256"}</div>
            <div className="metric-note">
              {lang === "ko" ? "32B 머클 루트 + Tier-2 Ed25519 공동서명 + WebAuthn secp256r1_verify" : "32B Merkle root + Tier-2 Ed25519 co-sign + WebAuthn secp256r1_verify"}
            </div>
          </div>
          <div className="stat-card" style={{ padding: "10px 12px" }}>
            <div className="metric-k">{lang === "ko" ? "검증 결과" : "Verification results"}</div>
            <div className="metric-v mono">{lang === "ko" ? "4/4 A등급 · 오프라인 12/12" : "4/4 Grade A · offline 12/12"}</div>
            <div className="metric-note">
              {lang === "ko" ? "로컬 시나리오 27건을 실행하고 기록 1건과 계약 4개를 검증했습니다." : "27 scenarios run locally, one recorded trial checked and four contracts tested."}
            </div>
          </div>
        </div>
      </Panel>

      {degraded && (
        <Callout tone="warn">
          {sourceLabel} — {live?.error}
          {live?.recorded_at ? ` · ${live.recorded_at}` : ""}
        </Callout>
      )}

      {loading && !view && <Spinner label={t("common.loading")} />}
      {view && (
        <>
          <div className="stat-strip">
            <div className="stat-cell">
              <div className="stat-label">{t("overview.stat.vault")}</div>
              <div className="stat-value mono">{formatUnits(view.vault_balance)}</div>
              <div className="stat-sub">{t("overview.stat.vaultSub")}</div>
            </div>
            <div className="stat-cell">
              <div className="stat-label">{t("overview.stat.spent")}</div>
              <div className="stat-value mono">{formatUnits(stats.total_spent)}</div>
              <div className="stat-sub">{t("overview.stat.spentSub")}</div>
            </div>
            <div className="stat-cell">
              <div className="stat-label">{t("overview.stat.approved")}</div>
              <div className="stat-value mono">{stats.approved_count ?? "—"}</div>
              <div className="stat-sub">{t("overview.stat.approvedSub")}</div>
            </div>
            <div className="stat-cell">
              <div className="stat-label">{t("overview.stat.denied")}</div>
              <div className="stat-value mono">{stats.denied_count ?? "—"}</div>
              <div className="stat-sub">{t("overview.stat.deniedSub")}</div>
            </div>
            <div className="stat-cell">
              <div className="stat-label">{t("overview.stat.agents")}</div>
              <div className="stat-value mono">{agents.length}</div>
              <div className="stat-sub">{t("overview.stat.agentsSub", { active: activeCount, total: agents.length })}</div>
            </div>
          </div>

          <div className="grid-main">
            <div className="stack">
              <Panel title={t("overview.agents.title")} sub={t(degraded ? "overview.agents.snapshotSub" : "overview.agents.sub")}>
                <div className="agent-list">
                  {agents.map((agent) => (
                    <AgentRow key={agent.address} agent={agent} lang={lang} fetchedAt={live?.fetched_at}
                      recorded={recorded} />
                  ))}
                </div>
              </Panel>
              <PreviewPanel key={live?.contract_id} lang={lang} agents={agents} catalog={catalog} />
            </div>

            <div className="stack">
              <Panel title={t("overview.state.title")}>
                <div className="kv-list">
                  <KeyValue label={t("overview.paused")}>
                    {typeof view.paused === "boolean"
                      ? <Badge tone={view.paused ? "err" : "ok"}>{view.paused ? t("overview.pausedOn") : t("overview.pausedOff")}</Badge>
                      : "—"}
                  </KeyValue>
                  <KeyValue label={t("overview.owner")}>
                    {live?.owner ? <Mono copy={live.owner} copyLabel={t("common.copy")} lang={lang}>{shortId(live.owner, 8, 6)}</Mono> : "—"}
                  </KeyValue>
                  <KeyValue label={t("overview.token")}>
                    {live?.token ? <Mono copy={live.token} copyLabel={t("common.copy")} lang={lang}>{shortId(live.token, 8, 6)}</Mono> : "—"}
                  </KeyValue>
                  <KeyValue label={t("overview.ledger")}>
                    {live?.latest_ledger ? (
                      <span>
                        <span className="mono">{live.latest_ledger.sequence.toLocaleString("en-US")}</span>
                        <span className="muted small"> · {t("overview.ledgerClosed", { time: fmtTimeShort(live.latest_ledger.close_time) })}</span>
                      </span>
                    ) : (
                      "—"
                    )}
                  </KeyValue>
                  <KeyValue label={t("overview.network")}>
                    {t("overview.networkValue")}
                    {protocol != null && Number.isSafeInteger(protocol) && protocol > 0
                      ? " · " + t("overview.protocol", { version: protocol }) : ""}
                  </KeyValue>
                  <KeyValue label={t("overview.rpcEndpoint")}>
                    <span className="mono small">{live?.rpc_url?.replace("https://", "") ?? "—"}</span>
                  </KeyValue>
                </div>
              </Panel>

              {catalog?.session && (
                <Panel title={t("overview.x402.title")} sub={t("overview.x402.sub")}>
                  <div className="mini-stats">
                    <div>
                      <div className="mini-value mono ok-text">{catalog.session.settled}</div>
                      <div className="mini-label">{t("overview.x402.settled")}</div>
                    </div>
                    <div>
                      <div className="mini-value mono err-text">{catalog.session.denied}</div>
                      <div className="mini-label">{t("overview.x402.denied")}</div>
                    </div>
                    <div>
                      <div className="mini-value mono">{catalog.session.replays}</div>
                      <div className="mini-label">{t("overview.x402.replays")}</div>
                    </div>
                  </div>
                  <button type="button" className="btn-link" onClick={() => onNavigate("x402")}>
                    {t("overview.x402.open")} <ArrowRight size={13} />
                  </button>
                </Panel>
              )}

              {state && <Panel title={t("overview.evidence.title")} sub={t("overview.evidence.sub")}>
                <div className="deploy-list">
                  {(state?.deployments ?? []).map((dep) => (
                    <div className="deploy-row" key={dep.id}>
                      <div className="deploy-main">
                        <div className="deploy-label">{pickLabel(lang, { label: dep.label, label_ko: dep.label_ko })}</div>
                        {dep.contract_id ? (
                          <ExternalLink href={`https://stellar.expert/explorer/testnet/contract/${dep.contract_id}`}>
                            <span className="mono">{shortId(dep.contract_id, 8, 6)}</span>
                          </ExternalLink>
                        ) : (
                          <span className="muted small">contract_id: null</span>
                        )}
                      </div>
                      <Badge tone={dep.status === "DEPLOYED" ? "ok" : "warn"}>{dep.status === "DEPLOYED" ? "DEPLOYED" : t("overview.evidence.pending")}</Badge>
                    </div>
                  ))}
                </div>
                <div className="kv-list evidence-foot">
                  <KeyValue label={t("overview.evidence.parity")}>
                    <Badge tone={state.parity.ready ? "ok" : "err"} mono>
                      {state.parity.passed}/{state.parity.total}
                    </Badge>
                  </KeyValue>
                  {state.evidence.parity && (
                    <KeyValue label={t("overview.evidence.recordedParity")}>
                      <span className="mono">{state.evidence.parity.passed}/{state.evidence.parity.total}</span>
                    </KeyValue>
                  )}
                </div>
              </Panel>}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

const confirmationLabels = [
  ["A reports · 1 of 2", "A 최초 보고 · 1표"],
  ["A repeats · still 1", "A 중복 보고 · 1표 유지"],
  ["B confirms · 2 of 2", "B 독립 확인 · 2표 도달"],
  ["C denies payment", "C 결제 거절"],
];
const recoveryLabels = [
  ["A reports", "A 최초 보고"],
  ["B denies payment", "B 결제 거절"],
  ["D denies payment", "D 결제 거절"],
  ["Registry clears report", "등록 해제"],
  ["D approves payment", "D 결제 승인"],
];

function QuorumTimeline({ state, lang, onDecisions }: { state: StateResponse; lang: Lang; onDecisions: () => void }) {
  const ko = lang === "ko";
  const [mode, setMode] = useState<"confirmation" | "recovery">("confirmation");
  const proof: RecordedQuorum | null = mode === "confirmation"
    ? state.quorum_timeline ?? state.recovery_timeline
    : state.recovery_timeline ?? state.quorum_timeline;
  if (!proof) return null;
  const recovery = proof.quorum === 1;
  const recoveryGap = recovery ? proof.steps[4].ledger - proof.steps[3].ledger : null;
  const labels = recovery ? recoveryLabels : confirmationLabels;
  return (
    <Panel
      kicker={(ko ? "테스트넷 배포 기록 · 정족수 " : "Recorded testnet transactions · Quorum ") + proof.quorum}
      title={recovery
        ? ko ? "보고 해제 후 결제 복구" : "Payment recovery after clearance"
        : ko ? "두 조직의 확인이 결제에 미친 영향" : "What changes when a second vault confirms?"}
      sub={recovery
        ? ko ? "첫 보고 이후 D가 거절했던 결제를 해제 후 승인했습니다." : "Vault D denied a payment, then approved one after clearance."
        : ko ? "같은 보관소가 두 번 보고해도 한 표입니다. 원장 번호를 눌러 거래를 확인하세요."
          : "Two reports from the same vault count once. Select a ledger to inspect the transaction."}
      actions={state.quorum_timeline && state.recovery_timeline && (
        <Segmented<"confirmation" | "recovery">
          ariaLabel={ko ? "배포 사례" : "Recorded trial"}
          value={mode}
          onChange={setMode}
          options={[
            { value: "confirmation", label: ko ? "두 표로 차단" : "Two-vote block" },
            { value: "recovery", label: ko ? "해제 후 복구" : "Recovery" },
          ]}
        />
      )}
    >
      <ol className={recovery ? "quorum-steps recovery" : "quorum-steps"}>
        {proof.steps.map((step, index) => (
          <li key={step.tx_hash}>
            <span title={step.outcome}>{labels[index]?.[ko ? 1 : 0] ?? step.outcome}</span>
            <ExternalLink href={"https://stellar.expert/explorer/testnet/tx/" + step.tx_hash}>
              <span className="mono">L{step.ledger} · {shortId(step.tx_hash, 6, 4)}</span>
            </ExternalLink>
          </li>
        ))}
      </ol>
      <div className="quorum-summary">
        <span className="small muted">
          {recovery
            ? ko ? `등록 해제부터 D의 결제 승인까지 원장 간격 ${recoveryGap}` : `Ledger gap from clearance to D’s approval · ${recoveryGap}`
            : ko ? "마지막 거래는 체인에 기록됐지만 지출은 거절됐습니다." : "The last transaction succeeded on-chain. Its payment was denied."}
          {proof.recorded_at && " · " + proof.recorded_at.slice(0, 10) + " UTC"}
          {" · "}
          <ExternalLink href={"https://stellar.expert/explorer/testnet/contract/" + proof.registry_id}>
            {ko ? "레지스트리" : "Registry"} {shortId(proof.registry_id, 8, 4)}
          </ExternalLink>
        </span>
        <button type="button" className="btn" onClick={onDecisions}>
          {ko ? "소유자 결제 기록" : "Owner decisions"} <ArrowRight size={13} />
        </button>
      </div>
    </Panel>
  );
}

function AgentRow({ agent, lang, fetchedAt, recorded }: {
  agent: LiveAgent;
  lang: Lang;
  fetchedAt?: number;
  recorded: StateResponse | null;
}) {
  const t = (key: string) => translate(lang, key);
  const [open, setOpen] = useState(false);
  const [detail, setDetail] = useState<LiveAgentResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState(false);
  const [retry, setRetry] = useState(0);

  const history = useMemo(() =>
    recorded?.decisions.filter((ev) => ev.agent_id === agent.id).reverse() ?? [],
    [recorded, agent.id],
  );
  const pct = budgetPercent(agent.spent_today, agent.policy?.daily_limit);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setDetail(null);
    setDetailLoading(true);
    setDetailError(false);
    // The display id of an unknown agent may be abbreviated.
    void endpoints.liveAgent(agent.address, true).then((res) => {
      if (!cancelled) setDetail(res);
    }).catch(() => {
      if (!cancelled) setDetailError(true);
    }).finally(() => {
      if (!cancelled) setDetailLoading(false);
    });
    return () => { cancelled = true; };
  }, [open, agent.address, fetchedAt, retry]);

  return (
    <div className="agent-row">
      <div className="agent-head">
        <div className="agent-id">
          <div className="agent-title">
            <span className="agent-name">{pickLabel(lang, agent)}</span>
            <span className="small muted mono">{budgetDay(agent.day)}</span>
            <Badge tone={statusTone(agent.status)} mono>
              {t(`overview.agents.status.${agent.status}`)}
            </Badge>
          </div>
          <div className="agent-addr mono">{agent.address}</div>
        </div>
        <button type="button" className="btn ghost sm" aria-expanded={open} onClick={() => setOpen(!open)}>
          {t("overview.agents.inspect")}
          {open ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
        </button>
      </div>

      <div className="agent-metrics">
        <div>
          <div className="metric-k">{t("overview.agents.perTx")}</div>
          <div className="metric-v mono">{formatXlm(agent.policy?.per_tx_limit)}</div>
        </div>
        <div>
          <div className="metric-k">{t("overview.agents.daily")}</div>
          <div className="metric-v mono">{formatXlm(agent.policy?.daily_limit)}</div>
        </div>
        <div>
          <div className="metric-k">{t("overview.agents.spentToday")}</div>
          <div className="metric-v mono">{formatXlm(agent.spent_today)}</div>
        </div>
        <div>
          <div className="metric-k">{t("overview.agents.remaining")}</div>
          <div className="metric-v mono">{formatXlm(agent.daily_remaining)}</div>
        </div>
      </div>

      {pct !== null && <div className="progress-row">
        <div className="progress-track" role="progressbar" aria-label={pickLabel(lang, agent) + " · " + t("overview.agents.spentToday")} aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100}>
          <div className={`progress-fill${pct >= 90 ? " hot" : ""}`} style={{ width: `${pct}%` }} />
        </div>
        <span className="progress-pct mono">{pct.toFixed(pct % 1 === 0 ? 0 : 1)}%</span>
      </div>}

      <div className="agent-merchants">
        <span className="metric-k">{t("overview.agents.merchants")}</span>
        <span className="chip-row">
          {(agent.merchant_labels ?? []).map((m) => (
            <span className="chip mono" key={m.address ?? m.id} title={m.address}>
              {m.id.length === 56 ? shortId(m.id) : m.id}
            </span>
          ))}
        </span>
      </div>

      {open && (
        <div className="agent-detail">
          {detailLoading && <Spinner label={t("overview.agents.inspectLoading")} />}
          {(detailError || (detail && !detail.ok)) && (
            <Callout tone="err">{t("overview.agents.requestFailed")}</Callout>
          )}
          {!detailLoading && (detailError || (detail && (!detail.ok || detail.degraded))) && (
            <div>
              <button className="btn sm" type="button" onClick={() => setRetry((n) => n + 1)}>
                {t("common.retry")}
              </button>
            </div>
          )}
          {detail?.ok && detail.agent && (
            <>
              <div className="kv-list compact">
                <KeyValue label="get_policy().active">
                  {detail.agent.policy
                    ? <Badge tone={detail.agent.policy.active ? "ok" : "err"}>{String(detail.agent.policy.active)}</Badge>
                    : <Badge tone="neutral">{t("overview.agents.status.unregistered")}</Badge>}
                </KeyValue>
                <KeyValue label="get_daily_spend()">
                  <span className="mono">
                    day {detail.agent.day} · spent {formatXlm(detail.agent.spent_today)}
                  </span>
                </KeyValue>
              </div>
              <div className="subhead">{t("overview.agents.recentEvents")}</div>
              {detail.degraded && (
                <Callout tone="warn">
                  {t("overview.agents.eventsUnavailable")}
                  {!history.length && detail.events_recorded_at && " · " + t("common.recordedSnapshot") + " · " + detail.events_recorded_at}
                </Callout>
              )}
              {detail.degraded && history.length > 0 ? null : (detail.events ?? []).length === 0 ? (
                !detail.degraded && <div className="muted small">{t("overview.agents.noEvents")}</div>
              ) : (
                <div className="mini-events">
                  {(detail.events ?? []).map((ev, i) => (
                    <EventMini key={(ev.tx_hash ?? "") + ev.event + i} ev={ev} lang={lang} />
                  ))}
                </div>
              )}
            </>
          )}
          {history.length > 0 && (
            <details className="agent-history">
              <summary>
                {interpolate(t("decisions.recorded"), { count: history.length })}
                {recorded?.evidence.generated_at && " · " + recorded.evidence.generated_at.slice(0, 10) + " UTC"}
              </summary>
              <div className="mini-events">
                {history.map((ev, i) => <EventMini key={ev.tx_hash ?? i} ev={ev} lang={lang} />)}
              </div>
            </details>
          )}
        </div>
      )}
    </div>
  );
}

function EventMini({ ev, lang }: { ev: DecisionEvent; lang: Lang }) {
  return (
    <div className="mini-event">
      <Badge tone={ev.approved ? "ok" : "err"} mono>
        {ev.approved ? "SpendApproved" : "SpendDenied"}
      </Badge>
      <span className="mono small">{formatXlm(ev.amount)}</span>
      <span className="muted small">{pickLabel(lang, { label: ev.merchant_label, label_ko: ev.merchant_label_ko })}</span>
      {!ev.approved && <span className="small">{translate(lang, `reason.${ev.reason}`)}</span>}
      {ev.timestamp != null && <span className="muted small mono">{fmtUtc(ev.timestamp)}</span>}
      {ev.ledger != null && (
        <span className="small mono">
          {ev.explorer_url
            ? <ExternalLink href={ev.explorer_url}>{translate(lang, "decisions.col.ledger")} {ev.ledger}</ExternalLink>
            : <>{translate(lang, "decisions.col.ledger")} {ev.ledger}</>}
        </span>
      )}
    </div>
  );
}

function PreviewPanel({ lang, agents, catalog }: { lang: Lang; agents: LiveAgent[]; catalog: CatalogResponse | null }) {
  const t = (key: string) => translate(lang, key);
  const merchants = useMemo(() => {
    const map = new Map<string, { id: string; label: string; label_ko: string }>();
    for (const a of agents) {
      for (const m of a.merchant_labels ?? []) {
        if (!map.has(m.id)) map.set(m.id, { id: m.id, label: m.label, label_ko: m.label_ko });
      }
    }
    for (const r of catalog?.resources ?? []) {
      if (!map.has(r.merchant_id)) map.set(r.merchant_id, { id: r.merchant_id, label: r.merchant_id, label_ko: r.merchant_id });
    }
    return Array.from(map.values());
  }, [agents, catalog]);

  const [agentId, setAgentId] = useState("");
  const [merchant, setMerchant] = useState("");
  const [amount, setAmount] = useState("1.5");
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<LivePreviewResponse | null>(null);
  const previewSequence = useRef(0);
  const [requestError, setRequestError] = useState<string | null>(null);

  useEffect(() => {
    if (!agents.some((a) => a.id === agentId)) setAgentId(agents[0]?.id ?? "");
  }, [agents, agentId]);
  useEffect(() => {
    if (!merchants.some((m) => m.id === merchant)) setMerchant(merchants[0]?.id ?? "");
  }, [merchants, merchant]);

  useEffect(() => {
    setResult(null);
    setRequestError(null);
    setRunning(false);
    return () => { previewSequence.current++; };
  }, [agentId, merchant, amount]);

  const run = async (event: React.FormEvent) => {
    event.preventDefault();
    const request = ++previewSequence.current;
    setRunning(true);
    setResult(null);
    setRequestError(null);
    try {
      const preview = await endpoints.livePreview(agentId, merchant, amount);
      if (request === previewSequence.current) setResult(preview);
    } catch (err) {
      if (request === previewSequence.current) setRequestError(String(err));
    } finally {
      if (request === previewSequence.current) setRunning(false);
    }
  };

  return (
    <Panel title={t("overview.preview.title")} sub={t("overview.preview.sub")}>
      <form className="preview-form" onSubmit={run}>
        <label className="field">
          <span className="field-label">{t("overview.preview.agent")}</span>
          <select className="input" disabled={running} value={agentId} onChange={(e) => setAgentId(e.target.value)}>
            {agents.map((a) => (
              <option key={a.id} value={a.id}>
                {pickLabel(lang, a)}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="field-label">{t("overview.preview.merchant")}</span>
          <select className="input" disabled={running} value={merchant} onChange={(e) => setMerchant(e.target.value)}>
            {merchants.map((m) => (
              <option key={m.id} value={m.id}>
                {m.id.length === 56 ? shortId(m.id) : m.id}
              </option>
            ))}
          </select>
        </label>
        <label className="field field-amount">
          <span className="field-label">{t("overview.preview.amount")}</span>
          <input className="input mono" disabled={running} value={amount} onChange={(e) => setAmount(e.target.value)} inputMode="decimal" autoComplete="off" />
        </label>
        <button type="submit" className="btn primary" disabled={running || !agentId || !merchant || !amount.trim()}>
          {running ? t("common.running") : t("overview.preview.run")}
        </button>
      </form>

      {requestError && <Callout tone="err">{requestError}</Callout>}
      {result && !result.ok && <Callout tone="err">{result.error}</Callout>}
      {result?.ok && result.receipt && (
        <div className={`result-box ${result.receipt.approved ? "ok" : "err"}`}>
          <div className="result-head">
            <Badge tone={result.receipt.approved ? "ok" : "err"} mono>
              {result.receipt.approved ? (lang === "ko" ? "승인" : "APPROVED") : (lang === "ko" ? "거절" : "DENIED")}
            </Badge>
            <span className="result-title">{t(`reason.${result.receipt.reason}`)}</span>
            <span className="muted small mono">
              {result.amount_xlm} XLM · {agentId} → {merchant}
            </span>
          </div>
          <div className="result-grid">
            <div>
              <div className="metric-k">{t("overview.preview.spentAfter")}</div>
              <div className="metric-v mono">{formatXlm(result.receipt.spent_today_stroops ?? result.receipt.spent_today)}</div>
            </div>
            <div>
              <div className="metric-k">{t("overview.preview.remainingAfter")}</div>
              <div className="metric-v mono">{formatXlm(result.receipt.daily_remaining_stroops ?? result.receipt.daily_remaining)}</div>
            </div>
            <div>
              <div className="metric-k">{lang === "ko" ? "UTC 일 번호" : "day"}</div>
              <div className="metric-v mono">{result.receipt.day}</div>
            </div>
          </div>
          <div className="result-note">{result.authority ?? t("overview.preview.authority")}</div>
        </div>
      )}
    </Panel>
  );
}
