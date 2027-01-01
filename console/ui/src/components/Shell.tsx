import { useEffect, useRef, type ReactNode } from "react";
import { Activity, Flame, Inbox, Layers, LayoutDashboard, Plug, ScanSearch, ShieldAlert, ShieldCheck, Wallet } from "lucide-react";
import type { Lang } from "../i18n";
import { shortId, translate } from "../i18n";
import type { LiveStatus, StateResponse } from "../api";
import { Badge, StatusDot } from "./primitives";

export type SectionId = "overview" | "arena" | "x402" | "decisions" | "capabilities" | "guardlint" | "wallet" | "redteam" | "escalations" | "mcp";

export const SECTIONS: Array<{ id: SectionId; icon: typeof LayoutDashboard; labelKey: string }> = [
  { id: "overview", icon: LayoutDashboard, labelKey: "nav.overview" },
  { id: "arena", icon: Flame, labelKey: "nav.arena" },
  { id: "x402", icon: Activity, labelKey: "nav.x402" },
  { id: "decisions", icon: Layers, labelKey: "nav.decisions" },
  { id: "capabilities", icon: ShieldCheck, labelKey: "nav.capabilities" },
  { id: "guardlint", icon: ScanSearch, labelKey: "nav.guardlint" },
  { id: "wallet", icon: Wallet, labelKey: "nav.wallet" },
  { id: "redteam", icon: ShieldAlert, labelKey: "nav.redteam" },
  { id: "escalations", icon: Inbox, labelKey: "nav.escalations" },
  { id: "mcp", icon: Plug, labelKey: "nav.mcp" },
];

function t(lang: Lang, key: string) {
  return translate(lang, key);
}

export function Shell({
  section,
  onNavigate,
  lang,
  onLang,
  live,
  state,
  children,
}: {
  section: SectionId;
  onNavigate: (section: SectionId) => void;
  lang: Lang;
  onLang: (lang: Lang) => void;
  live: LiveStatus | null;
  state: StateResponse | null;
  children: ReactNode;
}) {
  const active = SECTIONS.find((s) => s.id === section) ?? SECTIONS[0];
  const content = useRef<HTMLElement>(null);
  const previousSection = useRef(section);
  const sectionsLabel = lang === "ko" ? "콘솔 메뉴" : "Console sections";
  useEffect(() => {
    document.title = t(lang, active.labelKey) + " · SoroFence Console";
  }, [active.labelKey, lang]);
  useEffect(() => {
    if (previousSection.current === section) return;
    previousSection.current = section;
    window.scrollTo(0, 0);
    content.current?.focus({ preventScroll: true });
  }, [section]);
  const contractId = live?.contract_id || state?.default_live_contract || null;
  const source =
    state?.evidence?.status === "DEPLOYED" && contractId && state?.evidence?.contract_id === contractId
      ? "submission"
      : (state?.x402?.source ?? state?.evidence?.status?.toLowerCase() ?? "deployment");
  const sourceLabel = t(lang, `sidebar.source.${source}`) === `sidebar.source.${source}` ? source : t(lang, `sidebar.source.${source}`);
  const explorer = contractId ? `https://stellar.expert/explorer/testnet/contract/${contractId}` : null;
  const rpcOk = Boolean(live?.ok);
  const ledger = live?.latest_ledger?.sequence;

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <svg viewBox="0 0 32 32" className="brand-mark" aria-hidden="true">
            <circle cx="16" cy="16" r="8.5" stroke="currentColor" strokeWidth="1.4" fill="none" opacity="0.9" />
            <ellipse cx="16" cy="16" rx="13" ry="4.4" stroke="var(--accent)" strokeWidth="1.4" fill="none" transform="rotate(-26 16 16)" />
            <circle cx="16" cy="16" r="2.8" fill="currentColor" />
          </svg>
          <div className="brand-text">
            <span className="brand-name">{t(lang, "brand.sidebar")}</span>
            <span className="brand-tagline">{t(lang, "brand.tagline")}</span>
          </div>
        </div>

        <nav className="nav" aria-label={sectionsLabel}>
          {SECTIONS.map((item) => {
            const Icon = item.icon;
            const isActive = item.id === section;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item${isActive ? " active" : ""}`}
                aria-current={isActive ? "page" : undefined}
                onClick={() => onNavigate(item.id)}
              >
                <Icon size={15} strokeWidth={1.7} />
                <span>{t(lang, item.labelKey)}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-foot">
          <div className="sidebar-block">
            <div className="sidebar-label">{t(lang, "sidebar.contract")}</div>
            {contractId ? (
              <div className="sidebar-contract">
                <code className="mono" title={contractId}>
                  {shortId(contractId, 8, 6)}
                </code>
                <Badge tone={source === "submission" ? "ok" : source === "x402-session" ? "info" : "neutral"}>{sourceLabel}</Badge>
              </div>
            ) : (
              <Badge tone="warn">{t(lang, "sidebar.pending")}</Badge>
            )}
            {explorer && (
              <a className="sidebar-link" href={explorer} target="_blank" rel="noreferrer">
                {t(lang, "sidebar.explorer")} ↗
              </a>
            )}
          </div>
          <div className="sidebar-block">
            <div className="sidebar-label">{t(lang, "brand.sidebar")}</div>
            <div className="sidebar-meta">
              <ShieldCheck size={12} /> {lang === "ko" ? "Soroban 정책 금고" : "Soroban policy vault"}
            </div>
            <div className="sidebar-meta">
              <Wallet size={12} /> x402 exact · stellar:testnet
            </div>
          </div>
        </div>
      </aside>

      <div className="main-col">
        <header className="topbar">
          <div className="topbar-left">
            <select
              className="mobile-nav-select"
              aria-label={sectionsLabel}
              value={section}
              onChange={(ev) => onNavigate(ev.target.value as SectionId)}
            >
              {SECTIONS.map((item) => (
                <option key={item.id} value={item.id}>
                  {t(lang, item.labelKey)}
                </option>
              ))}
            </select>
            <span className="topbar-section">{t(lang, active.labelKey)}</span>
          </div>
          <div className="topbar-right">
            <span className={`rpc-chip${rpcOk ? "" : " degraded"}`} title={live?.error || live?.rpc_url || ""}>
              <StatusDot tone={live === null ? "muted" : rpcOk ? "ok" : "warn"} pulse={rpcOk} />
              <span>{rpcOk ? t(lang, "top.rpc.live") : live ? t(lang, "top.rpc.degraded") : t(lang, "common.loading")}</span>
              {ledger ? (
                <span className="rpc-ledger mono">
                  · {t(lang, "top.ledger")} {ledger.toLocaleString("en-US")}
                </span>
              ) : null}
            </span>
            <div className="lang-toggle" role="group" aria-label={lang === "ko" ? "언어" : "Language"}>
              <button type="button" aria-pressed={lang === "en"} className={lang === "en" ? "active" : ""} onClick={() => onLang("en")}>
                EN
              </button>
              <button type="button" aria-pressed={lang === "ko"} className={lang === "ko" ? "active" : ""} onClick={() => onLang("ko")}>
                한국어
              </button>
            </div>
          </div>
        </header>
        <main className="content" ref={content} tabIndex={-1} aria-label={t(lang, active.labelKey)}>{children}</main>
      </div>
    </div>
  );
}
