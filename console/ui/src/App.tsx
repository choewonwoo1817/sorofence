import { readLanguage, saveLanguage } from "./preferences";
import { useCallback, useEffect, useRef, useState } from "react";
import { endpoints, mergeLiveStatus, type CatalogResponse, type LiveStatus, type StateResponse } from "./api";
import type { Lang } from "./i18n";
import { Shell, SECTIONS, type SectionId } from "./components/Shell";
import { Overview } from "./components/Overview";
import { AttackArenaView } from "./components/AttackArenaView";
import { X402Lab } from "./components/X402Lab";
import { DecisionTable } from "./components/DecisionTable";
import { CapabilityView } from "./components/CapabilityView";
import { GuardLintView } from "./components/GuardLintView";
import { WalletControl } from "./components/WalletControl";
import { RedteamView } from "./components/RedteamView";
import { EscalationsView } from "./components/EscalationsView";
import { McpView } from "./components/McpView";
import { ScreenBoundary, ApiTokenControl } from "./components/ScreenBoundary";

function sectionFromHash(): SectionId {
  const raw = window.location.hash.replace(/^#\/?/, "");
  return (SECTIONS.some((s) => s.id === raw) ? raw : "overview") as SectionId;
}

export function App() {
  const [lang, setLangState] = useState<Lang>(readLanguage);
  const [section, setSection] = useState<SectionId>(() => sectionFromHash());
  const [state, setState] = useState<StateResponse | null>(null);
  const [live, setLive] = useState<LiveStatus | null>(null);
  const [stateError, setStateError] = useState(false);
  const stateSequence = useRef(0);
  const [catalogError, setCatalogError] = useState(false);
  const catalogSequence = useRef(0);
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null);
  const [bootLoading, setBootLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);

  const setLang = (next: Lang) => {
    setLangState(next);
    saveLanguage(next);
  };

  const navigate = useCallback((next: SectionId) => {
    setSection(next);
    window.location.hash = `#/${next}`;
  }, []);

  const loadState = useCallback(async () => {
    const id = ++stateSequence.current;
    try {
      const next = await endpoints.state();
      if (id !== stateSequence.current) return;
      setState(next);
      setStateError(false);
    } catch {
      if (id !== stateSequence.current) return;
      setState(null);
      setStateError(true);
    }
  }, []);

  const liveRequest = useRef(0);
  const livePending = useRef(false);
  const loadLive = useCallback(async (force = false) => {
    if (!force && livePending.current) return;
    livePending.current = true;
    const id = ++liveRequest.current;
    try {
      const next = await endpoints.liveStatus(force);
      if (id === liveRequest.current) setLive((previous) => mergeLiveStatus(previous, next));
    } catch (err) {
      if (id === liveRequest.current) {
        setLive((previous) => ({
          ...previous,
          ok: false,
          contract_id: previous?.contract_id ?? "",
          source: "unavailable",
          error: String(err),
        }));
      }
    } finally {
      if (id === liveRequest.current) livePending.current = false;
    }
  }, []);

  const loadCatalog = useCallback(async () => {
    const sequence = ++catalogSequence.current;
    try {
      const next = await endpoints.catalog();
      if (catalogSequence.current !== sequence) return;
      setCatalog(next);
      setCatalogError(false);
    } catch {
      if (catalogSequence.current !== sequence) return;
      setCatalog(null);
      setCatalogError(true);
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  useEffect(() => {
    let cancelled = false;
    void loadState();
    void loadCatalog();
    void loadLive().finally(() => {
      if (!cancelled) setBootLoading(false);
    });
    return () => {
      cancelled = true;
      liveRequest.current++;
      livePending.current = false;
      stateSequence.current++;
      catalogSequence.current++;
    };
  }, [loadLive, loadCatalog, loadState]);

  useEffect(() => {
    const onHash = () => setSection(sectionFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    // Retry only read-only data. Never repeat a user action on reconnect.
    const poll = () => {
      void loadLive(false);
      if (stateError) void loadState();
      if (catalogError) void loadCatalog();
    };
    const reconnect = () => {
      void loadLive(true);
      void loadState();
      void loadCatalog();
    };
    window.addEventListener("online", reconnect);
    const timer = window.setInterval(poll, 30000);
    return () => {
      window.removeEventListener("online", reconnect);
      window.clearInterval(timer);
    };
  }, [loadLive, loadState, loadCatalog, stateError, catalogError]);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try {
      await Promise.allSettled([loadState(), loadLive(true), loadCatalog()]);
      setRefreshKey((k) => k + 1);
    } finally {
      setRefreshing(false);
    }
  }, [loadCatalog, loadLive, loadState]);

  const refreshLiveOnly = useCallback(async () => {
    await loadLive(true);
    setRefreshKey((k) => k + 1);
  }, [loadLive]);

  return (
    <Shell section={section} onNavigate={navigate} lang={lang} onLang={setLang} live={live} state={state}>
      <ApiTokenControl lang={lang} />
      <ScreenBoundary key={section} lang={lang}>
      {section === "overview" && (
        <Overview
          lang={lang}
          live={live}
          state={state}
          stateError={stateError}
          catalog={catalog}
          loading={bootLoading}
          refreshing={refreshing}
          onRefresh={refreshAll}
          onNavigate={navigate}
        />
      )}
      {section === "arena" && <AttackArenaView lang={lang} />}
      {section === "x402" && <X402Lab catalogError={catalogError} lang={lang} catalog={catalog} onCatalogChange={loadCatalog} />}
      {section === "decisions" && <DecisionTable lang={lang} state={state} refreshKey={refreshKey} />}
      {section === "capabilities" && <CapabilityView lang={lang} />}
      {section === "guardlint" && <GuardLintView lang={lang} />}
      {section === "wallet" && <WalletControl lang={lang} live={live} catalog={catalog} onRefreshLive={refreshLiveOnly} />}
      {section === "redteam" && <RedteamView lang={lang} />}
      {section === "escalations" && <EscalationsView lang={lang} live={live} />}
      {section === "mcp" && <McpView lang={lang} />}
      </ScreenBoundary>
    </Shell>
  );
}
