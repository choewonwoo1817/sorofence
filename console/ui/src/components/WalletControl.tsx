import { useEffect, useMemo, useState } from "react";
import { ExternalLink as ExtIcon, Plug, ShieldAlert, Wallet } from "lucide-react";
import {
  endpoints,
  type CatalogResponse,
  type LiveStatus,
  type OwnerPrepareResponse,
  type OwnerSubmitResponse,
} from "../api";
import type { Lang } from "../i18n";
import { formatUnits, interpolate, pickLabel, shortId, translate } from "../i18n";
import { detectWallet, xlmToBaseUnits, type DetectedWallet, TESTNET_PASSPHRASE, walletOnTestnet, signOwnerTransaction } from "../wallet";
import { Badge, Callout, ExternalLink, JsonBlock, Mono, Panel } from "./primitives";

export function WalletControl({
  lang,
  live,
  catalog,
  onRefreshLive,
}: {
  lang: Lang;
  live: LiveStatus | null;
  catalog: CatalogResponse | null;
  onRefreshLive: () => void;
}) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);

  const [detected, setDetected] = useState<DetectedWallet | null>(null);
  const [address, setAddress] = useState<string | null>(null);
  const [networkOk, setNetworkOk] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [walletError, setWalletError] = useState<string | null>(null);

  const [agentId, setAgentId] = useState("");
  const [revokeId, setRevokeId] = useState("");
  const [perTx, setPerTx] = useState("");
  const [daily, setDaily] = useState("");
  const [expires, setExpires] = useState("0");
  const [active, setActive] = useState(true);
  const [merchantAddrs, setMerchantAddrs] = useState<string[]>([]);

  const [preparing, setPreparing] = useState(false);
  const [signing, setSigning] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [prepared, setPrepared] = useState<OwnerPrepareResponse | null>(null);
  const [submitted, setSubmitted] = useState<OwnerSubmitResponse | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const agents = live?.agents ?? [];
  const owner = live?.owner ?? null;

  const merchantOptions = useMemo(() => {
    const map = new Map<string, { id: string; address: string; label: string; label_ko: string }>();
    for (const a of live?.agents ?? []) {
      for (const m of a.merchant_labels ?? []) {
        if (m.address && !map.has(m.address)) {
          const label = pickLabel(lang, { label: m.label, label_ko: m.label_ko });
          map.set(m.address, { id: m.id, address: m.address, label, label_ko: label });
        }
      }
      for (const addr of a.policy?.allowed_merchants ?? []) {
        if (addr && !map.has(addr)) {
          map.set(addr, { id: shortId(addr, 6, 4), address: addr, label: shortId(addr, 6, 4), label_ko: shortId(addr, 6, 4) });
        }
      }
    }
    if (catalog?.resources && (!live?.contract_id || catalog.contract_id === live.contract_id)) {
      for (const r of catalog.resources) {
        if (!map.has(r.merchant_address) && r.merchant_address) {
          const label = pickLabel(lang, { label: r.title, label_ko: r.title_ko });
          map.set(r.merchant_address, { id: r.merchant_id, address: r.merchant_address, label, label_ko: label });
        }
      }
    }
    for (const addr of merchantAddrs) {
      if (addr && !map.has(addr)) {
        map.set(addr, { id: shortId(addr, 6, 4), address: addr, label: shortId(addr, 6, 4), label_ko: shortId(addr, 6, 4) });
      }
    }
    return Array.from(map.values());
  }, [live, catalog, lang, merchantAddrs]);

  const selectedAgent = agents.find((a) => a.id === agentId) ?? null;

  const revokeTarget = agents.find((a) => a.address === revokeId);

  useEffect(() => {
    if (!selectedAgent && agents.length) setAgentId(agents[0].id);
  }, [agents, selectedAgent]);

  useEffect(() => {
    setPerTx("");
    setDaily("");
    setExpires("0");
    setActive(true);
    setMerchantAddrs([]);
  }, [agentId, selectedAgent?.address, live?.contract_id]);

  useEffect(() => {
    setRevokeId("");
  }, [address, live?.contract_id]);

  const probe = async () => {
    setConnecting(true);
    setWalletError(null);
    try {
      const info = await detectWallet();
      setDetected(info);
      if (info.installed && info.api) {
        const access = await info.api.requestAccess();
        if (access.error) {
          setWalletError(access.error.message ?? t("wallet.connect.error"));
        } else if (access.address) {
          setAddress(access.address);
          setNetworkOk(await walletOnTestnet(info.api));
        } else {
          setWalletError(t("wallet.connect.error"));
        }
      }
    } catch (err) {
      setWalletError(String(err));
    } finally {
      setConnecting(false);
    }
  };

  const disconnect = async () => {
    try {
      if (detected?.api?.disconnect) await detected.api.disconnect();
    } catch {
      /* ignore */
    }
    setWalletError(null);
    setActionError(null);
    setAddress(null);
    setNetworkOk(false);
    setPrepared(null);
    setSubmitted(null);
  };

  const ownerKnown = Boolean(live?.ok && owner);
  const isOwner = Boolean(address && owner && address === owner && live?.ok);
  const busy = preparing || signing || submitting;
  const canPrepare = isOwner && networkOk && !busy;
  const canSign = canPrepare && detected?.api && prepared?.ok && !submitted &&
    /^[a-f0-9]{64}$/.test(prepared.hash) && prepared.owner === address && prepared.contract_id === live?.contract_id &&
    prepared.network_passphrase === TESTNET_PASSPHRASE;

  useEffect(() => {
    setPrepared(null);
    setSubmitted(null);
    setActionError(null);
  }, [address, agentId, revokeTarget?.address, perTx, daily, expires, merchantAddrs, active, live?.contract_id]);

  const fillPolicy = () => {
    const policy = selectedAgent?.policy;
    if (!policy) return;
    setPerTx(formatUnits(policy.per_tx_limit, 7, false));
    setDaily(formatUnits(policy.daily_limit, 7, false));
    setExpires(String(policy.expires_at ?? 0));
    setActive(Boolean(policy.active));
    setMerchantAddrs([...policy.allowed_merchants]);
  };

  const resetActionState = () => {
    setPrepared(null);
    setSubmitted(null);
    setActionError(null);
  };

  const prepare = async (action: string, params: Record<string, unknown>) => {
    resetActionState();
    if (!canPrepare || !address) {
      setActionError(t("wallet.action.requiresOwner"));
      return;
    }
    setPreparing(true);
    try {
      const res = await endpoints.ownerPrepare({ owner: address, action, params });
      setPrepared(res);
    } catch (err) {
      setActionError(String(err));
    } finally {
      setPreparing(false);
    }
  };

  const prepareRevoke = () => {
    if (!revokeTarget) {
      setActionError(t("wallet.action.missingFields"));
      return;
    }
    void prepare("revoke_agent", { agent: revokeTarget.address });
  };

  const preparePolicy = () => {
    if (!selectedAgent) {
      setActionError(t("wallet.action.missingFields"));
      return;
    }
    const perTxUnits = xlmToBaseUnits(perTx);
    const dailyUnits = xlmToBaseUnits(daily);
    const expiresNum = Number(expires);
    if (perTxUnits === null || dailyUnits === null || perTxUnits <= 0n || dailyUnits < perTxUnits || !/^\d+$/.test(expires) || !Number.isSafeInteger(expiresNum) || expiresNum < 0) {
      setActionError(t("wallet.action.missingFields"));
      return;
    }
    void prepare("update_policy", {
      agent: selectedAgent.address,
      policy: {
        active,
        per_tx_limit: perTxUnits.toString(),
        daily_limit: dailyUnits.toString(),
        allowed_merchants: merchantAddrs,
        expires_at: expiresNum,
      },
    });
  };

  const signAndSubmit = async () => {
    if (!canSign || !prepared || !detected?.api || !address) return;
    setSigning(true);
    setActionError(null);
    try {
      const signed = await signOwnerTransaction(detected.api, address, prepared.xdr);
      if (!signed) {
        setPrepared(null);
        setAddress(null);
        setNetworkOk(false);
        setWalletError(t("wallet.connect.changed"));
        return;
      }
      setSigning(false);
      setSubmitting(true);
      const result = await endpoints.ownerSubmit(signed, prepared.hash);
      setSubmitted(result);
      if (result.ok) onRefreshLive();
    } catch (err) {
      setActionError(String(err));
    } finally {
      setSigning(false);
      setSubmitting(false);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">Freighter · window.freighterApi</div>
          <h1 className="page-title">{t("wallet.title")}</h1>
          <p className="page-sub">{t("wallet.sub")}</p>
        </div>
      </div>

      <div className="grid-main">
        <div className="stack">
          <Panel
            title={t("wallet.connect.title")}
            sub={t("wallet.connect.sub")}
            actions={
              address ? (
                <button type="button" className="btn" onClick={disconnect} disabled={busy}>
                  {t("wallet.connect.disconnect")}
                </button>
              ) : (
                <button type="button" className="btn primary" onClick={probe} disabled={connecting}>
                  <Plug size={13} />
                  {connecting ? t("wallet.connect.connecting") : t("wallet.connect.button")}
                </button>
              )
            }
          >
            <div className="wallet-status">
              <div className="wallet-icon">
                <Wallet size={18} />
              </div>
              <div className="wallet-status-text">
                {address ? (
                  <>
                    <div className="wallet-line">
                      <span className="cell-main">{t("wallet.connect.connected")}</span>
                      <Badge tone={isOwner ? "ok" : "warn"} mono>
                        {!ownerKnown ? t("wallet.role.unknown") : isOwner ? t("wallet.role.owner") : t("wallet.role.notOwner")}
                      </Badge>
                      {networkOk && <Badge tone="neutral" mono>testnet</Badge>}
                    </div>
                    <div className="kv-list compact">
                      <div className="kv-row">
                        <span className="kv-k">{t("wallet.connect.address")}</span>
                        <span className="kv-v">
                          <Mono copy={address} copyLabel={t("common.copy")} lang={lang}>
                            {address}
                          </Mono>
                        </span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-k">{t("wallet.vaultOwner")}</span>
                        <span className="kv-v">
                          {owner ? (
                            <Mono copy={owner} copyLabel={t("common.copy")} lang={lang}>
                              {shortId(owner, 10, 6)}
                            </Mono>
                          ) : (
                            "—"
                          )}
                        </span>
                      </div>
                    </div>
                    <div className="muted small">via {detected?.source ?? "wallet"}</div>
                  </>
                ) : (
                  <>
                    <div className="wallet-line">
                      <span className="cell-main">
                        {detected === null ? t("wallet.connect.button") : detected.installed ? t("wallet.connect.installed") : t("wallet.connect.notInstalled")}
                      </span>
                      <Badge tone="neutral" mono>
                        {t("wallet.role.none")}
                      </Badge>
                    </div>
                    {detected && !detected.installed && <p className="small muted wallet-explain">{t("wallet.connect.notInstalledBody")}</p>}
                    {detected && !detected.installed && <div className="wallet-links">
                      <a className="link" href="https://www.freighter.app/" target="_blank" rel="noreferrer">
                        {t("wallet.connect.install")} <ExtIcon size={12} className="link-icon" />
                      </a>
                      {detected.error && <span className="muted small">· {detected.error}</span>}
                    </div>}
                  </>
                )}
              </div>
            </div>
            {walletError && <Callout tone="err">{walletError}</Callout>}
            {address && !networkOk && <Callout tone="warn">{t("wallet.connect.networkWarn")}</Callout>}
            {!isOwner && (
              <Callout tone="neutral">
                <strong>{t("wallet.readOnly")}.</strong> {t("wallet.readOnlyBody")}
              </Callout>
            )}
          </Panel>

          <Panel title={t("wallet.action.title")} sub={t("wallet.action.sub")}>
            {!isOwner && (
              <Callout tone="warn">
                <ShieldAlert size={13} className="inline-icon" /> {address && !ownerKnown ? t("wallet.role.unknown") : t("wallet.action.requiresOwner")}
              </Callout>
            )}
            {live === null && <div className="muted small">{t("common.loading")}</div>}
            <fieldset className="owner-grid" disabled={busy}>
              <div className="owner-card">
                <div className="owner-card-head">
                  <span className="mono small">{t("wallet.action.setPaused")}</span>
                  <Badge tone={!live?.ok ? "muted" : live.paused ? "err" : "ok"} mono>
                    {!live?.ok ? "—" : live.paused ? t("overview.pausedOn") : t("overview.pausedOff")}
                  </Badge>
                </div>
                <div className="owner-card-actions">
                  <button type="button" className="btn" disabled={!canPrepare} onClick={() => prepare("set_paused", { paused: true })}>
                    {t("wallet.action.pause")}
                  </button>
                  <button type="button" className="btn" disabled={!canPrepare} onClick={() => prepare("set_paused", { paused: false })}>
                    {t("wallet.action.unpause")}
                  </button>
                </div>
                <p className="panel-note">set_paused(bool) · require_auth(owner)</p>
              </div>

              <div className="owner-card">
                <div className="owner-card-head">
                  <span className="mono small">{t("wallet.action.revoke")}</span>
                </div>
                <label className="field">
                  <span className="field-label">{t("wallet.action.agent")}</span>
                  <select className="input" value={revokeTarget?.address ?? ""} onChange={(e) => setRevokeId(e.target.value)}>
                    <option value="">{t("wallet.action.chooseRevoke")}</option>
                    {agents.map((a) => (
                      <option key={a.id} value={a.address}>
                        {pickLabel(lang, a)} · {shortId(a.address, 8, 6)}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="owner-card-actions">
                  <button type="button" className="btn" disabled={!canPrepare || !revokeTarget} onClick={prepareRevoke}>
                    {t("wallet.action.revokeBtn")}
                  </button>
                </div>
                <p className="panel-note">revoke_agent(agent) · {lang === "ko" ? "감사를 위해 정책 기록 유지" : "keeps the policy record for audit"}</p>
              </div>

              <div className="owner-card owner-card-wide">
                <div className="owner-card-head">
                  <span className="mono small">{t("wallet.action.updatePolicy")}</span>
                  <button type="button" className="btn ghost sm" onClick={fillPolicy} disabled={!selectedAgent?.policy}>
                    {t("wallet.action.fillPolicy")}
                  </button>
                </div>
                <div className="policy-form">
                  <label className="field">
                    <span className="field-label">{t("wallet.action.agent")}</span>
                    <select className="input" value={agentId} onChange={(e) => setAgentId(e.target.value)}>
                      {agents.map((a) => (
                        <option key={a.id} value={a.id}>
                          {pickLabel(lang, a)}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="field">
                    <span className="field-label">{t("wallet.action.perTx")}</span>
                    <input className="input mono" value={perTx} onChange={(e) => setPerTx(e.target.value)} placeholder="5" inputMode="decimal" />
                  </label>
                  <label className="field">
                    <span className="field-label">{t("wallet.action.daily")}</span>
                    <input className="input mono" value={daily} onChange={(e) => setDaily(e.target.value)} placeholder="10" inputMode="decimal" />
                  </label>
                  <label className="field">
                    <span className="field-label">{t("wallet.action.expires")}</span>
                    <input className="input mono" value={expires} onChange={(e) => setExpires(e.target.value)} placeholder="0" inputMode="numeric" />
                  </label>
                </div>
                <div className="policy-merchants">
                  <div className="field-label">{t("wallet.action.merchants")}</div>
                  <div className="check-grid">
                    {merchantOptions.map((m) => {
                      const checked = merchantAddrs.includes(m.address);
                      return (
                        <label key={m.address} className="check-item">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) =>
                              setMerchantAddrs((prev) => (e.target.checked ? [...prev, m.address] : prev.filter((x) => x !== m.address)))
                            }
                          />
                          <span className="mono small">{m.id}</span>
                          <span className="muted small">{m.label}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
                <label className="check-item">
                  <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
                  <span className="small">{t("wallet.action.active")}</span>
                </label>
                <div className="owner-card-actions">
                  <button type="button" className="btn" disabled={!canPrepare || !selectedAgent} onClick={preparePolicy}>
                    {preparing ? t("wallet.action.preparing") : t("wallet.action.prepare")}
                  </button>
                </div>
                <p className="panel-note">{t("wallet.action.policyNote")}</p>
              </div>
            </fieldset>
          </Panel>
        </div>

        <div className="stack">
          <Panel title={t("wallet.binding.title")}>
            <div className="kv-list compact">
              <div className="kv-row">
                <span className="kv-k">{t("wallet.binding.contract")}</span>
                <span className="kv-v">
                  {live?.contract_id ? (
                    <Mono copy={live.contract_id} copyLabel={t("common.copy")} lang={lang}>
                      {shortId(live.contract_id, 10, 6)}
                    </Mono>
                  ) : (
                    "—"
                  )}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-k">{t("wallet.binding.owner")}</span>
                <span className="kv-v">
                  {owner ? (
                    <Mono copy={owner} copyLabel={t("common.copy")} lang={lang}>
                      {shortId(owner, 10, 6)}
                    </Mono>
                  ) : (
                    "—"
                  )}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-k">{t("wallet.binding.state")}</span>
                <span className="kv-v">
                  <Badge tone={!live?.ok ? "muted" : live.paused ? "err" : "ok"} mono>
                    {!live?.ok ? "—" : live.paused ? t("overview.pausedOn") : t("overview.pausedOff")}
                  </Badge>
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-k">{t("wallet.binding.network")}</span>
                <span className="kv-v mono small">Test SDF Network ; September 2015</span>
              </div>
              <div className="kv-row">
                <span className="kv-k">{t("wallet.binding.source")}</span>
                <span className="kv-v mono small">{detected?.source ?? "—"}</span>
              </div>
            </div>
            <p className="panel-note">
              set_paused · revoke_agent · update_policy — all require_auth(owner) on-chain.
            </p>
          </Panel>

          <Panel title={t("wallet.action.result")}>
            {actionError && <Callout tone="err">{actionError}</Callout>}
            {!prepared && !submitted && <div className="muted small">{t("wallet.action.sub")}</div>}
            {prepared && (
              <>
                <div className="kv-list compact">
                  <div className="kv-row">
                    <span className="kv-k">{lang === "ko" ? "작업" : "action"}</span>
                    <span className="kv-v mono small">{prepared.method}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">{t("wallet.connect.network")}</span>
                    <span className="kv-v mono small">{prepared.network_passphrase}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">{lang === "ko" ? "컨트랙트" : "contract"}</span>
                    <span className="kv-v mono small">{shortId(prepared.contract_id, 10, 6)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">{lang === "ko" ? "소유자" : "owner"}</span>
                    <span className="kv-v mono small">{shortId(prepared.owner, 10, 6)}</span>
                  </div>
                </div>
                <div className="subhead">{t("wallet.action.prepared")}</div>
                <JsonBlock value={prepared.summary} maxHeight={140} />
                <div className="subhead">{t("wallet.action.xdr")}</div>
                <JsonBlock value={prepared.xdr} maxHeight={120} />
                <div className="owner-card-actions">
                  <button type="button" className="btn primary" onClick={signAndSubmit} disabled={!canSign}>
                    {signing ? t("wallet.action.signing") : submitting ? t("wallet.action.submitting") : t("wallet.action.signed")}
                  </button>
                </div>
              </>
            )}
            {submitted && (
              <>
                <div className="subhead">{t("wallet.action.result")}</div>
                {submitted.status === "UNCONFIRMED" && (
                  <Callout tone="warn">{t("wallet.action.unconfirmed")}</Callout>
                )}
                <div className="kv-list compact">
                  <div className="kv-row">
                    <span className="kv-k">{lang === "ko" ? "상태" : "status"}</span>
                    <span className="kv-v">
                      <Badge tone={submitted.ok ? "ok" : submitted.status === "UNCONFIRMED" ? "warn" : "err"} mono>
                        {submitted.status}
                      </Badge>
                    </span>
                  </div>
                  {submitted.ledger != null && (
                    <div className="kv-row">
                      <span className="kv-k">{t("wallet.action.ledger")}</span>
                      <span className="kv-v mono small">{submitted.ledger}</span>
                    </div>
                  )}
                  {submitted.hash && (
                    <div className="kv-row">
                      <span className="kv-k">{lang === "ko" ? "거래" : "tx"}</span>
                      <span className="kv-v">
                        {submitted.explorer_url ? (
                          <ExternalLink href={submitted.explorer_url}>
                            <span className="mono small">{shortId(submitted.hash, 10, 6)}</span>
                          </ExternalLink>
                        ) : (
                          <span className="mono small">{submitted.hash}</span>
                        )}
                      </span>
                    </div>
                  )}
                  {submitted.error && (
                    <div className="kv-row">
                      <span className="kv-k">{lang === "ko" ? "오류" : "error"}</span>
                      <span className="kv-v small">{submitted.error}</span>
                    </div>
                  )}
                </div>
              </>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}
