import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { endpoints, type McpInfoResponse, type McpToolDefinition } from "../api";
import type { Lang } from "../i18n";
import { interpolate, translate } from "../i18n";
import { Badge, Callout, CopyButton, JsonBlock, KeyValue, Panel, Segmented, Spinner } from "./primitives";

type ClientTab = "claude_desktop" | "cursor";

const setupCommand = "python -m orbitguard_mcp --print-config";

function argList(tool: McpToolDefinition, kind: "required" | "optional"): string[] {
  const properties = tool.inputSchema.properties ?? {};
  const required = new Set(tool.inputSchema.required ?? []);
  return Object.keys(properties).filter((name) => (kind === "required" ? required.has(name) : !required.has(name)));
}

export function McpView({ lang }: { lang: Lang }) {
  const t = (key: string, vars?: Record<string, string | number>) => interpolate(translate(lang, key), vars);
  const [info, setInfo] = useState<McpInfoResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [tab, setTab] = useState<ClientTab>("claude_desktop");
  const [expanded, setExpanded] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const data = await endpoints.mcpInfo();
        if (!cancelled) setInfo(data);
      } catch (err) {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [attempt]);

  const configText = info ? JSON.stringify(info.configs[tab], null, 2) : "";
  const file = tab === "claude_desktop" ? "claude_desktop_config.json" : "mcp.json";

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="kicker">{t("mcp.kicker")}</div>
          <h1 className="page-title">{t("mcp.title")}</h1>
          <p className="page-sub">{t("mcp.sub")}</p>
        </div>
      </div>

      <div className="mcp-safety">
        <strong>{t("mcp.safety.default")}</strong>
        <Badge tone="ok" mono>
          <ShieldCheck size={12} className="inline-icon" /> {t("mcp.safety.signs")}
        </Badge>
        <Badge tone="ok" mono>
          {t("mcp.safety.submits")}
        </Badge>
        <Badge tone="ok" mono>
          {t("mcp.safety.funds")}
        </Badge>
        <Badge tone="ok" mono>
          {t("mcp.safety.keys")}
        </Badge>
      </div>

      <div className="grid-2">
        <Panel title={t("mcp.server.title")}>
          {error ? (
            <Callout tone="err">
              {t("mcp.error")} — {error}
              <button className="btn sm" type="button" onClick={() => {
                setError(null);
                setAttempt((n) => n + 1);
              }}>{t("common.retry")}</button>
            </Callout>
          ) : !info ? <Spinner label={t("common.loading")} /> : (
            <div className="kv-list">
              <KeyValue label={t("mcp.server.name")}>
                <span className="mono">{info.server.name}</span>
              </KeyValue>
              <KeyValue label={t("mcp.server.transport")}>
                <span className="mono">{info.server.transport}</span>
              </KeyValue>
              <KeyValue label={t("mcp.server.protocol")}>{info.server.protocol}</KeyValue>
              <KeyValue label={t("mcp.server.entry")}>
                <span className="mono">{info.server.entry_point}</span>
              </KeyValue>
              <KeyValue label={t("mcp.server.command")}>
                <span className="mono">{info.server.command}</span>
              </KeyValue>
            </div>
          )}
        </Panel>

        <Panel
          title={t("mcp.config.title")}
          actions={
            <div className="panel-actions">
              <Segmented<ClientTab>
                ariaLabel={t("mcp.config.title")}
                value={tab}
                onChange={setTab}
                options={[
                  { value: "claude_desktop", label: t("mcp.config.claude") },
                  { value: "cursor", label: t("mcp.config.cursor") },
                ]}
              />
            </div>
          }
        >
          <div className="mcp-setup">
            <p>{t("mcp.config.local")}</p>
            <div className="mcp-command">
              <code className="mono">{setupCommand}</code>
              <CopyButton value={setupCommand} label={t("mcp.config.command")} lang={lang} />
            </div>
            <p>{t("mcp.config.merge", { file })}</p>
            {configText && (
              <details>
                <summary>{t("mcp.config.host")}</summary>
                <p className="note-line">{t("mcp.config.note")}</p>
                <JsonBlock value={configText} maxHeight={260} />
                <CopyButton value={configText} label={t("mcp.config.copy")} lang={lang} />
              </details>
            )}
          </div>
        </Panel>
      </div>

      {info && <Panel title={t("mcp.tools.title", { n: info.tools.length })}>
        <div className="mcp-tools">
          {info.tools.map((tool) => {
            const isOpen = expanded === tool.name;
            return (
              <div key={tool.name} className="mcp-tool">
                <div className="mcp-tool-head">
                  <button type="button" className="mcp-tool-name mono" onClick={() => setExpanded(isOpen ? null : tool.name)} aria-expanded={isOpen}>
                    {tool.name}
                  </button>
                  <div className="chip-row">
                    {argList(tool, "required").map((name) => (
                      <span key={name} className="chip mono">
                        {name}*
                      </span>
                    ))}
                    {argList(tool, "optional").map((name) => (
                      <span key={name} className="chip mono muted">
                        {name}
                      </span>
                    ))}
                  </div>
                </div>
                <p className="mcp-tool-desc">{tool.description}</p>
                {isOpen && (
                  <div className="mcp-tool-schema">
                    <div className="field-label">{t("mcp.tools.schema")}</div>
                    <JsonBlock value={tool.inputSchema} maxHeight={240} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </Panel>}
    </div>
  );
}
