import { useEffect, useRef, useState, type ReactNode } from "react";
import { translate, type Lang } from "../i18n";
import { Check, Copy, ExternalLink as ExternalLinkIcon } from "lucide-react";

export type BadgeTone = "neutral" | "ok" | "err" | "warn" | "info" | "muted";

export function Badge({
  tone = "neutral",
  children,
  mono = false,
  title,
}: {
  tone?: BadgeTone;
  children: ReactNode;
  mono?: boolean;
  title?: string;
}) {
  return (
    <span className={`badge tone-${tone}${mono ? " mono" : ""}`} title={title}>
      {children}
    </span>
  );
}

export function StatusDot({ tone = "muted", pulse = false }: { tone?: "ok" | "warn" | "err" | "muted"; pulse?: boolean }) {
  return <span className={`dot tone-${tone}${pulse ? " pulse" : ""}`} aria-hidden="true" />;
}

export function Panel({
  title,
  kicker,
  sub,
  actions,
  children,
  className = "",
  footer,
}: {
  title?: ReactNode;
  kicker?: ReactNode;
  sub?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  footer?: ReactNode;
}) {
  return (
    <section className={`panel ${className}`.trim()}>
      {(title || actions) && (
        <header className="panel-head">
          <div className="panel-head-text">
            {kicker && <div className="kicker">{kicker}</div>}
            {title && <h2 className="panel-title">{title}</h2>}
            {sub && <p className="panel-sub">{sub}</p>}
          </div>
          {actions && <div className="panel-actions">{actions}</div>}
        </header>
      )}
      <div className="panel-body">{children}</div>
      {footer && <footer className="panel-foot">{footer}</footer>}
    </section>
  );
}

export function CopyButton({ value, label, lang }: { value: string; label: string; lang: Lang }) {
  const [status, setStatus] = useState<"idle" | "busy" | "copied">("idle");
  const dialog = useRef<HTMLDialogElement>(null);
  const field = useRef<HTMLTextAreaElement>(null);
  const attempt = useRef(0);

  useEffect(() => {
    setStatus("idle");
    dialog.current?.close();
    return () => { attempt.current++; };
  }, [value]);

  useEffect(() => {
    if (status !== "copied") return;
    const timer = window.setTimeout(() => setStatus("idle"), 1400);
    return () => window.clearTimeout(timer);
  }, [status]);

  const onCopy = async () => {
    const id = ++attempt.current;
    setStatus("busy");
    try {
      await navigator.clipboard.writeText(value);
      if (id === attempt.current) setStatus("copied");
    } catch {
      if (id !== attempt.current) return;
      setStatus("idle");
      dialog.current?.showModal();
      field.current?.focus();
      field.current?.select();
    }
  };
  const title = status === "copied" ? translate(lang, "common.copied") : label;
  return (
    <>
      <button type="button" className="icon-btn" onClick={onCopy} disabled={status === "busy"} title={title} aria-label={title}>
        {status === "copied" ? <Check size={13} /> : <Copy size={13} />}
      </button>
      <dialog className="copy-dialog" ref={dialog} aria-label={label}>
        <p>{translate(lang, "common.manualCopy")}</p>
        <textarea ref={field} className="mono" readOnly value={value} aria-label={label} rows={value.includes("\n") ? 9 : 3} />
        <button type="button" className="btn" onClick={() => dialog.current?.close()}>{translate(lang, "common.close")}</button>
      </dialog>
    </>
  );
}

export function Mono({
  children,
  copy,
  copyLabel,
  lang,
  className = "",
  title,
}: {
  children: ReactNode;
  copy: string;
  copyLabel: string;
  lang: Lang;
  className?: string;
  title?: string;
}) {
  return (
    <span className={`mono-inline ${className}`.trim()} title={title}>
      <span className="mono-text">{children}</span>
      <CopyButton value={copy} label={copyLabel} lang={lang} />
    </span>
  );
}

export function ExternalLink({ href, children, className = "link" }: { href: string; children: ReactNode; className?: string }) {
  try {
    const url = new URL(href);
    if (url.protocol !== "https:" || url.username || url.password) return <span>{children}</span>;
  } catch { return <span>{children}</span>; }
  return (
    <a className={className} href={href} target="_blank" rel="noreferrer">
      {children}
      <ExternalLinkIcon size={12} className="link-icon" />
    </a>
  );
}

export function JsonBlock({ value, maxHeight = 280 }: { value: unknown; maxHeight?: number }) {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return (
    <pre className="codeblock" style={{ maxHeight }}>
      {text}
    </pre>
  );
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
}: {
  options: Array<{ value: T; label: string }>;
  value: T;
  onChange: (value: T) => void;
  ariaLabel?: string;
}) {
  return (
    <div className="seg" role="tablist" aria-label={ariaLabel}>
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          role="tab"
          aria-selected={opt.value === value}
          className={`seg-btn${opt.value === value ? " active" : ""}`}
          onClick={() => onChange(opt.value)}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <span className="spinner-row">
      <span className="spinner" aria-hidden="true" />
      {label && <span className="muted">{label}</span>}
    </span>
  );
}

export function Callout({ tone = "neutral", children }: { tone?: "neutral" | "ok" | "warn" | "err"; children: ReactNode }) {
  return <div className={`callout callout-${tone}`}>{children}</div>;
}

export function KeyValue({ label, children, title }: { label: ReactNode; children: ReactNode; title?: string }) {
  return (
    <div className="kv-row" title={title}>
      <span className="kv-k">{label}</span>
      <span className="kv-v">{children}</span>
    </div>
  );
}
