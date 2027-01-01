import { Component, useEffect, useState, type ReactNode } from "react";
import { endpoints, setApiToken } from "../api";
import type { Lang } from "../i18n";

export class ScreenBoundary extends Component<{ children: ReactNode; lang: Lang }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return <div role="alert" className="callout">
      <p>{this.props.lang === "ko" ? "화면을 표시하지 못했습니다. 다른 메뉴를 열거나 다시 시도하세요." : "This view could not be displayed. Open another section or retry."}</p>
      <button className="btn" type="button" onClick={() => this.setState({ failed: false })}>{this.props.lang === "ko" ? "다시 시도" : "Retry"}</button>
    </div>;
  }
}

export function ApiTokenControl({ lang }: { lang: Lang }) {
  const [value, setValue] = useState("");
  const [configured, setConfigured] = useState(false);
  const [required, setRequired] = useState(false);
  const [invalid, setInvalid] = useState(false);
  useEffect(() => {
    let active = true;
    const show = () => { setRequired(true); setConfigured(false); };
    window.addEventListener("api-auth-required", show);
    void endpoints.health().then(h => { if (active && h.auth_required) setRequired(true); }).catch(() => {});
    return () => { active = false; window.removeEventListener("api-auth-required", show); };
  }, []);
  if (!required) return null;
  return <details className="callout">
    <summary>{lang === "ko" ? "API 인증" : "API authentication"}{configured ? " ✓" : ""}</summary>
    <p>{lang === "ko" ? "서버에 API 토큰을 설정한 경우 입력하세요. 현재 탭의 메모리에만 보관되며 새로고침하면 지워집니다." : "Enter the token if your server requires one. It stays in this tab's memory and is cleared on refresh."}</p>
    <form onSubmit={(event) => { event.preventDefault(); if (!setApiToken(value)) { setInvalid(true); return; } setInvalid(false); setConfigured(Boolean(value.trim())); setValue(""); }}>
      <label>{lang === "ko" ? "API 토큰" : "API token"} <input className="input" type="password" aria-invalid={invalid} autoComplete="off" value={value} onChange={(event) => setValue(event.target.value)} /></label>
      <button className="btn" type="submit">{lang === "ko" ? "적용" : "Apply"}</button>
      <button className="btn" type="button" onClick={() => { setApiToken(""); setInvalid(false); setValue(""); setConfigured(false); }}>{lang === "ko" ? "삭제" : "Clear"}</button>
      {invalid && <span role="alert">{lang === "ko" ? "인쇄 가능한 ASCII 문자만 입력하세요." : "Use printable ASCII characters only."}</span>}
    </form>
  </details>;
}
