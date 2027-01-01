import { useEffect, useState } from "react";
import { RotateCcw } from "lucide-react";
import { evaluatePolicy, xlmToStroops } from "../../../../packages/sorofence-sdk/dist/policy.js";
import { formatUnits, formatXlm, translate, type Lang } from "../i18n";
import { Badge, Panel } from "./primitives";

import { endpoints } from "../api";
import { replayPurchases } from "../recordedBudget";

const XLM = 10_000_000n;
const spent = 85_000_000n;
const perTx = 5n * XLM;
const initialAmount = "1.5000001";

function parsePayment(value: string) {
  if (value.split(".", 1)[0].length > 18) return null;
  try {
    const units = xlmToStroops(value);
    return units > 0n ? units : null;
  } catch {
    return null;
  }
}

function RecordedPurchases({ ko, close }: { ko: boolean; close: () => void }) {
  const [quotes, setQuotes] = useState<ReturnType<typeof replayPurchases> | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let active = true;
    endpoints.auditReceipts().then(replayPurchases)
      .then(result => { if (active) setQuotes(result); })
      .catch(() => { if (active) setQuotes([]); });
    return () => { active = false; };
  }, [attempt]);

  return (
    <Panel className="budget-example"
      kicker="TESTNET · agent-research · x402"
      title={ko ? "구매 기록으로 일일 한도 비교" : "Daily limits on recorded purchases"}
      sub={ko
        ? "검증된 결제만 시간순으로 다시 계산합니다. 건당 한도 5 XLM, 시작 지출 0, 충분한 잔액과 허용된 가맹점을 가정합니다. 실제 송금은 없습니다."
        : "Local replay of verified settlements only. Assumes a 5 XLM per-payment limit, zero opening spend, sufficient funds and eligible merchants. No funds move."}
      actions={<button type="button" className="btn" onClick={close}>{ko ? "자정 예시" : "Midnight example"}</button>}>
      <div className="budget-quotes" aria-live="polite">
        {!quotes ? <p>{ko ? "기록 읽는 중…" : "Loading receipts…"}</p>
          : !quotes.length ? (
            <p>
              {ko ? "구매 기록을 확인할 수 없습니다." : "The recorded session is unavailable."}{" "}
              <button type="button" className="btn sm" onClick={() => {
                setQuotes(null);
                setAttempt(n => n + 1);
              }}>{ko ? "다시 시도" : "Retry"}</button>
            </p>
          )
          : quotes.map(({ cap, results, remaining }) => (
            <div key={String(cap)} className="budget-quote result-box">
              <strong>{String(cap)} XLM · {results.filter(r => r.decision.approved).length}/{results.length} {ko ? "승인" : "approved"}</strong>
              {results.map(r => (
                <div className="result-head small" key={r.hash}>
                  <span>{r.resource} · {formatXlm(r.amount)}</span>
                  <Badge tone={r.decision.approved ? "ok" : "err"}>
                    {r.decision.approved ? (ko ? "승인" : "Approved") : translate(ko ? "ko" : "en", "reason." + r.decision.reason)}
                  </Badge>
                </div>
              ))}
              <span className="muted small">{ko ? "남은 한도" : "Remaining"} · {formatXlm(remaining)}</span>
            </div>
          ))}
      </div>
    </Panel>
  );
}

export function BudgetComparison({ lang }: { lang: Lang }) {
  const ko = lang === "ko";
  const [input, setInput] = useState(initialAmount);
  const [limit, setLimit] = useState(10);
  const [recorded, setRecorded] = useState(false);
  if (recorded) return <RecordedPurchases ko={ko} close={() => setRecorded(false)} />;
  const daily = BigInt(limit * 10_000_000);
  const amount = parsePayment(input.trim());
  const available = daily - spent;
  const maximum = available < perTx ? available : perTx;
  const width = (n: bigint) => Number(n * 10000n / daily) / 100 + "%";

  return (
    <Panel
      className="budget-example"
      kicker={ko ? "로컬 시뮬레이션 · SDK" : "LOCAL SIMULATION · SDK"}
      title={ko ? "같은 결제, 자정 전과 후" : "The same payment across midnight"}
      sub={ko
        ? "오늘 8.5 XLM을 썼고 건당 한도는 5 XLM입니다. 두 시점의 결제를 각각 계산합니다. 송금이나 정책 변경은 없습니다."
        : "8.5 XLM spent today · 5 XLM per payment. Each quote is independent. No funds move or policies change."}
      actions={<div className="budget-presets">
        <button type="button" className="btn" onClick={() => setRecorded(true)}>
          {ko ? "구매 기록으로 비교" : "Compare recorded purchases"}
        </button>
        <button type="button" className="btn" onClick={() => { setInput(initialAmount); setLimit(10); }}>
          <RotateCcw size={13} />{ko ? "예시 초기화" : "Reset example"}
        </button>
      </div>}
    >
      <div className="budget-layout">
        <div className="budget-inputs">
          <label className="field">
            <span className="field-label">{ko ? "결제 금액 (XLM)" : "Payment (XLM)"}</span>
            <input className="input mono" inputMode="decimal" value={input}
              onChange={(event) => setInput(event.target.value)} aria-invalid={!amount} />
          </label>
          <div className="budget-presets">
            <button type="button" className="btn sm" onClick={() => setInput(formatUnits(maximum))}>
              {ko ? "오늘 최대" : "Max today"} · {formatUnits(maximum)}
            </button>
            <button type="button" className="btn sm" onClick={() => setInput(formatUnits(maximum + 1n))}>
              {ko ? "최대 + 1스트룹" : "Max + 1 stroop"}
            </button>
          </div>
          <label className="field">
            <span className="field-label">{ko ? "일일 한도" : "Daily limit"} · {limit} XLM</span>
            <input type="range" min="9" max="15" step="0.5" value={limit}
              onChange={(event) => setLimit(Number(event.target.value))} />
          </label>
        </div>
        <div className="budget-quotes" aria-live="polite" aria-atomic="true">
          {!amount ? <p className="muted">{ko ? "정수부 18자리, 소수부 7자리 이내의 양수를 입력하세요." : "Enter a positive amount with up to 18 whole digits and 7 decimal places."}</p>
            : [false, true].map((nextDay) => {
              const decision = evaluatePolicy({
                paused: false,
                policy: { active: true, per_tx_limit: perTx, daily_limit: daily, allowed_merchants: ["data"], expires_at: 0 },
                spent_day: 20800, spent_today: spent, vault_balance: 50n * XLM, merchant: "data", amount,
                now: 20801 * 86400 - (nextDay ? 0 : 1),
              });
              const used = nextDay ? 0n : spent;
              return (
                <div className={"budget-quote result-box " + (decision.approved ? "ok" : "err")} key={String(nextDay)}>
                  <div className="result-head">
                    <span className="mono small">{nextDay ? "00:00:00" : "23:59:59"} UTC</span>
                    <Badge tone={decision.approved ? "ok" : "err"}>{translate(lang, "reason." + decision.reason)}</Badge>
                  </div>
                  <div className="budget-bar" aria-hidden="true">
                    <span style={{ width: width(used) }} />
                    {decision.approved && <span style={{ width: width(amount) }} />}
                  </div>
                  <span className="muted small">{ko ? "결제 후 남는 한도" : "Remaining after decision"}</span>
                  <strong className="mono">{formatXlm(decision.daily_remaining)}</strong>
                  <span className="muted small">{ko ? "누적 지출" : "Spent"} · {formatXlm(decision.spent_today)}</span>
                </div>
              );
            })}
        </div>
      </div>
    </Panel>
  );
}
