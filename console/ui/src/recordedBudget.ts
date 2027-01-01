import type { AuditReceiptsResponse } from "./api";
import { evaluatePolicy, xlmToStroops } from "../../../packages/sorofence-sdk/dist/policy.js";

const XLM = 10_000_000n;

// Replay the bundled single-day example only. Refuse partial pages or mixed vaults.
export function replayPurchases(data: AuditReceiptsResponse) {
  if (!data.available || data.source !== "x402-session" || !data.contract_id ||
      data.offset !== 0 || data.matched !== data.receipts.length || data.counts.total !== data.matched) throw Error("Incomplete session");
  const rows = data.receipts.filter(r => r.agent_id === "agent-research" && r.outcome === "settled")
    .sort((a, b) => Number(a.created_at) - Number(b.created_at));
  if (rows.length !== 4 || new Set(rows.map(r => r.tx_hash)).size !== rows.length)
    throw Error("Expected four distinct settlements");

  let total = 0n;
  const purchases = rows.map(r => {
    const time = r.created_at;
    const amount = xlmToStroops(r.amount_xlm);
    if (r.verified !== true || !r.resource_id || !r.tx_hash || r.contract_id !== data.contract_id ||
        time == null || !Number.isSafeInteger(time) || time < 0 ||
        amount <= 0n || String(amount) !== r.amount) throw Error("Invalid settlement");
    total += amount;
    return { time, amount, resource: r.resource_id, hash: r.tx_hash };
  });
  const day = Math.floor(purchases[0].time / 86400);
  if (purchases.some(p => Math.floor(p.time / 86400) !== day)) throw Error("Expected one UTC day");

  return [8n, 10n].map(cap => {
    let spent = 0n;
    const results = purchases.map(p => {
      const decision = evaluatePolicy({
        paused: false, policy: { active: true, per_tx_limit: 5n * XLM, daily_limit: cap * XLM,
          allowed_merchants: ["eligible"], expires_at: 0 },
        spent_day: day, spent_today: spent, vault_balance: total - spent,
        merchant: "eligible", amount: p.amount, now: p.time,
      });
      spent = BigInt(decision.spent_today);
      return { ...p, decision };
    });
    return { cap, results, remaining: cap * XLM - spent };
  });
}
