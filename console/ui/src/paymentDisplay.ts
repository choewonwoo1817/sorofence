import type { ScenarioResult, BudgetProofResponse } from "./api";

// The merchant reports the policy decision as an "outcome" row. A false
// decision means a refused payment, independently of the evidence checks.
export function paymentDisplay(result: ScenarioResult | null) {
  const checks = result?.checks.filter((check) => check.id !== "outcome") ?? [];
  const decisions = result?.checks.filter((check) => check.id === "outcome") ?? [];
  const receipt = result?.receipt;
  const step = result?.steps.find((s) => s.id === "settle");
  const approved = receipt?.approved;
  const status = approved ? 200 : 403;
  const outcome = approved ? "settled" : "policy_denied";
  const confirmed = result && typeof approved === "boolean" &&
    step?.ok === true && step.http_status === status &&
    result.http_status === status && result.outcome === outcome &&
    result.tx?.hash && /^[a-f0-9]{64}$/.test(result.tx.hash) && receipt?.transaction === result.tx.hash &&
    Number.isSafeInteger(result.tx.ledger) && Number(result.tx.ledger) > 0 && receipt.ledger === result.tx.ledger &&
    checks.length > 0 && checks.every((check) => check.ok === true) &&
    decisions.length === 1 && decisions[0].ok === approved;
  return { checks, outcome: confirmed ? outcome : "unconfirmed" };
}

// The local budget endpoint skips proof generation when the request exceeds the limit.
export function matchesBudgetRequest(
  result: BudgetProofResponse, limit: number, spent: number, request: number,
): boolean {
  const total = spent + request;
  return result.bit_width === 16 && result.plaintext_budget_onchain_bytes === 0 &&
    result.new_spent_units === total && result.remaining_units === limit - total &&
    typeof result.approved === "boolean" && result.ok === (total <= limit) &&
    (!result.approved || result.ok) && typeof result.limit_commitment_hex === "string" &&
    /^[a-f0-9]{128}$/i.test(result.limit_commitment_hex);
}
