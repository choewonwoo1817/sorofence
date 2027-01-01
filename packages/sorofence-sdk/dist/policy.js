import { integer, U64_MAX } from "./integer.js";

/** Parse signed XLM text into exact i128 stroops. Payment rules decide positivity. */
export function xlmToStroops(text) {
  if (typeof text !== "string") throw new TypeError("XLM amounts must be decimal strings");
  const value = text.trim();
  if (!/^-?[0-9]{1,32}(?:\.[0-9]{1,7})?$/.test(value)) {
    throw new TypeError("Expected a decimal with up to 32 whole digits and 7 fractional digits");
  }
  const [whole, fraction = ""] = value.split(".");
  return integer(whole + fraction.padEnd(7, "0"), "amount");
}

/** Return a plain decimal string suitable for display or for another exact conversion. */
export function stroopsToXlm(value) {
  const units = integer(value, "stroops");
  const digits = (units < 0n ? -units : units).toString().padStart(8, "0");
  const fraction = digits.slice(-7).replace(/0+$/, "");
  return (units < 0n ? "-" : "") + digits.slice(0, -7) + (fraction ? "." + fraction : "");
}

/** Exact base-policy preflight, with the same input fields as Python evaluate_rules. */
export function evaluatePolicy({ paused, policy, spent_day, spent_today, vault_balance, now, merchant, amount }) {
  if (typeof paused !== "boolean" || typeof merchant !== "string" || !merchant) {
    throw new TypeError("Expected a boolean paused flag and a merchant identifier");
  }
  const timestamp = integer(now, "now", 0n, U64_MAX);
  const day = Number(timestamp / 86400n);
  const priorDay = integer(spent_day, "spent_day", 0n, U64_MAX);
  const priorSpent = integer(spent_today, "spent_today", 0n);
  const balance = integer(vault_balance, "vault_balance", 0n);
  const requested = integer(amount, "amount");
  function decision(reason, spent = 0n, limit = 0n) {
    return {
      approved: reason === "None",
      reason,
      spent_today: spent.toString(),
      daily_remaining: (limit > spent ? limit - spent : 0n).toString(),
      day,
      error: reason === "InvalidAmount" ? reason : null,
    };
  }
  if (requested <= 0n) return decision("InvalidAmount");
  if (paused) return decision("VaultPaused");
  if (policy === null) return decision("AgentNotRegistered");
  if (typeof policy?.active !== "boolean" || !Array.isArray(policy.allowed_merchants) ||
      !policy.allowed_merchants.every((m) => typeof m === "string")) {
    throw new TypeError("Expected policy.active and policy.allowed_merchants or a null policy");
  }
  const perTx = integer(policy.per_tx_limit, "per_tx_limit", 0n);
  const daily = integer(policy.daily_limit, "daily_limit", 0n);
  const expiry = integer(policy.expires_at, "expires_at", 0n, U64_MAX);
  const spent = priorDay === BigInt(day) ? priorSpent : 0n;
  if (!policy.active) return decision("AgentRevoked", spent, daily);
  if (expiry !== 0n && timestamp > expiry) return decision("PolicyExpired", spent, daily);
  if (!policy.allowed_merchants.includes(merchant)) return decision("MerchantNotAllowed", spent, daily);
  if (requested > perTx) return decision("AmountExceedsPerTx", spent, daily);
  const projected = spent + requested;
  if (projected > daily) return decision("AmountExceedsDailyLimit", spent, daily);
  if (balance < requested) return decision("VaultInsufficient", spent, daily);
  return decision("None", projected, daily);
}
