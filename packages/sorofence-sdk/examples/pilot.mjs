// Synthetic purchases in UTC order. Each approved quote is assumed to settle.
import { evaluatePolicy, stroopsToXlm, xlmToStroops } from "@sorofence/sdk/policy";

const orders = [
  { now: 1797983996, price: "4", essential: false, manual: true },
  { now: 1797983997, price: "3", essential: false, manual: true },
  { now: 1797983998, price: "1", essential: true, manual: false },
  { now: 1797983999, price: "1", essential: true, manual: false },
];

function simulate(cap) {
  const policy = {
    active: true, allowed_merchants: ["data-api"], expires_at: 0,
    per_tx_limit: xlmToStroops("4"), daily_limit: xlmToStroops(cap),
  };
  if (policy.daily_limit < policy.per_tx_limit) {
    throw new RangeError("Daily cap must cover the 4 XLM per-payment limit");
  }
  const state = { spent_day: 0, spent_today: 0n, vault_balance: xlmToStroops("10") };
  let reviews = 0;
  let essentialHolds = 0;
  const receipts = orders.map(({ now, price, essential }) => {
    const amount = xlmToStroops(price);
    const receipt = evaluatePolicy({ ...state, policy, paused: false, now, amount, merchant: "data-api" });
    if (receipt.approved) {
      state.spent_day = receipt.day;
      state.spent_today = BigInt(receipt.spent_today);
      state.vault_balance -= amount;
    } else {
      reviews++;
      if (essential) essentialHolds++;
    }
    return receipt;
  });
  return {
    daily_xlm: stroopsToXlm(policy.daily_limit), reviews, essential_holds: essentialHolds,
    approved_xlm: stroopsToXlm(xlmToStroops("10") - state.vault_balance), receipts,
  };
}

const args = process.argv.slice(2);
const caps = args.filter((arg) => arg !== "--json");
try {
  const comparisons = (caps.length ? caps : ["6", "7", "9"]).map(simulate);
  const baseline = orders.filter((order) => order.manual).length;
  if (args.includes("--json")) {
    console.log(JSON.stringify({ source: "synthetic", baseline, comparisons }));
  } else {
    console.log("Synthetic API purchases | baseline reviews " + baseline + " | one review per hold");
    for (const run of comparisons) {
      console.log(run.daily_xlm + " XLM cap | reviews " + run.reviews +
        " | essential holds " + run.essential_holds + " | approved " + run.approved_xlm + " XLM");
    }
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
