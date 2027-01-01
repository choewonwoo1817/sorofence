import { showRefund } from "./net-cost.mjs";
export { compareRefund } from "./net-cost.mjs";

// Compare two staffing assumptions for the same three signed orders.
export function compare(data, loss, prevented, seconds, hourly) {
  if (![loss, prevented, seconds, hourly].every(Number.isFinite) ||
      loss < 1e-7 || prevented < 0 || prevented > 100 || seconds < 0 || hourly < 0) {
    throw new RangeError("Check the scenario inputs");
  }
  const fees = data.three_normal_orders;
  const work = data.work_per_three_orders.optimized;
  const premium = (fees.optimized - fees.basic) / 1e7 / work.agent_payments;
  const reviewSeconds = seconds * work.owner_grants;
  const laborPerOrder = reviewSeconds * hourly / 3600 / work.agent_payments;
  const saved = loss * (prevented / 100);
  if (!(premium > 0) || ![premium, laborPerOrder, reviewSeconds].every(Number.isFinite)) {
    throw new RangeError("Cannot calculate this scenario");
  }
  if (saved === 0) return {premium, reviewSeconds, existing:null, manual:null};
  const existing = 100 * premium / saved;
  const manual = 100 * (premium + laborPerOrder) / saved;
  return {premium, reviewSeconds, existing, manual};
}

function percent(value) {
  if (value === null) return "Never";
  if (value > 100) return "Above 100%";
  return value < 0.0001 ? "Below 0.0001%" : value.toFixed(4) + "%";
}

async function load() {
  const el = id => document.getElementById(id);
  const inputs = ["loss", "prevented", "seconds", "hourly"].map(el);
  try {
    const response = await fetch("economics.json", {credentials:"omit", redirect:"error"});
    if (!response.ok) throw Error();
    const data = await response.json();
    showRefund(data);
    for (const arm of ["basic", "optimized"]) {
      const work = data.work_per_three_orders[arm];
      el(arm + "-grants").textContent = work.owner_grants;
      el(arm + "-payments").textContent = work.agent_payments;
      el(arm + "-time").textContent = (work.runner_ms / 1000).toFixed(2) + " s";
    }
    function calculate() {
      try {
        const result = compare(data, ...inputs.map(input => input.valueAsNumber));
        el("threshold").textContent = percent(result.existing);
        el("manual").textContent = percent(result.manual);
        el("workload").textContent = "+" + Number(result.reviewSeconds.toFixed(2)) + " s";
        let message = "The rate is the share of orders that would need to go wrong to cover the extra cost.";
        if (result.existing === null || result.existing > 100) message = "Neither workflow can cover its costs here.";
        else if (result.manual > 100) message = "Manual review cannot break even at these settings.";
        el("summary").textContent = "Each grant adds " + result.premium.toFixed(7) +
          " XLM in network fees on average. " + message;
      } catch {
        for (const id of ["threshold", "manual", "workload"]) el(id).textContent = "—";
        el("summary").textContent = "Enter a positive loss, prevention from 0% to 100% and nonnegative time and cost.";
      }
    }
    for (const input of inputs) input.oninput = calculate;
    calculate();
  } catch {
    el("net-status").textContent = "Refund comparison unavailable.";
    el("summary").textContent = "Trial data unavailable. Open the fee study below for the signed records.";
  }
}

if (typeof document !== "undefined") load();
