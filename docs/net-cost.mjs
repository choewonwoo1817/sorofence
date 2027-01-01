// Apply a hypothetical refund only to the wrong item in the payment-ID trial.
export function compareRefund(data, percent) {
  const {identifier, optimized} = data.three_requests;
  for (const {seller, fees, total} of [identifier, optimized]) {
    if (![seller, fees, total].every(n => Number.isSafeInteger(n) && n >= 0) || seller + fees !== total) {
      throw new RangeError("Invalid settlement totals");
    }
  }
  const wrong = identifier.seller - optimized.seller;
  if (data.unit !== "stroops" || wrong !== optimized.seller || wrong <= 0 ||
      !Number.isInteger(percent) || percent < 0 || percent > 100 || !Number.isSafeInteger(wrong * 100)) {
    throw new RangeError("Check the trial and refund rate");
  }
  return identifier.total - Math.floor(wrong * percent / 100) - optimized.total;
}

// Each follow-up amount already includes the initial recovery.
export function vendorTotals(vendors) {
  if (!Array.isArray(vendors) || vendors.length !== 5) throw new Error("Expected five vendor cases");
  let excess = 0, first = 0, later = 0;
  for (const {excess_cents: total, first_recovered_cents: a, later_recovered_cents: b} of vendors) {
    if (![total, a, b].every(Number.isSafeInteger) || total <= 0 || a < 0 || a > b || b > total) {
      throw new Error("Invalid cumulative recovery");
    }
    excess += total;
    first += a;
    later += b;
  }
  if (!Number.isSafeInteger(excess)) throw new Error("Vendor total too large");
  return {excess, first, later};
}

// A positive result means the alternative costs more. All arithmetic is in stroops.
export function compareNet(data, fees, refund, overhead) {
  const {identifier, optimized} = data.three_requests;
  if (optimized.seller !== 15_000_000 || identifier.fees !== fees.id_stroops ||
      optimized.fees !== fees.vault_stroops || fees.single_stroops !== 51_291) {
    throw new Error("Unexpected Testnet terms");
  }
  if (typeof overhead !== "string" || !/^[+-]?(?:\d+|\d*\.\d{1,7})$/.test(overhead)) {
    throw new RangeError("Enter overhead in test XLM with up to seven decimal places.");
  }
  const [whole, fraction = ""] = overhead.split(".");
  const extra = Number(whole + fraction.padEnd(7, "0"));
  const id = compareRefund(data, refund) - extra;
  // The database pays only for B, so the shared price cancels.
  const db = fees.single_stroops - optimized.fees - extra;
  if (![extra, id, db].every(Number.isSafeInteger)) throw new RangeError("Overhead is too large.");
  return {id, db};
}

function signedXlm(value) {
  const digits = String(Math.abs(value)).padStart(8, "0");
  return (value > 0 ? "+" : value < 0 ? "−" : "") + digits.slice(0, -7) + "." + digits.slice(-7);
}

export async function showRefund(data) {
  const el = id => document.getElementById(id);
  const slider = el("refund"), overhead = el("net-overhead"), status = el("net-status");
  const open = () => { if (["#refund-model", "#net-cost"].includes(location.hash)) el("refund-model").open = true; };
  window.addEventListener("hashchange", open);
  open();
  try {
    const response = await fetch("vendor-recovery.json", {credentials:"omit", redirect:"error"});
    if (!response.ok) throw new Error("Record unavailable");
    const recovery = await response.json();
    compareNet(data, recovery.fees, 0, "0");
    const {excess, first, later} = vendorTotals(recovery.vendors);
    const usd = cents => (cents / 100).toLocaleString("en-US", {style:"currency", currency:"USD"});
    el("net-vendors").textContent = "In 2012, the U.S. Department of Homeland Security " +
      "reported five vendor overpayments totaling " + usd(excess) + ". Recoveries rose from " +
      usd(first) + " to " + usd(later) + " by follow-up. These amounts stay outside the Testnet model.";
    function update() {
      el("net-rate").textContent = slider.value + "%";
      slider.setAttribute("aria-valuetext", slider.value + "%");
      try {
        const result = compareNet(data, recovery.fees, slider.valueAsNumber, overhead.value);
        el("net-id").textContent = signedXlm(result.id);
        el("net-db").textContent = signedXlm(result.db);
        const amount = signedXlm(result.id).replace(/^[+−]/, "");
        el("refund-result").textContent = result.id === 0 ? "Equal payment ID and vault costs" :
          (result.id > 0 ? "SoroFence" : "Payment ID") + " costs " + amount + " test XLM less";
        overhead.removeAttribute("aria-invalid");
        status.textContent = "Positive means SoroFence costs less. Negative means it costs more.";
      } catch (error) {
        el("net-id").textContent = el("net-db").textContent = "—";
        el("refund-result").textContent = "";
        overhead.setAttribute("aria-invalid", "true");
        status.textContent = error.message;
      }
    }
    slider.disabled = overhead.disabled = false;
    slider.oninput = overhead.oninput = update;
    update();
  } catch {
    status.textContent = "Trial or recovery records unavailable. See the sources below.";
  }
}
