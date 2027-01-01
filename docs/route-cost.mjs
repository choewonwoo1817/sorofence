import {handoffRows} from "./handoff.mjs";
import {workerRecords} from "./worker-records.mjs";

// Unit of account is the stroop. Every route pays for the same 1,000 valid orders.
// Exclude the common principal. Refunds apply only to extra seller transfers.
export function routeCosts(handoff, race, input) {
  const {retries, refund, review, database, freshIds} = input;
  const bounded = (n, max) => Number.isInteger(n) && n >= 0 && n <= max;
  if (!bounded(retries, 1000) || !bounded(refund, 100) || !bounded(review, 300) ||
      !bounded(database, 1000) || typeof freshIds !== "boolean") throw Error("Invalid comparison input");
  const [db, copy, grant] = handoffRows(handoff);
  const fees = race.slice(1).map(row => {
    if (typeof row.fee_charged !== "string" || !/^[1-9]\d*$/.test(row.fee_charged)) throw Error("Invalid fee");
    return Number(row.fee_charged);
  });
  const raceFee = fees.reduce((a, b) => a + b, 0);
  if (fees.length !== 3 || !Number.isSafeInteger(1000 * raceFee) ||
      race[2].ledger !== race[3].ledger || race[2].hash === race[3].hash) throw Error("Invalid race");
  const extra = freshIds ? retries : 0;
  const labor = Math.round(review * 1000 * 12 * 10_000_000 / 3600);
  const cost = (network, loss = 0, overhead = 0) => {
    const total = network + loss + overhead;
    if (!Number.isSafeInteger(total)) throw Error("Invalid total");
    return {network, loss, overhead, total};
  };
  return {
    id:cost((1000 + extra) * db.order, extra * db.seller * (100 - refund) / 100),
    database:cost(1000 * db.order, 0, database * 10_000_000),
    sealed:cost(1000 * copy.order),
    grant:cost((1000 - retries) * grant.order + retries * raceFee, 0, labor),
  };
}

async function mountCosts() {
  const form = document.getElementById("routes");
  const result = document.getElementById("route-result");
  const table = document.getElementById("route-table");
  const xlm = n => (n / 10_000_000).toLocaleString("en-US", {maximumFractionDigits:7});
  try {
    const [handoff, race] = await Promise.all([workerRecords("handoff.json"), workerRecords("worker-race.json")]);
    function render() {
      const input = {};
      for (const field of form.querySelectorAll("input[type=range]")) {
        input[field.name] = field.valueAsNumber;
        field.nextElementSibling.textContent = field.value;
      }
      input.freshIds = form.elements.freshIds.checked;
      const costs = routeCosts(handoff, race, input);
      for (const row of table.rows) {
        const cost = costs[row.dataset.route];
        for (const [i, name] of ["network","loss","overhead","total"].entries()) {
          row.cells[i + 1].textContent = xlm(cost[name]);
        }
      }
      const versus = (a, b) => a === b ? "ties" : "costs " + xlm(Math.abs(a-b)) + " XLM " + (a > b ? "more than" : "less than");
      result.textContent = "The grant " + versus(costs.grant.total, costs.id.total) +
        " the ID check and " + versus(costs.grant.total, costs.database.total) + " shared SQLite.";
    }
    render();
    form.querySelector("fieldset").disabled = false;
    form.addEventListener("input", render);
  } catch {
    result.textContent = "Unable to read the fee records. Reload or inspect the assumptions below.";
  }
}
if (typeof document !== "undefined") mountCosts();
