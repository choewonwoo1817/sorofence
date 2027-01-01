import {workerRecords} from "./worker-records.mjs";

const arms = ["sqlite", "sealed", "grant"];
const account = /^G[A-Z2-7]{55}$/;

export function handoffRows({network, agent, merchant, vaults, attempts, costs, transactions}) {
  if (network !== "testnet" || !account.test(agent) || !account.test(merchant) || agent === merchant ||
      new Set(arms.map(arm => vaults[arm])).size !== arms.length) {
    throw Error("Expected three different Testnet vaults");
  }
  const spends = transactions.filter(tx => tx.kind === "spend" || tx.kind === "spend_with_capability");
  const grants = transactions.filter(tx => tx.kind === "register_capability");
  if (spends.length !== arms.length || new Set(spends.map(tx => tx.hash)).size !== arms.length ||
      grants.length !== 1 || grants[0].arm !== "grant") {
    throw Error("Expected three distinct payments");
  }
  return arms.map(arm => {
    const vault = vaults[arm];
    const spend = spends.find(tx => tx.arm === arm);
    const {workers, dispatches, recovery_sends, report_sha256} = attempts[arm];
    const {setup_stroops:setup, payment_stroops:payment, grant_stroops:grant, seller_stroops:seller} = costs[arm];
    const order = payment + grant;
    if (!/^C[A-Z2-7]{55}$/.test(vault) || !/^[a-f0-9]{64}$/.test(spend?.hash) ||
        spend.kind !== (arm === "grant" ? "spend_with_capability" : "spend") ||
        workers !== 3 || dispatches !== (arm === "sqlite" ? 1 : 3) ||
        recovery_sends !== 0 || !/^[a-f0-9]{64}$/.test(report_sha256) ||
        ![setup, payment, grant, order].every(n => Number.isSafeInteger(n) && n >= 0) ||
        setup === 0 || payment === 0 || (grant > 0) !== (arm === "grant") || seller !== 15_000_000) {
      throw Error("Unexpected payment or fee record for " + arm);
    }
    return {arm, agent, merchant, vault, hash:spend.hash, dispatches, setup, payment, grant, order, seller,
      operations:"https://horizon-testnet.stellar.org/transactions/" + spend.hash + "/operations"};
  });
}

export function matchesHandoff(row, records) {
  const op = records?.[0];
  const changes = op?.asset_balance_changes;
  const transfer = changes?.[0];
  return Array.isArray(records) && records.length === 1 && op?.transaction_hash === row.hash &&
    op.transaction_successful === true && op.type === "invoke_host_function" && op.source_account === row.agent &&
    Array.isArray(changes) && changes.length === 1 && transfer?.type === "transfer" &&
    transfer.asset_type === "native" && transfer.from === row.vault && transfer.to === row.merchant &&
    transfer.amount === "1.5000000";
}

async function read(url) {
  const response = await fetch(url, {
    credentials:"omit", cache:"no-store", redirect:"error", signal:AbortSignal.timeout(18000),
  });
  if (!response.ok) throw Error("Record unavailable");
  return response.json();
}

async function load() {
  const el = id => document.getElementById(id);
  const button = el("verify-handoff");
  const status = el("handoff-status");
  let rows;
  try {
    rows = handoffRows(await workerRecords("handoff.json"));
  } catch {
    status.textContent = "Could not load the comparison. Inspect the trial records below.";
    return;
  }
  const [headers, submissions, seller, payment, grant, order, setup] = document.querySelector("#handoff table").rows;
  rows.forEach((row, i) => {
    submissions.insertCell().textContent = row.dispatches;
    const link = document.createElement("a");
    link.href = row.operations;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "1 × 1.5 ↗";
    link.setAttribute("aria-label", headers.cells[i + 1].textContent + " · One 1.5 XLM transfer on Horizon");
    seller.insertCell().append(link);
    for (const [tr, fee] of [[payment, row.payment], [grant, row.grant], [order, row.order], [setup, row.setup]]) {
      tr.insertCell().textContent = fee.toLocaleString("en-US");
    }
  });
  if (rows[0].payment === rows[1].payment) {
    el("handoff-finding").textContent = "Shared SQLite and signed copies each incurred a payment fee of " +
      rows[0].payment.toLocaleString("en-US") + " stroops in this trial.";
  }
  el("handoff-recovery").hidden = false;
  status.textContent = "Read only · Checks each payment on Horizon";
  button.disabled = false;
  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = "Reading three Testnet payments…";
    try {
      const results = await Promise.all(rows.map(async row =>
        matchesHandoff(row, (await read(row.operations))._embedded?.records)));
      status.textContent = results.every(Boolean)
        ? "3/3 matched · One 1.5 XLM transfer per vault to the same test seller."
        : "A Horizon operation differs from the recorded payment.";
    } catch {
      status.textContent = "Could not read all three payments. Retry or inspect the trial records below.";
    } finally {
      button.disabled = false;
    }
  });
}

if (typeof document !== "undefined") load();
