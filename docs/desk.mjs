// Re-read the pinned envelopes and outcomes on Horizon. No wallet or transaction submission.
import {ApprovalError, verifyWeatherApproval} from "./approval.mjs";

export const archiveDigest = "ebfbe040e3531ac7cc834de10b3893e42b63e62b019bdf82dd1f813ac398f485";
const horizon = "https://horizon-testnet.stellar.org/transactions/";
const count = 27;

const weatherDigest = "b6f24b7676c2e3aacff6e5aeff2a6df8b963882e95c457d541ee700cffd85f3a";

async function unpack(bytes, expected) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  if (Array.from(new Uint8Array(digest), n => n.toString(16).padStart(2, "0")).join("") !== expected) {
    throw Error("Receipt bundle differs from the release");
  }
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Response(stream).json();
}

export async function loadDesk(bytes) {
  return checkRows(await unpack(bytes, archiveDigest), count);
}

export async function loadWeather(bytes, S, signed) {
  const {checkout, records} = await unpack(bytes, weatherDigest);
  records[3].grantTime = verifyWeatherApproval(S, signed, checkout, records[3]);
  const sale = checkout.shop;
  return checkRows([...records, {
    status:"SUCCESS", txHash:sale.transaction, ledger:sale.ledger,
    envelopeXdr:sale.envelope_xdr, resultXdr:sale.result_xdr,
  }], 8);
}

function checkRows(rows, count) {
  if (rows.length !== count || new Set(rows.map(r => r.txHash)).size !== count ||
      rows.some(r => !/^[a-f0-9]{64}$/.test(r.txHash) || r.status !== "SUCCESS")) {
    throw Error("Incomplete receipt bundle");
  }
  return rows;
}

export function matchesReceipt(row, tx) {
  return tx?.successful === true && tx.hash === row.txHash && tx.ledger === row.ledger &&
    (row.grantTime === undefined || Date.parse(tx.created_at) === row.grantTime * 1000) &&
    tx.envelope_xdr === row.envelopeXdr && tx.result_xdr === row.resultXdr;
}

export async function compareDesk(rows, read, progress) {
  return compareReceipts(rows, count, read, progress);
}

async function compareReceipts(rows, count, read, progress) {
  if (rows.length !== count) return false;
  let matched = 0;
  for (let i = 0; i < rows.length; i += 3) {
    const batch = rows.slice(i, i + 3);
    const results = await Promise.allSettled(batch.map(row => read(horizon + row.txHash)));
    for (const [j, result] of results.entries()) {
      if (result.status === "rejected") throw result.reason;
      if (!matchesReceipt(batch[j], result.value)) return false;
      matched++;
    }
    progress(matched);
  }
  return matched === count;
}

function bindCheck(section, file, load, total) {
  const parent = document.getElementById(section);
  const button = parent.querySelector("button");
  const status = parent.querySelector("[role=status]");
  const meter = parent.querySelector("progress");
  const links = parent.querySelectorAll("a[data-row]");
  button.onclick = async () => {
    if (button.disabled) return;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    meter.value = 0;
    status.textContent = "Checking the signed receipt bundle…";
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 45000);
    const get = async url => {
      const response = await fetch(url, {signal:controller.signal, cache:"no-store", credentials:"omit", redirect:"error"});
      if (!response.ok) throw Error("Receipt unavailable");
      return response;
    };
    let loaded = false;
    try {
      let signed;
      if (section === "weather") {
        if (!window.StellarSdk) throw new ApprovalError("Stellar SDK unavailable. Retry after loading.");
        status.textContent = "Checking the signed Seoul approval and owner grant…";
        try {
          signed = await (await get("desk-approval.json")).json();
        } catch {
          throw new ApprovalError("Could not read the signed approval. Retry or run ./verify.sh offline.");
        }
      }
      const rows = await load(await (await get(file)).arrayBuffer(), window.StellarSdk, signed);
      for (const link of links) {
        if (link.href !== horizon + rows[Number(link.dataset.row)].txHash + "/operations") {
          throw Error("Wrong receipt link");
        }
      }
      loaded = true;
      const ok = await compareReceipts(rows, total, async url => (await get(url)).json(), matched => {
        meter.value = matched;
        status.textContent = matched + "/" + total + " matched on Horizon…";
      });
      const summary = section === "weather"
        ? "Seoul approval signature, validity at grant time, grant ID and order hash verified."
        : "Same ledgers, signed envelopes and results.";
      status.textContent = ok ? total + "/" + total + " matched · " + summary
        : "A Horizon record differs from this replay. Check the receipt bundle.";
    } catch (error) {
      status.textContent = error instanceof ApprovalError ? error.message :
        (loaded ? "Horizon check incomplete." : "Could not verify the receipt bundle.") +
        " Retry or run ./verify.sh offline.";
    } finally {
      clearTimeout(timeout);
      button.removeAttribute("aria-busy");
      button.disabled = false;
    }
  };
}

// Derive the addresses and price from the pinned buyer desk. No keys or new transactions.
export async function simulateDesk(S, bytes, rpc) {
  const rows = await loadDesk(bytes);
  function invocation(index) {
    const tx = new S.Transaction(rows[index].envelopeXdr, S.Networks.TESTNET);
    const fn = tx.operations[0].func.invokeContract;
    return {contract:S.Address.fromScAddress(fn.contractAddress).toString(), args:fn.args};
  }
  const {contract:policy, args} = invocation(26);
  const [agent, seller, amount] = args.map(arg => S.scValToNative(arg));
  const budget = invocation(8).contract;
  const account = invocation(9).contract;
  const registry = S.scValToNative(invocation(7).args[0]);
  if (amount !== 15000000n || policy !== invocation(7).contract ||
      new Set([budget, account, registry, policy]).size !== 4) throw Error("Unexpected desk order");

  const ledgers = [];
  async function query(contract, method, ...params) {
    const tx = new S.TransactionBuilder(new S.Account(agent, "0"), {
      fee:"100", networkPassphrase:S.Networks.TESTNET,
    }).addOperation(new S.Contract(contract).call(method, ...params)).setTimeout(60).build();
    const sim = await rpc.simulateTransaction(tx);
    if (sim.error || sim.restorePreamble || !sim.result?.retval || !Number.isSafeInteger(sim.latestLedger) ||
        sim.latestLedger < rows[26].ledger) throw Error("Current state unavailable");
    ledgers.push(sim.latestLedger);
    return S.scValToNative(sim.result.retval);
  }
  const links = await Promise.all([policy, budget, account].map(id => query(id, "get_immune_registry")));
  if (links.some(link => link !== registry)) throw Error("Registry changed");
  const [stats, quorum, blocked, result] = await Promise.all([
    query(budget, "get_stats"), query(registry, "get_quorum"),
    query(registry, "is_blocked", S.Address.fromString(seller).toScVal()), query(policy, "spend", ...args),
  ]);
  if (typeof stats?.zk_proofs_verified !== "bigint" || !Number.isSafeInteger(quorum) || quorum < 1 ||
      typeof blocked !== "boolean" || typeof result?.approved !== "boolean" ||
      !Number.isSafeInteger(result.reason) || result.approved !== (result.reason === 0) ||
      (blocked && result.approved) || (!blocked && result.reason === 25)) throw Error("Inconsistent live decisions");
  return {proofs:stats.zk_proofs_verified, quorum, blocked, approved:result.approved,
    reason:result.reason, first:Math.min(...ledgers), last:Math.max(...ledgers)};
}

function bindSimulation() {
  const el = id => document.getElementById("probe-" + id);
  const button = document.getElementById("probe");
  button.onclick = async () => {
    if (button.disabled) return;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    for (const id of ["budget","account","registry","policy"]) el(id).textContent = "—";
    el("title").textContent = "Reading Testnet…";
    el("status").textContent = "Checking the contract links and the current payment decision.";
    try {
      const S = window.StellarSdk;
      const rpc = new S.rpc.Server("https://soroban-testnet.stellar.org", {timeout:15000});
      const res = await fetch("desk.json.gz", {cache:"no-store", credentials:"omit", redirect:"error",
        signal:AbortSignal.timeout(15000)});
      if (!res.ok) throw Error("Desk archive unavailable");
      const state = await simulateDesk(S, await res.arrayBuffer(), rpc);
      el("budget").textContent = "Proofs verified · " + state.proofs;
      el("account").textContent = "Same registry";
      el("registry").textContent = (state.blocked ? "Blocked" : "Clear") + " · quorum " + state.quorum;
      el("policy").textContent = state.approved ? "Would pay" : "Refused · " + state.reason;
      el("title").textContent = state.approved ? "Payment would pass" :
        state.reason === 25 ? "Registry stopped payment" : "Policy refused payment";
      const range = state.first === state.last ? state.first : state.first + "–" + state.last;
      el("status").textContent = "4 contracts · Ledger " + range + " · Simulation only. No payment sent.";
    } catch {
      el("title").textContent = "Could not confirm live state";
      el("status").textContent = "Retry or inspect the signed transaction records below. No payment sent.";
    } finally {
      button.removeAttribute("aria-busy");
      button.disabled = false;
    }
  };
}

if (typeof document !== "undefined" && document.getElementById("probe")) {
  bindSimulation();
} else if (typeof document !== "undefined") {
  bindCheck("desk", "desk.json.gz", loadDesk, count);
  bindCheck("weather", "weather-checkout.json.gz", loadWeather, 8);
}
