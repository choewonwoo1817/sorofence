function walkthrough() {
  const el = id => document.getElementById(id);
  const grant = "692ba706d3e7a5899db03773241cbfb3e0c67c06ea8368762559896ce2a1c5d0";
  const payment = "17e02efe62a68a2f16b4481f72673847106c2dcc6ee6bb029a395ea05c0f1b4b";
  const digest = "849662fde7ed8d9740da1e29df297e352a898e2a6094cbe881a5e0c684456242";
  const stages = [
    ["01 / Request", "Market intel", "The agent requests a report. The merchant quotes 1.5 XLM. Approve only this order.", "Approve this order", null],
    ["02 / Permission issued", "One order approved", "The vault holds 20 XLM. The permission binds this report to its seller and amount.", "Pay and drop the reply", grant],
    ["03 / Reply lost", "Paid, but no report", "The transfer settled. The buyer discarded the response. Retrieve the saved report without authorizing another payment.", "Recover the report", payment],
    ["04 / Delivered", "Report recovered", "", "Replay from the start", payment],
  ];
  let step = 0;
  const button = el("advance");
  function show(report) {
    const [label, title, body, next, hash] = stages[step];
    el("progress").textContent = label;
    el("order-title").textContent = title;
    el("order-body").textContent = body;
    el("filled").style.width = (step + 1) * 25 + "%";
    el("balance").textContent = step < 2 ? "20 XLM" : "18.5 XLM";
    el("received").textContent = step < 2 ? "0 XLM" : "1.5 XLM";
    el("receipt-link").hidden = !hash;
    if (hash) {
      el("receipt-link").href = "https://stellar.expert/explorer/testnet/tx/" + hash;
      el("receipt-link").textContent = step === 1 ? "Inspect permission ↗" : "Inspect payment ↗";
    }
    if (report) {
      el("order-body").textContent = "XLM / USDC · " + report.venues.map(v => v.venue + " " + v.basis_bps + " bps").join(" · ")
        + ". Sample report matches the original SHA-256. No second transfer.";
    }
    button.textContent = next;
  }
  button.addEventListener("click", async () => {
    if (step !== 2) {
      step = (step + 1) % stages.length;
      show();
      return;
    }
    button.disabled = true;
    try {
      const r = await fetch("delivered.json", {redirect:"error", credentials:"omit", signal:AbortSignal.timeout(10000)});
      if (!r.ok) throw Error();
      const data = await r.arrayBuffer();
      const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
      const hash = Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
      const body = JSON.parse(new TextDecoder().decode(data));
      if (hash !== digest || body.tx.hash !== payment) throw Error();
      step = 3;
      show(body.resource.content);
    } catch {
      el("order-body").textContent = "Could not verify the recorded response. Retry retrieval or use the offline verifier. No funds sent.";
    } finally {
      button.disabled = false;
    }
  });
  show();
  const verify = el("verify-payouts");
  verify.addEventListener("click", async () => {
    const status = el("payout-result");
    verify.disabled = true;
    status.textContent = "Reading the owner grant and eight spend calls on Horizon…";
    try {
      if (!window.StellarSdk) {
        status.textContent = "Waiting for the Stellar SDK. Retry after loading or use the offline verifier.";
        return;
      }
      const rows = Array.from(document.querySelectorAll("#comparison a[data-vault]"), link => ({
        hash:link.href.split("/").pop(), vault:link.dataset.vault, paid:link.dataset.paid,
      }));
      const calls = comparisonCalls(window.StellarSdk, rows, verify.dataset.seller, el("grant-record").href.split("/").pop());
      const results = await Promise.all(calls.map(async call => {
        const url = "https://horizon-testnet.stellar.org/transactions/" + call.hash + "/operations";
        const r = await fetch(url, {
          credentials:"omit", cache:"no-store", redirect:"error", signal:AbortSignal.timeout(18000),
        });
        if (!r.ok) throw Error();
        return matchesOperation(call, (await r.json())._embedded.records);
      }));
      status.textContent = results.every(Boolean)
        ? "9/9 matched · Owner grant and 8 calls verified. The grant paid 1.5 XLM once."
        : "A Horizon record differs from the table. Check the signed records.";
    } catch {
      status.textContent = "Could not confirm all nine records. Run python3 scripts/verify-orders.py offline.";
    } finally {
      verify.disabled = false;
    }
  });
}

// The recorded x402 trial uses a nonce and currency code. A fresh browser run has its own order format.
export function comparisonCalls(S, rows, merchant, grantHash) {
  const owner = "GBTLPLJIVCPAAP6ABRSFOHBHLERV7OANS4IXLJ6QFHSJTDPM72ZCQNA6";
  const agent = "GBFGYLYV5S7HTV4XXP3JFJJVTXJEWC2WUMEH2LICMYGYJMRXH3UVKWYF";
  const nonce = "cf525249674cf491f793f1bfc2058032";
  const expiry = 6509494;
  const keys = [grantHash, ...rows.map(r => r.hash)];
  if (keys.length !== 9 || new Set(keys).size !== 9 || keys.some(k => !/^[a-f0-9]{64}$/.test(k))) {
    throw Error("Expected nine distinct transaction IDs");
  }
  const encode = text => new TextEncoder().encode(text);
  const digest = resource => S.hash(encode(JSON.stringify({
    action:"x402.purchase", currency:"XLM", max_unit_price:15000000, merchant, qty:1, resource, task_id:nonce,
  })));
  const approved = digest("market-intel");
  const other = digest("archive");
  const address = key => S.Address.fromString(key).toScVal();
  const val = (value, type) => S.nativeToScVal(value, {type});
  const cap = val(S.hash(Uint8Array.from([...encode("SoroFence.x402.cap.v1"), ...approved])), "bytes");
  const amount = val(15000000n, "i128");
  const parties = [address(agent), address(merchant)];
  const token = address(S.Asset.native().contractId(S.Networks.TESTNET));
  const parameters = (vault, method, args) =>
    [address(vault), val(method, "symbol"), ...args].map(v => v.toXDR("base64"));
  // Table order is basic, payment ID, grant. The last payment ID request is a local cache hit.
  const vault = rows[2].vault;
  const grant = parameters(vault, "register_capability",
    [cap, ...parties, token, amount, val(expiry, "u32"), val(approved, "bytes")]);
  const calls = rows.map((row, i) => {
    const args = [...parties, amount];
    const singleUse = row.vault === vault;
    if (singleUse) args.push(cap, val(i === 2 ? other : approved, "bytes"));
    return {...row, source:agent, merchant,
      params:parameters(row.vault, singleUse ? "spend_with_capability" : "spend", args)};
  });
  return [{hash:grantHash, source:owner, params:grant, paid:"0"}, ...calls];
}

export function matchesOperation(call, records) {
  const op = records[0];
  if (records.length !== 1 || op.transaction_hash !== call.hash || op.transaction_successful !== true ||
      op.source_account !== call.source || op.type !== "invoke_host_function" ||
      op.parameters?.length !== call.params.length || !call.params.every((arg, i) => op.parameters[i]?.value === arg) ||
      !Object.hasOwn(op, "asset_balance_changes")) return false;
  const changes = op.asset_balance_changes ?? [];
  if (!Array.isArray(changes)) return false;
  if (call.paid === "0") return changes.length === 0;
  const transfer = changes[0];
  return call.paid === "1.5" && changes.length === 1 && transfer.type === "transfer" &&
    transfer.asset_type === "native" && transfer.from === call.vault && transfer.to === call.merchant &&
    transfer.amount === "1.5000000";
}

const sessionAccount = "CDXGBZIVM34MII3WXTDG4UVV3MGVC5U7AURLCLWA6FSA2JPGKC5TXFK7";
const sessionBudget = "CAGFZQZFNUAGPJBBEFZB7BJRSD5N66RKWH262MA2MZLMJ766ADDVLBAY";
const mooring = "GAW3KSJBGKNWH4LMUQRXBCSAUL4YUAF4LEHMONMDXFBMA3I524NXLOIG";
const sessionReceipts = [
  ["9effb5d783e0ec5b48251a43ae440692d5180dce002dfd4e5fa68d432aa98854", sessionBudget, sessionAccount],
  ["569d3ae4f1c8929a19b73dbc6f2b079386549328060c0e7af9e3dff958c3b508", null, null],
  ["4fc7357606dc711b694b9d1c750eccd22e78693a8f7fe2c3c2657cc03b291963", sessionAccount, mooring],
];

export function matchesSession(index, records) {
  const [hash, from, to] = sessionReceipts[index];
  const op = records?.[0];
  if (records?.length !== 1 || op?.transaction_hash !== hash || op.transaction_successful !== true ||
      op.type !== "invoke_host_function" || !Object.hasOwn(op, "asset_balance_changes")) return false;
  const changes = op.asset_balance_changes ?? [];
  if (!Array.isArray(changes)) return false;
  if (!from) return changes.length === 0;
  const change = changes[0];
  return changes.length === 1 && change?.type === "transfer" && change.from === from && change.to === to &&
    change.amount === "0.0010000" && change.asset_code === "USDC" &&
    change.asset_issuer === "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
}

if (typeof document !== "undefined") {
  walkthrough();
  const button = document.getElementById("check-session");
  button.addEventListener("click", async () => {
    const status = document.getElementById("session-status");
    button.disabled = true;
    status.textContent = "Reading the budget release, replay and seller payment…";
    try {
      const matches = await Promise.all(sessionReceipts.map(async ([hash], i) => {
        const response = await fetch("https://horizon-testnet.stellar.org/transactions/" + hash + "/operations", {
          credentials:"omit", cache:"no-store", redirect:"error", signal:AbortSignal.timeout(18000),
        });
        if (!response.ok) throw Error("Horizon unavailable");
        return matchesSession(i, (await response.json())._embedded.records);
      }));
      status.textContent = matches.every(Boolean)
        ? "3/3 matched · One release, zero on replay, one transfer to Mooring."
        : "The public operations differ from the displayed results.";
    } catch {
      status.textContent = "Could not read all three receipts. Run python3 scripts/verify-checkout.py offline.";
    } finally {
      button.disabled = false;
    }
  });
}
