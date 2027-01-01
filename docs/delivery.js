"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hash = async raw => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", raw)),
    n => n.toString(16).padStart(2, "0")).join("");
  const base = "https://horizon-testnet.stellar.org/transactions/";
  const pin = "e3a6a9b5bc838b9a3bda2ed8eef9e12ea50e99f3e79bd824a452cfee8d755b95";
  const require = ok => { if (!ok) throw new Error("Record mismatch"); };
  let data, result, silent = false, status = "Checking archive";
  function paint() {
    $("silent").setAttribute("aria-pressed", String(silent));
    $("paid").setAttribute("aria-pressed", String(!silent));
    $("answer").hidden = silent || !result;
    $("empty").hidden = !silent;
    $("state").textContent = silent ? "No debit" : status;
    $("fee").textContent = silent ? "0" : data.delivered.fee_charged;
    $("amount").textContent = silent ? "0" : data["delivered-order"].quote.data.terms.amount;
    $("ledger").textContent = silent ? "See sequence reuse ↗" : "See transaction ↗";
    $("explain").textContent = silent
      ? "No seller reply, no complete transaction. The buyer let the signed order expire without sending a payment."
      : "The seller settled the order. Reconstruct the report from the signed transaction, even without an HTTP reply.";
  }
  async function openReport(row) {
    // The pinned trial envelope contains three signatures. The last carries 32 random bytes and a public report.
    const raw = bytes(row.envelope_xdr);
    const {size, commitment} = data["delivered-order"].quote.data;
    const length = size + 32;
    const offset = raw.length - 4 * Math.ceil(length / 4);
    require(size > 0 && size <= 32 && new DataView(raw.buffer).getUint32(offset - 4) === length);
    const opening = raw.slice(offset,offset + length);
    require(await hash(opening) === commitment);
    const body = opening.slice(32);
    const line = new TextDecoder("ascii").decode(body);
    const [month, reviewed, flagged, amount] = line.split("|");
    require(month === "2026-11" && /^2026-11[|][0-9]+[|][0-9]+[|][0-9]+$/.test(line));
    $("flagged").textContent = flagged;
    $("reviewed").textContent = reviewed;
    $("gross").textContent = (Number(amount)/1e6).toFixed(6);
    $("raw").textContent = line;
    result = body;
  }
  $("save").onclick = () => {
    if (!result || silent) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([result], {type:"text/plain"}));
    a.download = "public-report.txt";
    a.click();
    setTimeout(()=> URL.revokeObjectURL(a.href),2000);
  };
  async function load() {
    const raw = bytes(globalThis.resultRecords);
    require(await hash(raw) === pin);
    data = JSON.parse(new TextDecoder().decode(raw));
    // Stellar sequence numbers exceed JS safe integers. Never compare rounded numbers.
    const orders = JSON.parse(new TextDecoder().decode(raw).replace(/"sequence":([0-9]+)/g, '"sequence":"$1"'));
    const unsent = orders["silent-order"].quote.data.terms;
    const settled = orders["delivered-order"].quote.data.terms;
    require(typeof unsent.sequence === "string" && unsent.sequence === settled.sequence && unsent.buyer === settled.buyer &&
      data.expired.closed > unsent.expiry && data["silent-order"].hash !== data.delivered.hash);
    await openReport(data.delivered);
    $("ledger").href = base + data.delivered.hash;
    for (const name of ["prepaid","refund"]) $(name).href = base + data[name].hash;
    $("roundtrip").textContent = (Number(data.prepaid.fee_charged)+Number(data.refund.fee_charged))+" stroops";
    $("fulfilled").textContent = data.delivered.fee_charged+" stroops";
    status = "Recovered";
    $("proof").textContent = "Archive and report digests match. Horizon unchecked.";
    $("live").disabled = false;
    $("silent").onclick = () => { silent = true; paint(); };
    $("paid").onclick = () => { silent = false; paint(); };
    paint();
  }
  $("live").onclick = async () => {
    $("live").disabled = $("save").disabled = true;
    try {
      for (const [index,key] of ["buyer","seller","prepaid","refund","delivered"].entries()) {
        $("proof").textContent = "Checking Stellar Testnet · "+(index+1)+"/5";
        const item = data[key];
        const res = await fetch(base+item.hash,{cache:"no-store",credentials:"omit",redirect:"error",signal:AbortSignal.timeout(12000)});
        if (!res.ok) throw new Error("Unavailable");
        const tx = await res.json();
        if (tx.successful !== true || tx.hash !== item.hash || tx.ledger !== item.ledger ||
            tx.envelope_xdr !== item.envelope_xdr || tx.result_xdr !== item.result_xdr) {
          result = null;
          status = "Mismatch";
          $("proof").textContent = "Record mismatch. Recovery paused.";
          return;
        }
        if (key === "delivered") await openReport(tx);
      }
      status = "Verified";
      $("proof").textContent = "All 5 transactions matched. Report recovered from Horizon.";
    } catch {
      $("proof").textContent = result ? "Horizon unavailable. Using the saved evidence." : "Retry unavailable. Recovery paused.";
      if (result) status = "Archive";
    } finally {
      $("live").disabled = false;
      $("save").disabled = !result;
      paint();
    }
  };
  load().catch(()=>{ $("proof").textContent = "Could not verify the bundled evidence."; });
  const sample = [
    "time_utc,route,payment,micro_usdc,delivery",
    "2026-10-01T00:00:01Z,weather,a,1000,unconfirmed",
    "2026-10-01T00:01:01Z,weather,b,1000,received",
    "2026-10-02T00:00:01Z,report,c,3000,unconfirmed",
    "2026-10-02T00:01:01Z,report,d,3000,unconfirmed"
  ];
  function review(text) {
    const lines = text.trim().split(/\r?\n/);
    require(lines.shift() === sample[0] && lines.length > 0);
    const last = new Map(), ids = new Set();
    let flagged = 0, caught = 0, gross = 0n, previous = "";
    for (const line of lines) {
      const fields = line.split(",");
      const [time,route,id,cost,outcome] = fields;
      require(fields.length === 5 && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(time)
        && new Date(time).toISOString() === time.slice(0,-1)+".000Z" && time > previous
        && [route,id].every(x=>/^[A-Za-z0-9_.:-]{1,80}$/.test(x)) && !ids.has(id)
        && /^[1-9][0-9]{0,14}$/.test(cost) && ["received","unconfirmed"].includes(outcome));
      if (last.get(route) === "unconfirmed") {
        flagged++;
        if (outcome === "unconfirmed") { caught++; gross += BigInt(cost); }
      }
      previous = time;
      ids.add(id);
      last.set(route,outcome);
    }
    const pending = [...last].filter(([,state])=>state==="unconfirmed").map(([name])=>name);
    $("feedback").textContent = ids.size+" payments · "+flagged+" flagged · "+caught+" unconfirmed again · "+
      (flagged-caught)+" delivered · "+gross+" micro-USDC flagged and unconfirmed before refunds.";
    $("queue").textContent = pending.length ? "Review before the next payment ("+pending.length+") · "+
      pending.slice(0,50).join(", ")+(pending.length>50 ? " …" : "") : "No open routes.";
  }
  let generation = 0;
  $("sample").onclick = () => { generation++; $("file").value=""; review(sample.join("\n")); };
  $("file").onchange = async () => {
    const current = ++generation;
    const file = $("file").files[0];
    $("feedback").textContent = $("queue").textContent = "";
    try {
      require(file && file.size <= 5*1024*1024);
      const text = await file.text();
      if (current === generation) review(text);
    } catch {
      if (current === generation) $("feedback").textContent = "Check the 5 MB limit, sample columns, unique payment IDs and ascending UTC times.";
    }
  };
})();
