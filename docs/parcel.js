"use strict";
(() => {
  const pin = "99588daed51492f819cb073d07f05af9d44dfbd2bcd7f1d31f79b5399f00dbaf";
  const horizon = "https://horizon-testnet.stellar.org/transactions/";
  const $ = id => document.getElementById(id);
  const bytes = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
  const hex = data => Array.from(data, n => n.toString(16).padStart(2, "0")).join("");
  const digest = async data => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
  const check = ok => { if (!ok) throw new Error("Mismatch"); };
  const money = n => (n / 1e6).toFixed(6);
  let archive, body, rows = [], group = "all", start = 0, blocked = false;

  function table() {
    const view = rows.filter(row => group === "all" || row[group]);
    $("rows").replaceChildren();
    for (const row of view.slice(start, start+5)) {
      const tr = $("rows").insertRow();
      tr.insertCell().textContent = "#" + row.id;
      tr.insertCell().textContent = money(row.price);
      const a = document.createElement("a");
      a.textContent = row.tx.slice(0,8) + "… ↗";
      a.href = "https://basescan.org/tx/" + row.tx;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      tr.insertCell().append(a);
    }
    $("prev").disabled = start === 0;
    $("next").disabled = start + 5 >= view.length;
    $("range").textContent = (start + 1) + "–" + Math.min(view.length, start + 5) + " of " + view.length;
  }

  function showFile(raw) {
    const lines = new TextDecoder("utf-8", {fatal:true}).decode(raw).trim().split("\n");
    check(lines.shift() === "purchase,month,base_tx,recipient,micro_usdc,same_payee,previous_unconfirmed");
    rows = lines.map(line => {
      const [id, ,tx, recipient, price, same, prior] = line.split(",");
      check(/^0x[0-9a-f]{64}$/.test(tx) && /^\d+$/.test(price));
      return {id, tx, recipient, price:Number(price), different:same === "0", repeat:prior === "1"};
    });
    check(rows.length === 291);
    $("total").textContent = money(rows.reduce((sum,row) => sum + row.price,0));
    $("recipients").textContent = new Set(rows.map(row => row.recipient)).size;
    for (const key of ["repeat","different"]) $(key).textContent = rows.filter(row => row[key]).length;
    start = 0;
    table();
    $("records").hidden = false;
  }

  async function unlock(receipt) {
    const {commitment, terms:{file}} = archive.packet.quotes[0].data;
    const sealed = bytes(archive.packet.blob);
    check(await digest(sealed) === file.sealed);
    // This pinned payment's last decorated signature is the 64-byte HashX opening.
    // The Python verifier parses XDR and checks the two signatures and full order.
    const xdr = bytes(receipt.envelope_xdr);
    check(new DataView(xdr.buffer).getUint32(xdr.length-68) === 64);
    const opening = xdr.slice(-64);
    check(await digest(opening) === commitment);
    const key = await crypto.subtle.importKey("raw", opening.slice(32), "AES-GCM", false, ["decrypt"]);
    const raw = new Uint8Array(await crypto.subtle.decrypt(
      {name:"AES-GCM", iv:sealed.slice(0,12)}, key, sealed.slice(12)));
    check(raw.length === file.size && await digest(raw) === file.digest);
    showFile(raw);
    body = raw;
    $("hash").textContent = "SHA-256 · " + file.digest;
    $("size").textContent = raw.length.toLocaleString("en-US") + " bytes";
  }

  async function recover(live) {
    $("open").disabled = $("live").disabled = $("save").disabled = true;
    $("state").textContent = "Checking";
    $("status").textContent = live ? "Comparing four transactions with Stellar Testnet…" : "Opening the saved file…";
    $("records").hidden = true;
    $("hash").textContent = "Waiting for the payment key";
    $("size").textContent = "AES-256-GCM";
    body = null;
    let payment = archive.delivery;
    let awaitingNetwork = false;
    try {
      if (live) {
        for (const name of ["buyer","seller","control","delivery"]) {
          const saved = archive[name];
          awaitingNetwork = true;
          const reply = await fetch(horizon+saved.hash, {cache:"no-store",credentials:"omit",
            redirect:"error",signal:AbortSignal.timeout(10000)});
          if (!reply.ok) throw new Error("Unavailable");
          const tx = await reply.json();
          awaitingNetwork = false;
          check(tx.successful === true && ["hash","ledger","envelope_xdr","result_xdr","fee_charged"]
            .every(k => tx[k] === saved[k]));
          if (name === "delivery") payment = tx;
        }
      }
      await unlock(payment);
      blocked = false;
      $("state").textContent = "Recovered";
      $("status").textContent = (live ? "Four live receipts matched." : "Saved receipt matched.") +
        " File digest verified. No new payment.";
    } catch {
      if (!awaitingNetwork) blocked = true;
      $("status").textContent = blocked ? "Records differ. Check Horizon again before downloading." :
        "Horizon unavailable. Retry or use the saved receipt.";
      $("state").textContent = blocked ? "Mismatch" : "Offline";
    } finally {
      $("open").disabled = blocked;
      $("live").disabled = false;
      $("save").disabled = !body;
    }
  }

  async function load() {
    const raw = bytes(globalThis.parcelRecords);
    check(await digest(raw) === pin);
    archive = JSON.parse(new TextDecoder().decode(raw));
    $("control").href = horizon + archive.control.hash;
    $("payment").href = horizon + archive.delivery.hash;
    $("plain").textContent = archive.control.fee_charged;
    $("fee").textContent = archive.delivery.fee_charged;
    $("status").textContent = "Recover offline or compare four receipts with Stellar Testnet.";
    $("open").disabled = $("live").disabled = false;
    $("open").onclick = () => recover(false);
    $("live").onclick = () => recover(true);
  }
  $("save").onclick = () => {
    if (!body || blocked) return;
    const link = document.createElement("a");
    link.download = "exceptions.csv";
    link.href = URL.createObjectURL(new Blob([body], {type:"text/csv"}));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 2000);
  };
  const filters = document.querySelectorAll("[data-filter]");
  for (const button of filters) button.onclick = () => {
    group = button.dataset.filter;
    for (const b of filters) b.setAttribute("aria-pressed", String(b === button));
    start = 0;
    table();
  };
  $("prev").onclick = () => { start = Math.max(0,start-5); table(); };
  $("next").onclick = () => { start += 5; table(); };
  load().catch(() => { $("status").textContent = "Could not verify the saved trial."; });
})();
