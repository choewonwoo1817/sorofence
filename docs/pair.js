"use strict";

const records = [
  ["accounts",6554085,"50e5fd603b7017e96cf7776e00742b3a210cfeea6d0846d8402240f86064e332","76bfe946016b95fa99f8689a6d61d12451a4b0e7ed3414211cd7ed465ff277a4"],
  ["upload",6554086,"ffa806b5f7c83827d9c8b86ced28cada5397b764e3ecc9ef2f92c01bd90efa78","9b858aca4867ac0837ab540d877725a32ed0533dc9390f294a1150e9e42a8004"],
  ["vault",6554087,"ff4d486b8856b769b29940ce2d19d1d6c10c8367fd756bcc3c30691bb6841b78","c7a26520693d723eac6603c8bab06d68205815c9bef1ba05967f0ab80be7cd1a"],
  ["pair",6554088,"4675021b775f14f99652c9a10dd04b49776e8a2b0a2b848c3a583ec265a645b6","50c6600795193fa526d5870a6860c3b72358ff502b5a68b626de0fb910263404"],
  ["deposit",6554089,"b8190c9a4edae8cdf04e04e5cb51518c344012a7f5d5cb72a7259bdeb3babb78","a57f981afa2a6c6d850b83b492cd3e5fca17580ea0a2ae3ca5ddeb7eb10f55bb"],
  ["policy",6554090,"ec25dc3f0e9016fa8a324c2ac7dec0ab6ac616ab062a8bebd7f4cd07b509a6a6","4dc6807fe2fabef79cc3417d79034c4d2f4384faa5e7d9121438b69682110b48"],
  ["grant",6554091,"b132cf633d11b6cee8c8f8bd5c2a7efac3e5c635d72eee6be613b05272373c0e","1c50a76c8b971be29d9bbc78f64ca28962ec9515b4f598a54049d3aa7f73e753"],
  ["other_item",6554092,"c870e41ead85b033d479b054a80b04ec15ebb101878bf9f713d3cda8675fe7c9","08e51262e1817fd453ba57bfdbdd0987a4ace72aa2f0f8ac27d1c1453df34afd"],
  ["primary",6554093,"cbd57b48338d87fd3c928edf4a8c73fe6d707dd1bf8d0a42e603c990820fb9db","9b34dc3a03e4bd416c6b6d0eab085f6d71105fdbe76ababb4f4d62e8fd89f57c"],
  ["backup",6554093,"58182a30e5a2e1cb4e04e736900f1709c3e9f4fc041df43267af44241d15b26e","ae84a8f6a0d8055c2069f7b1ec6ae88c9979394f9ffdb1fd1211386d665a806e"],
];

const byId = id => document.getElementById(id);
const url = hash => "https://horizon-testnet.stellar.org/transactions/" + hash;
for (const [name, ledger, hash] of records) {
  const entry = document.createElement("li");
  const link = document.createElement("a");
  link.textContent = name.replace("_", " ") + " · " + ledger + " · " + hash.slice(0, 12);
  link.href = url(hash);
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  entry.append(link);
  byId("sources").append(entry);
  const short = byId(name);
  if (short) {
    short.href = link.href + "/operations";
    short.target = link.target;
    short.rel = link.rel;
  }
}

async function confirmRecord([, ledger, hash, digest], signal) {
  const response = await fetch(url(hash), {cache:"no-store", credentials:"omit", redirect:"error", signal});
  if (!response.ok) throw new Error("Horizon unavailable");
  const tx = await response.json();
  if (tx.hash !== hash || tx.successful !== true || tx.ledger !== ledger) throw new Error("Different receipt");
  const bytes = atob(tx.envelope_xdr) + atob(tx.result_xdr);
  const sum = await crypto.subtle.digest("SHA-256", Uint8Array.from(bytes, char => char.charCodeAt(0)));
  const hex = Array.from(new Uint8Array(sum), n => n.toString(16).padStart(2, "0")).join("");
  if (hex !== digest) throw new Error("Different receipt");
}

byId("check").addEventListener("click", async () => {
  const button = byId("check"), state = byId("status");
  if (button.disabled) return;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 35000);
  button.disabled = true;
  state.dataset.ok = "false";
  let matched = 0;
  state.textContent = "Checking signed records on Horizon…";
  try {
    for (let i = 0; i < records.length; i += 3) {
      await Promise.all(records.slice(i, i + 3).map(async record => {
        await confirmRecord(record, controller.signal);
        if (!controller.signal.aborted) state.textContent = (++matched) + " of 10 matched…";
      }));
    }
    if (controller.signal.aborted || matched !== records.length) throw new Error("Incomplete");
    state.dataset.ok = "true";
    state.textContent = "10/10 matched on Horizon · One transfer to the seller";
  } catch (error) {
    state.textContent = error.message === "Different receipt"
      ? "Record mismatch. Inspect the linked transactions."
      : "Live check incomplete. Showing saved records. Retry or check offline.";
  } finally {
    controller.abort();
    clearTimeout(timeout);
    button.disabled = false;
  }
});

function threshold() {
  const premium = 9681940 - 4940018 + 1000 * (231294 - 62021);
  const labor = Number(byId("review").value) * 1000 * 120000000 / 3600;
  const prevented = 150000 * (100 - Number(byId("refund").value)) + 62021 - 16765;
  const count = Math.floor((premium + labor) / prevented) + 1;
  byId("threshold").textContent = count > 1000
    ? "No break-even with one retry per order."
    : count + " prevented second charges per 1,000 orders";
}
byId("review").onchange = byId("refund").onchange = threshold;
threshold();
