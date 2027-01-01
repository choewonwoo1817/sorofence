"use strict";

const byId = id => document.getElementById(id);
const orders = [...document.querySelectorAll("#orders button")];
const records = [
  [
    6455684,
    "76e4dca2972e75eb5118840729b6a3e5166fcdfa77d8441f0bc3e69edbf2b6db"
  ],
  [
    6455685,
    "632126864b55bfd077076874717f392e2413cf387e1a518ba6eb679cc7f38555"
  ],
  [
    6455686,
    "08c2ab394682eef12d97ee29044e8ba3fc5ba92eca9b3dba58e6e290f2429d7c"
  ]
];
const decisions = [
  ["Order declined", "The price and merchant match, but this is a different report. The vault keeps the permission available."],
  ["2 XLM paid", "The order matches. The vault consumes the permission and transfers 2 XLM to the merchant."],
  ["Retry declined", "The permission has already been used. The agent cannot pay twice with it."],
];

function replay(i) {
  const [ledger, tx] = records[i];
  orders.forEach((button, index) => button.setAttribute("aria-pressed", String(i === index)));
  byId("label").textContent = i === 1 ? "Approved · 2 XLM" : "Denied · 0 XLM";
  byId("label").dataset.stop = String(i !== 1);
  byId("decision").textContent = decisions[i][0];
  byId("reason").textContent = decisions[i][1];
  byId("receipt").href = "https://stellar.expert/explorer/testnet/tx/" + tx;
  byId("receipt").textContent = "Inspect ledger " + ledger + " ↗";
}
orders.forEach((button, i) => button.addEventListener("click", () => replay(i)));
replay(0);

function compare() {
  const cap = byId("limit").valueAsNumber;
  const remaining = cap - 5;
  byId("cap").textContent = cap + " XLM";
  byId("jobs").textContent = remaining < 5 ? "Archive request held" : "All four requests fit";
  byId("cost").textContent = remaining < 5
    ? "After three calls, " + remaining + " XLM remains. The team must review the 5 XLM request."
    : "The agent spends 10 XLM. No manual review is needed. Remaining budget is " + (remaining - 5) + " XLM.";
}
byId("limit").addEventListener("input", compare);
compare();

byId("sign").addEventListener("click", async () => {
  const status = byId("status");
  try {
    const available = await window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable?.();
    status.textContent = available
      ? "A platform authenticator is available. Approve a Testnet order with your device."
      : "This browser did not report a built-in authenticator. You can still inspect the Testnet trial.";
    if (available) {
      const link = document.createElement("a");
      link.href = "live.html#device";
      link.textContent = "Use a device passkey";
      status.append(" ", link);
    }
  } catch {
    status.textContent = "The browser could not check platform support.";
  }
});

byId("live").addEventListener("click", async () => {
  const hash = "61297337db8eba878496e779f21e51a66dd9d5f9db8e4da146fed24e8c37e0eb";
  const button = byId("live");
  const status = byId("ledger");
  button.disabled = true;
  status.textContent = "Reading Stellar Testnet…";
  try {
    const response = await fetch("https://horizon-testnet.stellar.org/transactions/" + hash, {
      cache: "no-store", redirect: "error", credentials: "omit", signal: AbortSignal.timeout(12000),
    });
    if (!response.ok) throw Error();
    const row = await response.json();
    status.textContent = row.hash === hash && row.successful === true && row.ledger === 6506493
      ? "Horizon confirmed the transaction hash and success in ledger 6506493."
      : "The network response differs from the recorded transaction.";
  } catch {
    status.textContent = "Horizon unavailable. Use the signed receipt bundle linked in the README.";
  } finally {
    button.disabled = false;
  }
});

// Preserve links to individual experiments even when their group starts closed.
function revealExperiment() {
  const target = byId(location.hash.slice(1));
  if (!target) return;
  let details = target.closest("details");
  if (!details) return;
  while (details) {
    details.open = true;
    details = details.parentElement.closest("details");
  }
  target.scrollIntoView();
}
window.addEventListener("hashchange", revealExperiment);
revealExperiment();
