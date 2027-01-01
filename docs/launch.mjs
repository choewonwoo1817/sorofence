import {launch, SubmissionRejected, TransactionFailed} from "./live.mjs";
import {createDevice, confirmOrder, DeviceError, DeviceCancelledError} from "./passkey.mjs";

const el = id => document.getElementById(id);
const buttons = [...document.querySelectorAll("[data-item]")];
let item;
let running = false;
function selectReport(choice) {
  item = choice.dataset.item;
  for (const b of buttons) b.setAttribute("aria-pressed", String(b === choice));
  el("selection").textContent = "Selected · " + choice.textContent;
}
selectReport(buttons.find(b => b.getAttribute("aria-pressed") === "true"));
for (const choice of buttons) {
  choice.onclick = () => {
    if (!running) selectReport(choice);
  };
}
function report(label, hash, ledger, vault) {
  el("run-status").dataset.stage = label;
  el("run-status").textContent = label;
  if (vault) el("detail").textContent = "Vault · " + vault;
  if (!hash) return;
  const url = "https://horizon-testnet.stellar.org/transactions/" + hash + "/operations";
  el("pending").hidden = !!ledger;
  if (!ledger) {
    el("pending").href = url;
    return;
  }
  const row = document.createElement("li");
  const link = document.createElement("a");
  link.href = url;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = label + " · " + ledger + " ↗";
  row.append(link);
  el("trail").append(row);
}
async function run(useDevice, withSession = false) {
  if (running) return;
  running = true;
  let paid = false;
  let lookups = 0;
  let issuingSession = withSession;
  const pendingLink = el("pending");
  if (!pendingLink.hidden && pendingLink.hasAttribute("href")) {
    const row = document.createElement("li");
    const link = document.createElement("a");
    link.href = pendingLink.href;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = el("run-status").dataset.stage + " · " + link.pathname.split("/")[2].slice(0, 12) + " ↗";
    row.append(link);
    el("unresolved").append(row);
    el("previous").hidden = false;
  }
  pendingLink.hidden = true;
  pendingLink.removeAttribute("href");
  el("approval").hidden = true;
  el("approval").removeAttribute("href");
  el("trail").replaceChildren();
  el("orders").hidden = true;
  el("orders").open = false;
  el("chosen").textContent = "";
  el("alternate").textContent = "";
  el("detail").textContent = "Starting a fresh vault for " + item + ".";
  const active = el(withSession ? "session" : useDevice ? "device" : "start");
  active.setAttribute("aria-busy", "true");
  const controls = [...buttons, el("start"), el("device"), el("session")];
  for (const b of controls) b.disabled = true;
  report(useDevice ? "Create a new Testnet passkey" : "Loading the SDK");
  try {
    if (!window.StellarSdk) throw Error("SDK unavailable");
    const device = useDevice ? await createDevice(sign => issuingSession
      ? confirmOrder(el("confirm"), "15 min session", report, sign, "0.02 test XLM total")
      : confirmOrder(el("confirm"), item, report, sign)) : null;
    await launch(window.StellarSdk, item, (label, hash, ledger, vault, paymentConfirmed) => {
      if (ledger && label === "Session approved") issuingSession = false;
      if (ledger && label === "Lookup paid · 0.01 XLM") lookups++;
      if (paymentConfirmed) paid = true;
      report(label, hash, ledger, vault);
      if (device && ledger && label === "Approve " + item) {
        el("approval").href = "https://horizon-testnet.stellar.org/transactions/" + hash;
        el("approval").hidden = false;
      }
    }, device, (chosen, alternate) => {
      el("chosen").textContent = chosen.json + "\n\n" + chosen.hex;
      el("alternate").textContent = alternate.json + "\n\n" + alternate.hex;
      el("orders").hidden = false;
    }, withSession);
    el("run-status").textContent = withSession
      ? "2 lookups + 1 report · 1.52 test XLM" : "1 of 3 paid · 1.5 XLM";
    el("start").textContent = "Start another Testnet run";
  } catch (error) {
    console.warn("Testnet run stopped", error.name, String(error.message).split("\n")[0].slice(0,160));
    el("run-status").textContent = "Run incomplete";
    if (!window.StellarSdk) {
      el("detail").textContent = "The Stellar SDK did not load. Reload the page before starting.";
    } else if (error instanceof TransactionFailed) {
      const pending = el("pending");
      pending.hidden = true;
      if (pending.hasAttribute("href")) {
        const row = document.createElement("li");
        const link = document.createElement("a");
        link.href = pending.href;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "Failed transaction ↗";
        row.append(link);
        el("trail").append(row);
        pending.removeAttribute("href");
      }
      el("detail").textContent = "Testnet confirmed a failed transaction. Check the receipt below.";
    } else if (error instanceof SubmissionRejected) {
      el("pending").hidden = true;
      el("pending").removeAttribute("href");
      el("detail").textContent = "Testnet did not accept the transaction. Earlier receipts are listed below.";
    } else if (error instanceof DeviceError) {
      el("detail").textContent = error.message;
    } else if (useDevice && ["NotSupportedError", "SecurityError", "InvalidStateError"].includes(error.name)) {
      el("detail").textContent = "This device cannot use a passkey here. Open the HTTPS page directly or start a free Testnet run.";
    } else if (error instanceof DeviceCancelledError) {
      el("detail").textContent = lookups
        ? "Report approval cancelled. No report paid. Earlier lookups remain settled."
        : "Approval ended without payment. Select “" + active.textContent + "” to start a new run.";
    } else {
      const stage = el("run-status").dataset.stage;
      el("detail").textContent = (paid ? "Payment confirmed. The retry check did not finish. " : "Stopped at “" + stage + "”. ") +
        (el("pending").hidden ? "" : "Check the pending receipt before restarting. ") +
        "Replay is available without Testnet.";
    }
    if (lookups) el("detail").textContent += " Confirmed lookups: " + lookups + " × 0.01 test XLM.";
    el("start").textContent = "Start a new Testnet run";
  } finally {
    running = false;
    active.removeAttribute("aria-busy");
    el("confirm").hidden = true;
    for (const b of controls) b.disabled = false;
  }
}
el("start").onclick = () => run(false);
el("device").onclick = () => run(true);
el("session").onclick = () => run(true, true);
