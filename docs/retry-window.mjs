// Order labels come from the buyer's descriptions. Transfer logs alone cannot identify a retry.
export function compareWindow({network, receipts}, seconds) {
  if (!Number.isInteger(seconds) || seconds < 0 || seconds > 60) throw new RangeError("Invalid window");
  if (network !== "Base" || receipts.length !== 7 || new Set(receipts.map(r => r.tx)).size !== 7) {
    throw new Error("Expected seven distinct Base payments");
  }
  const timer = {caught:0, held:0};
  const key = {caught:0, held:0};
  for (const [i, row] of receipts.entries()) {
    if (!row.tx || !row.order || !row.source || !row.recipient ||
        !Number.isSafeInteger(row.micros) || row.micros <= 0 || !Number.isSafeInteger(row.timestamp) ||
        (i > 0 && row.timestamp < receipts[i - 1].timestamp)) {
      throw new Error("Expected complete payments in time order");
    }
    const previous = receipts.slice(0, i);
    const retry = previous.some(p => p.source === row.source && p.order === row.order);
    const outcome = retry ? "caught" : "held";
    const seller = previous.filter(p => p.recipient === row.recipient);
    if (seller.some(p => p.micros === row.micros && row.timestamp - p.timestamp <= seconds)) timer[outcome]++;
    if (seller.some(p => p.order === row.order)) key[outcome]++;
  }
  return {timer, key};
}

async function load() {
  const el = id => document.getElementById(id);
  const slider = el("retry-seconds");
  const output = el("retry-result");
  function openReplay() {
    if (location.hash === "#retry-window") el("retry-window").open = true;
  }
  window.addEventListener("hashchange", openReplay);
  openReplay();
  try {
    const response = await fetch("buyer-retry.json", {credentials:"omit", redirect:"error"});
    if (!response.ok) throw new Error("Payments unavailable");
    const data = await response.json();
    function update() {
      const seconds = slider.valueAsNumber;
      const {timer, key} = compareWindow(data, seconds);
      el("retry-duration").textContent = seconds + " s";
      slider.setAttribute("aria-valuetext", seconds + (seconds === 1 ? " second" : " seconds"));
      el("timer-caught").textContent = timer.caught;
      el("timer-held").textContent = timer.held;
      el("key-caught").textContent = key.caught;
      el("key-held").textContent = key.held;
      output.textContent = timer.held ? "The timer catches the retry but also holds a new order." :
        timer.caught ? "Both rules catch only the retry in this sample." :
        "The timer misses the retry. The order key catches it.";
    }
    update();
    slider.disabled = false;
    slider.oninput = update;
  } catch {
    output.textContent = "Replay unavailable. Follow the link below to inspect the payments.";
  }
}

if (typeof document !== "undefined") load();
