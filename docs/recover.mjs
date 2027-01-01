import {workerRecords} from "./worker-records.mjs";

// The lookup starts with the owner's registration, never a worker transaction hash.
const horizon = "https://horizon-testnet.stellar.org";
const grantId = "64f305fd6375a92838990f381e5c60c7ec60123221e284c919ae69d55da45e8d";
const vault = "CAAYS2NXSDL44MSHLVHNMK5PCQYWDFI2WEBV2WAH4MWM5EH4KWOQS5BR";
const owner = "GDB3INS5UO2KURT3EFJVXMJ4QMAR7WHUIPQC365Z32ZPM6ERFKVU7PMM";
const id = /^[a-f0-9]{64}$/;
const method = (sdk, name) => sdk.nativeToScVal(name, {type:"symbol"}).toXDR("base64");
const values = op => op.parameters?.map(p => p.value) || [];

function requireMatch(ok) {
  if (!ok) throw Error("Incomplete or inconsistent payment evidence");
}

async function read(url) {
  const response = await fetch(url, {credentials:"omit", cache:"no-store", redirect:"error",
    signal:AbortSignal.timeout(12000)});
  if (!response.ok) throw Error("Receipt unavailable");
  return response.json();
}

const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");

// This verifier handles direct, single-signer Soroban calls on Testnet.
// Horizon supplies the ledger outcome. The source signature binds the invocation.
async function signedCall(sdk, op, get) {
  requireMatch(id.test(op.transaction_hash) && op.transaction_successful === true &&
    op.type === "invoke_host_function");
  const tx = await get(horizon + "/transactions/" + op.transaction_hash);
  const envelope = new sdk.Transaction(tx.envelope_xdr, sdk.Networks.TESTNET);
  const result = sdk.xdr.TransactionResult.fromXDR(tx.result_xdr, "base64");
  const [operation] = envelope.operations;
  const call = operation?.func?.invokeContract;
  const hash = envelope.hash();
  requireMatch(tx.successful === true && tx.hash === op.transaction_hash && hex(hash) === tx.hash &&
    tx.operation_count === 1 && envelope.operations.length === 1 && call && !operation.source &&
    tx.source_account === op.source_account && tx.fee_account === tx.source_account &&
    envelope.source === tx.source_account && envelope.signatures.length === 1 &&
    sdk.Keypair.fromPublicKey(envelope.source).verify(hash, envelope.signatures[0].signature) &&
    Number.isSafeInteger(tx.ledger) && tx.ledger > 0 && result.result.type === "txSuccess" &&
    result.feeCharged.toString() === tx.fee_charged && result.feeCharged >= 0n &&
    Number.isSafeInteger(Number(tx.fee_charged)));
  const fields = values(op);
  const signed = [sdk.Address.fromScAddress(call.contractAddress).toScVal().toXDR("base64"),
    method(sdk, call.functionName.toString()), ...call.args.map(arg => arg.toXDR("base64"))];
  requireMatch(fields.length === signed.length && signed.every((v, i) => v === fields[i]));
  return tx;
}

async function sellerCalls(get, seller, cursor, expected) {
  const calls = [];
  // Cap the read workload. A stalled cursor or truncated scan is never a negative receipt.
  for (let page = 0; page < 10; page++) {
    const url = horizon + "/accounts/" + seller + "/operations?order=asc&limit=200&cursor=" + cursor;
    const ops = (await get(url))._embedded.records;
    requireMatch(Array.isArray(ops) && ops.length <= 200);
    for (const op of ops) {
      const fields = values(op);
      if (fields[0] !== expected[0] || fields[1] !== expected[1] || fields[5] !== expected[5]) continue;
      if (expected.length !== fields.length || !expected.every((v, i) => fields[i] === v)) {
        // A refused wrong-item request can precede the approved item.
        requireMatch(op.asset_balance_changes === null);
        continue;
      }
      calls.push(op);
    }
    if (ops.length < 200) return calls;
    const next = ops.at(-1).paging_token;
    requireMatch(/^\d+$/.test(next) && BigInt(next) > BigInt(cursor));
    cursor = next;
  }
  throw Error("Seller history incomplete");
}

// Recover an exact-price native payment, without assuming a particular retry count.
export async function lookupPayment(sdk, {grantId, vault, owner}, get = read) {
  requireMatch(id.test(grantId));
  const grants = (await get(horizon + "/transactions/" + grantId + "/operations"))._embedded.records;
  const [grant] = grants;
  requireMatch(grants.length === 1 && grant.transaction_hash === grantId && /^\d+$/.test(grant.id) &&
    grant.source_account === owner && grant.parameters.length === 9);
  const registration = await signedCall(sdk, grant, get);
  const [contract, fn, cap, agent, merchant, token, price, expiry, intent] = values(grant);
  const decode = x => sdk.xdr.ScVal.fromXDR(x, "base64");
  const address = x => sdk.Address.fromScVal(decode(x)).toString();
  const seller = address(merchant);
  const amount = sdk.scValToNative(decode(price));
  const last = sdk.scValToNative(decode(expiry));
  requireMatch(address(contract) === vault && fn === method(sdk, "register_capability") &&
    address(token) === sdk.Asset.native().contractId(sdk.Networks.TESTNET) &&
    typeof amount === "bigint" && amount > 0n && Number.isSafeInteger(last) &&
    /^G[A-Z2-7]{55}$/.test(seller));
  const expected = [contract, method(sdk, "spend_with_capability"), agent, merchant, price, cap, intent];
  const calls = await sellerCalls(get, seller, grant.id, expected);
  const expectedAmount = (amount / 10000000n) + "." + (amount % 10000000n).toString().padStart(7, "0");
  requireMatch(calls.length > 0 && calls.length <= 20 &&
    new Set(calls.map(op => op.transaction_hash)).size === calls.length);
  const receipts = [];
  for (const op of calls) {
    const tx = await signedCall(sdk, op, get);
    const changes = op.asset_balance_changes;
    const move = changes?.[0];
    requireMatch(tx.ledger >= registration.ledger && (changes === null ||
      (tx.ledger <= last && Array.isArray(changes) && changes.length === 1 &&
       move.type === "transfer" && move.asset_type === "native" && move.from === vault &&
       move.to === seller && move.amount === expectedAmount)));
    receipts.push({hash:tx.hash, ledger:tx.ledger, paid:changes !== null,
      source:tx.source_account, fee:Number(tx.fee_charged)});
  }
  requireMatch(receipts.filter(r => r.paid).length === 1);
  return {receipts, amount, seller, last};
}

// Only the published two-worker experiment promises two fee payers in one ledger.
export async function recover(sdk, get = read) {
  const {receipts, amount, last} = await lookupPayment(sdk, {grantId, vault, owner}, get);
  requireMatch(amount === 15000000n && receipts.length === 2 &&
    receipts[0].source !== receipts[1].source && receipts[0].ledger === receipts[1].ledger &&
    receipts[0].ledger <= last);
  return receipts;
}

// Compare only after discovery. An absent transfer on its own cannot identify the winning call.
export function checkReplay(receipts, archive) {
  const calls = archive.slice(2);
  requireMatch(calls.length === 2 && receipts.length === 2 &&
    new Set(calls.map(call => call.hash)).size === 2 &&
    new Set(receipts.map(row => row.hash)).size === 2 &&
    calls.every(call => receipts.some(row => row.hash === call.hash && row.ledger === call.ledger &&
      row.source === call.source_account && String(row.fee) === call.fee_charged &&
      row.paid === (call.asset_balance_changes !== null))));
}

function mount() {
  const el = name => document.getElementById(name);
  const button = el("recover-race");
  const saved = el("saved-race");
  const status = el("race-status");
  const rows = el("race-rows");
  async function display(useArchive) {
    if (button.disabled || saved.disabled) return;
    const active = useArchive ? saved : button;
    button.disabled = saved.disabled = true;
    active.setAttribute("aria-busy", "true");
    rows.replaceChildren();
    status.textContent = useArchive ? "Checking the saved trial digest…" :
      "Looking up the seller from the grant and matching both calls…";
    try {
      // Read the pinned file only after live discovery, or on an explicit archive request.
      const live = useArchive ? null : await recover(window.StellarSdk);
      const archive = await workerRecords("worker-race.json");
      if (live) checkReplay(live, archive);
      const receipts = live ?? archive.slice(2).map(row => ({
        hash:row.hash, ledger:row.ledger, fee:Number(row.fee_charged),
        paid:row.asset_balance_changes !== null,
      }));
      for (const {hash, paid, fee} of receipts) {
        const link = document.createElement("a");
        link.href = horizon + "/transactions/" + hash + "/operations";
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = hash.slice(0, 8) + " ↗";
        const tr = rows.insertRow();
        tr.insertCell().append(link);
        tr.insertCell().textContent = useArchive ? "Saved" : "Success";
        tr.insertCell().textContent = fee.toLocaleString("en-US");
        tr.insertCell().textContent = paid ? "1.5 XLM" : "0 XLM";
      }
      const source = useArchive ? "Saved trial · SHA-256 matched. No live lookup." : "Matched on Horizon.";
      status.textContent = source + " Ledger " + receipts[0].ledger + " · Two calls succeeded. Only one paid.";
    } catch {
      rows.replaceChildren();
      status.textContent = useArchive ? "Could not verify the saved trial. Check the receipt files." :
        "Payment status unknown. Do not pay again. Retry the lookup or view saved receipts.";
    } finally {
      button.disabled = saved.disabled = false;
      active.removeAttribute("aria-busy");
      if (!useArchive) button.textContent = "Check again";
    }
  }
  button.addEventListener("click", () => display(false));
  saved.addEventListener("click", () => display(true));
}

if (typeof document !== "undefined") mount();
