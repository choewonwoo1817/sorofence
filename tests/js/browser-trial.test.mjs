import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {gunzipSync} from "node:zlib";
import {loadDesk, simulateDesk, loadWeather, compareDesk, matchesReceipt} from "../../docs/desk.mjs";
import {verifyWeatherApproval} from "../../docs/approval.mjs";
import {comparisonCalls, matchesOperation, matchesSession} from "../../docs/order.js";
import {createHash} from "node:crypto";
import * as S from "@stellar/stellar-sdk";
import {DeviceCancelledError, confirmOrder} from "../../docs/passkey.mjs";
import {SubmissionRejected, routePurchase, restoreTransaction, retryRead, decision, order, orderCommitment, wasm, fund, prepare, settle} from "../../docs/live.mjs";

const read = name => readFileSync(new URL("../../" + name, import.meta.url));
test("missing the sign button gives one retry for the same order without signing automatically", async t => {
  t.mock.timers.enable({apis:["setTimeout"]});
  const stages = [];
  let scrolls = 0;
  const button = {focus() {}, scrollIntoView() { scrolls++; }};
  let calls = 0;
  const result = confirmOrder(button, "archive", stage => stages.push(stage), () => ++calls);
  t.mock.timers.tick(60000);
  await Promise.resolve();
  assert.equal(calls, 0);
  assert.equal(button.textContent, "Retry signing archive · 1.5 test XLM");
  button.onclick();
  assert.equal(await result, 1);
  assert.equal(scrolls, 2);
  assert.deepEqual(stages.slice(-2), ["Confirm on your device", "Verifying signed authorization"]);
  for (const name of ["TimeoutError", "AbortError"]) {
    const network = new DOMException("Timed out", name);
    assert.ok(!(network instanceof DeviceCancelledError));
    const request = confirmOrder(button, "archive", () => {}, async () => { throw network; });
    await button.onclick();
    await button.onclick();
    await assert.rejects(request, error => error instanceof DeviceCancelledError && error.cause === network);
  }
  assert.equal(button.onclick, null);
  assert.ok(button.hidden);
});

test("device cancellation followed by a missed retry cleans up the prompt", async t => {
  t.mock.timers.enable({apis:["setTimeout"]});
  const button = {focus() {}};
  const result = confirmOrder(button, "market-intel", () => {}, () => {
    throw new DOMException("Cancelled", "NotAllowedError");
  });
  await button.onclick();
  assert.match(button.textContent, /^Retry signing market-intel/);
  t.mock.timers.tick(30000);
  await assert.rejects(result, error => error instanceof DeviceCancelledError && error.message === "Approval expired");
  assert.equal(button.onclick, null);
  assert.ok(button.hidden);
});

test("live browser SDK and vault match the locked inputs", () => {
  const sdk = read("docs/assets/stellar-sdk.min.js");
  assert.deepEqual(sdk, read("node_modules/@stellar/stellar-sdk/dist/stellar-sdk.min.js"));
  const sri = createHash("sha384").update(sdk).digest("base64");
  assert.ok(read("docs/live.html").toString().includes("sha384-" + sri));
  assert.ok(read("docs/index.html").toString().includes("sha384-" + sri));
  assert.equal(wasm, JSON.parse(read("deploy/release.json")).policy.wasm_sha256);
});

test("comparison page reconstructs the owner grant and all eight signed spend calls", () => {
  const table = read("docs/index.html").toString().split('<section id="comparison">')[1].split("</section>")[0];
  const seller = table.match(/data-seller="([^"]+)"/)[1];
  const grant = table.match(/id="grant-record" href="[^"]+\/([a-f0-9]+)"/)[1];
  const rows = Array.from(table.matchAll(/data-vault="([^"]+)" data-paid="([^"]+)" href="[^"]+\/([a-f0-9]+)"/g),
    ([,vault,paid,hash]) => ({vault,paid,hash}));
  const calls = comparisonCalls(S, rows, seller, grant);
  const records = JSON.parse(gunzipSync(read("docs/payment-identifier-xdr.json.gz")));
  assert.equal(calls.length, 9);
  for (const call of calls) {
    const record = records.find(r => r.txHash === call.hash);
    const tx = S.TransactionBuilder.fromXDR(record.envelopeXdr, S.Networks.TESTNET);
    assert.equal(Buffer.from(tx.hash()).toString("hex"), call.hash);
    const fn = tx.operations[0].func.invokeContract;
    const args = [S.xdr.ScVal.scvAddress(fn.contractAddress), S.xdr.ScVal.scvSymbol(fn.functionName), ...fn.args];
    const op = {transaction_hash:call.hash, transaction_successful:true, source_account:tx.source,
      type:"invoke_host_function", parameters:args.map(a => ({value:a.toXDR("base64")})),
      asset_balance_changes:call.paid === "0" ? null : [{type:"transfer", asset_type:"native",
        from:call.vault, to:seller, amount:"1.5000000"}]};
    assert.equal(matchesOperation(call, [op]), true, call.hash);
    assert.equal(matchesOperation(call, [{...op, parameters:op.parameters.slice(0,-1)}]), false);
    assert.equal(matchesOperation(call, [{...op, asset_balance_changes:[]}]), call.paid === "0");
  }
});

test("only the chosen report matches and spent amounts agree with decisions", () => {
  const first = order("archive", "seller", "order");
  const chosen = orderCommitment(S, "archive", "seller", "order");
  const alternate = orderCommitment(S, "market-intel", "seller", "order");
  assert.equal(chosen.json, first);
  assert.deepEqual(JSON.parse(first), {...JSON.parse(alternate.json), resource:"archive"});
  assert.notEqual(chosen.hex, alternate.hex);
  for (const {json, digest, hex} of [chosen, alternate]) {
    assert.equal(hex, createHash("sha256").update(json, "utf8").digest("hex"));
    assert.equal(hex, Buffer.from(digest).toString("hex"));
  }
  assert.notEqual(first, order("market-intel", "seller", "order"));
  assert.notEqual(first, order("archive", "seller", "new"));
  assert.throws(() => order("other", "seller", "order"));
  const receipt = {approved:true, reason:0, spent_today:15000000n};
  assert.match(decision(receipt,1), /1.5 XLM/);
  assert.throws(() => decision(receipt,0));
  assert.throws(() => decision(receipt,2));
  assert.throws(() => decision({...receipt,spent_today:0n},1));
});

const noDelay = async () => {};
test("funding backs off after a rate limit and stops on a permanent error", async () => {
  let calls = 0;
  const delays = [];
  await fund("test", async () => ++calls === 1 ? {status:429} : {ok:true}, ms => delays.push(ms));
  assert.deepEqual(delays, [1000]);
  await assert.rejects(fund("test", async () => { calls++; return {status:400}; }, noDelay));
  assert.equal(calls, 3);
});

test("only explicit retry permits resending the same transaction, polling tolerates outages", async () => {
  const signed = {};
  let submits = 0, polls = 0;
  const rpc = {
    async sendTransaction(tx) {
      assert.equal(tx, signed);
      return {hash:"id", status:++submits === 1 ? "TRY_AGAIN_LATER" : "PENDING"};
    },
    async getTransaction(id) {
      assert.equal(id, "id");
      if (++polls === 1) throw Object.assign(Error(), {response:{status:503}});
      if (polls === 2) return {status:"NOT_FOUND"};
      return {status:"SUCCESS", ledger:12, returnValue:42};
    },
  };
  assert.deepEqual(await settle(rpc, signed, "id", noDelay), {key:"id", ledger:12, value:42});
  assert.deepEqual([submits,polls], [2,3]);
  rpc.sendTransaction = async () => { submits++; throw Error("timeout"); };
  assert.deepEqual(await settle(rpc, signed, "id", noDelay), {key:"id", ledger:12, value:42});
  assert.deepEqual([submits, polls], [3, 4]);
});

test("only a confirmed refusal clears the pending transaction link", async () => {
  const send = async status => settle({
    sendTransaction:async () => ({hash:"id", status}),
  }, {}, "id", noDelay);
  await assert.rejects(send("ERROR"), SubmissionRejected);
  await assert.rejects(send("TRY_AGAIN_LATER"), SubmissionRejected);
  await assert.rejects(send("UNKNOWN"), error => !(error instanceof SubmissionRejected));
  let sends = 0;
  const lostReply = async () => { sends++; throw Error("timeout"); };
  for (const record of [{status:"NOT_FOUND"}, {status:"SUCCESS", ledger:10, txHash:"other"},
      {status:"SUCCESS"}, {status:"FAILED", ledger:10, txHash:"other"}]) {
    await assert.rejects(settle({sendTransaction:lostReply, getTransaction:async () => record}, {}, "id", noDelay),
      error => !(error instanceof SubmissionRejected) && error.message !== "Transaction failed");
  }
  assert.equal(sends, 4);
});

test("retry limits and archived-entry simulation are bounded", async () => {
  let attempts = 0;
  await assert.rejects(settle({
    async sendTransaction() { attempts++; return {hash:"id", status:"TRY_AGAIN_LATER"}; },
  }, {}, "id", noDelay), /TRY_AGAIN_LATER/);
  assert.equal(attempts, 3);
  attempts = 0;
  const archived = {transactionData:{}, restorePreamble:{transactionData:{}}};
  await assert.rejects(prepare(S, {simulateTransaction:async () => archived},
    async () => ({}), async () => { attempts++; }, null, noDelay), /still archived/);
  assert.equal(attempts, 1);
});
test("Firefox and Safari network messages only retry bounded reads", async () => {
  for (const msg of ["NetworkError when attempting to fetch resource.", "Load failed"]) {
    let n = 0;
    assert.equal(await retryRead(() => {
      if (++n === 1) throw new TypeError(msg);
      return n;
    }, noDelay), 2);
  }
  let n = 0;
  await assert.rejects(retryRead(() => {
    n++;
    throw Object.assign(new Error("Load failed"), {status:403});
  }, noDelay), /Load failed/);
  assert.equal(n, 1);
});

test("restore once, reload the account sequence, then retry only simulation reads", async () => {
  const buyer = S.Keypair.random().publicKey();
  const contract = new S.Contract(S.StrKey.encodeContract(Buffer.alloc(32, 8)));
  const source = n => new S.Account(buyer, String(n));
  const fresh = {transactionData:new S.SorobanDataBuilder(), _parsed:true, result:{auth:[]}};
  const preamble = {transactionData:new S.SorobanDataBuilder(), minResourceFee:"12345"};
  let builds = 0, restores = 0, calls = 0, approvals = 0;
  const rpc = {async simulateTransaction() {
    calls++;
    if (calls === 1) return {...fresh, restorePreamble:preamble};
    if (calls === 2 || calls === 4) throw Error("503");
    return fresh;
  }};
  const ready = await prepare(S, rpc, () =>
    new S.TransactionBuilder(source(++builds), {networkPassphrase:S.Networks.TESTNET, fee:"10000"})
      .addOperation(contract.call("read")).setTimeout(300).build(),
    async request => {
      const tx = restoreTransaction(S, source(1), request);
      assert.equal(tx.operations[0].type, "restoreFootprint");
      assert.equal(tx.sequence, "2");
      assert.equal(tx.fee, "22345");
      restores++;
    },
    async (tx, sim) => { assert.equal(sim, fresh); approvals++; return tx; }, noDelay);
  assert.equal(ready.sequence, "3");
  assert.deepEqual([builds, restores, calls, approvals], [2, 1, 5, 1]);
});


test("daily sessions never authorize a new seller or a report", () => {
  const terms = {seller:"desk", approvedSeller:"desk", price:100000n, spent:100000n,
    now:90, expires:100, paused:false, blocked:false};
  assert.equal(routePurchase(terms), "session");
  for (const update of [{seller:"other"}, {price:15000000n}, {spent:100001n}, {now:100}]) {
    assert.equal(routePurchase({...terms, ...update}), "approval");
  }
  for (const update of [{blocked:true}, {paused:true}, {spent:-1n}, {price:0n}, {price:1}]) {
    assert.equal(routePurchase({...terms, ...update}), "stop");
  }
});

test("the receipt panel follows one budget release and one direct payment", () => {
  const rows = JSON.parse(gunzipSync(read("docs/session-xdr.json.gz")));
  const addr = i => S.Address.fromScVal(S.xdr.TransactionMeta.fromXDR(rows[i].resultMetaXdr, "base64")
    .v4.sorobanMeta.returnValue).toString();
  const token = {type:"transfer", asset_code:"USDC", amount:"0.0010000",
    asset_issuer:"GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"};
  const merchant = read("docs/approved-orders.csv").toString().split("\n")[1].split(",")[2];
  const changes = [[{...token, from:addr(3), to:addr(2)}], [], [{...token, from:addr(2), to:merchant}]];
  [9, 10, 12].forEach((row, i) => {
    const operation = {transaction_hash:rows[row].txHash, type:"invoke_host_function",
      transaction_successful:true, asset_balance_changes:changes[i]};
    assert.equal(matchesSession(i, [operation]), true);
    const missing = {...operation};
    delete missing.asset_balance_changes;
    assert.equal(matchesSession(i, [missing]), false);
    if (i === 1) assert.equal(matchesSession(i, [{...operation, asset_balance_changes:null}]), true);
    assert.equal(matchesSession(i, [{...operation, asset_balance_changes:[token]}]), false);
    assert.equal(matchesSession(i, [{...operation, transaction_successful:false}]), false);
  });
});

test("the buyer desk matches 27 signed records, rejects incomplete results and links the right receipts", async () => {
  const bytes = read("docs/desk.json.gz");
  const rows = await loadDesk(bytes);
  const page = read("docs/index.html").toString();
  const desk = page.split('<section id="desk">')[1].split("</section>")[0];
  const links = [...desk.matchAll(/data-row="(\d+)" href="https:\/\/horizon-testnet\.stellar\.org\/transactions\/([a-f0-9]+)\/operations"/g)];
  assert.deepEqual(links.map(link => Number(link[1])).sort((a, b) => a-b), [16,18,19,20,21,22,23,25,26]);
  for (const [, index, hash] of links) assert.equal(hash, rows[index].txHash);
  const records = new Map(rows.map(r => [r.txHash, {
    hash:r.txHash, successful:true, ledger:r.ledger, envelope_xdr:r.envelopeXdr, result_xdr:r.resultXdr,
  }]));
  const fetchRecord = async url => records.get(url.split("/").pop());
  const progress = [];
  assert.equal(await compareDesk(rows, fetchRecord, n => progress.push(n)), true);
  assert.equal(progress.at(-1), 27);
  const payment = records.get(rows[19].txHash);
  for (const key of Object.keys(payment)) {
    assert.equal(matchesReceipt(rows[19], {...payment, [key]:null}), false);
  }
  records.delete(rows[26].txHash);
  assert.equal(await compareDesk(rows, fetchRecord, () => {}), false);
  await assert.rejects(compareDesk(rows, async () => {throw Error("offline");}, () => {}), /offline/);
  bytes[0] ^= 1;
  await assert.rejects(loadDesk(bytes), /bundle differs/);
});

test("external order links include the owner grant, three decisions and the seller payment", async () => {
  const bytes = read("docs/weather-checkout.json.gz");
  const signed = JSON.parse(read("docs/desk-approval.json"));
  const rows = await loadWeather(bytes, S, signed);
  const page = read("docs/index.html").toString().split('<section id="weather">')[1].split("</section>")[0];
  const links = [...page.matchAll(/data-row="(\d+)" href="https:\/\/horizon-testnet\.stellar\.org\/transactions\/([a-f0-9]+)\/operations"/g)];
  assert.deepEqual(links.map(link => Number(link[1])), [3,4,5,6,7]);
  assert.equal(rows.length, 8);
  for (const [, index, hash] of links) assert.equal(hash, rows[index].txHash);
  assert.ok(rows[7].ledger > rows[6].ledger && rows[7].envelopeXdr && rows[7].resultXdr);
  const grant = rows[3];
  const live = {successful:true, hash:grant.txHash, ledger:grant.ledger, envelope_xdr:grant.envelopeXdr,
    result_xdr:grant.resultXdr, created_at:new Date(Number(grant.createdAt) * 1000).toISOString()};
  assert.equal(matchesReceipt(grant, live), true);
  assert.equal(matchesReceipt(grant, {...live, created_at:undefined}), false);
  assert.equal(matchesReceipt(grant, {...live, created_at:new Date(signed.payload.expires * 1000).toISOString()}), false);
  bytes[0] ^= 1;
  await assert.rejects(loadWeather(bytes, S, signed), /bundle differs/);
});

test("the desk signature binds the complete Seoul quote and is checked at grant creation", () => {
  const signed = JSON.parse(read("docs/desk-approval.json"));
  const {checkout, records} = JSON.parse(gunzipSync(read("docs/weather-checkout.json.gz")));
  const verify = (approval, grant = records[3]) => verifyWeatherApproval(S, approval, checkout, grant);
  const {issued, expires, quote} = signed.payload;
  for (const at of [issued, expires - 1]) {
    assert.equal(verify(signed, {...records[3], createdAt:String(at)}), at);
  }
  for (const at of [issued - 1, expires]) {
    assert.throws(() => verify(signed, {...records[3], createdAt:String(at)}), /validity window/);
  }
  for (const change of [{url:checkout.offers[1].resource.url}, {method:"POST"}, {order_id:"other"},
    {quote:{...quote, amount:"10001"}}, {quote:{...quote, extra:{areFeesSponsored:false}}}, {other:true}]) {
    assert.throws(() => verify({...signed, payload:{...signed.payload, ...change}}), /Approval terms/);
  }
  assert.throws(() => verify({...signed, signature:"00".repeat(64)}), /Approval signature/);
  assert.throws(() => verify({...signed, payload:{...signed.payload, issued:issued - 1, expires:expires - 1}}),
    /Approval signature/);
  assert.throws(() => verify({...signed, payload:{...signed.payload, expires:expires + 1}}), /validity window/);
});

test("grant ID and order hash must match the actual owner registration in the XDR", () => {
  const signed = JSON.parse(read("docs/desk-approval.json"));
  const {checkout, records} = JSON.parse(gunzipSync(read("docs/weather-checkout.json.gz")));
  const verify = grant => verifyWeatherApproval(S, signed, checkout, grant);
  assert.throws(() => verify(records[4]), /grant registration/);
  const grant = records[3];
  for (const [index, error] of [[0, /Grant ID/], [6, /Grant order hash/]]) {
    const envelope = S.xdr.TransactionEnvelope.fromXDR(grant.envelopeXdr, "base64");
    const call = envelope.v1.tx.operations[0].body.invokeHostFunctionOp.hostFunction.invokeContract;
    call.args[index].bytes.value[0] ^= 1;
    assert.throws(() => verify({...grant, envelopeXdr:envelope.toXDR("base64")}), error);
  }
  const owner = S.xdr.TransactionEnvelope.fromXDR(grant.envelopeXdr, "base64");
  owner.v1.signatures[0].signature.value[0] ^= 1;
  assert.throws(() => verify({...grant, envelopeXdr:owner.toXDR("base64")}), /owner's signed grant/);
});


test("live desk uses the recorded seller, four contract addresses and only unsigned simulations", async () => {
  const bytes = read("docs/desk.json.gz");
  const rows = await loadDesk(bytes);
  const invocation = i => new S.Transaction(rows[i].envelopeXdr, S.Networks.TESTNET).operations[0].func.invokeContract;
  const registry = S.scValToNative(invocation(7).args[0]);
  const final = invocation(26);
  const contracts = new Set();
  let blocked = true;
  const rpc = {async simulateTransaction(tx) {
    assert.equal(tx.signatures.length, 0);
    assert.equal(tx.networkPassphrase, S.Networks.TESTNET);
    assert.equal(tx.source, S.scValToNative(final.args[0]));
    const call = tx.operations[0].func.invokeContract;
    const method = call.functionName.toString();
    contracts.add(S.Address.fromScAddress(call.contractAddress).toString());
    let ret;
    if (method === "get_immune_registry") ret = S.Address.fromString(registry).toScVal();
    else if (method === "get_stats") ret = S.nativeToScVal({zk_proofs_verified:1n});
    else if (method === "get_quorum") ret = S.nativeToScVal(2, {type:"u32"});
    else if (method === "is_blocked") {
      assert.deepEqual(call.args, [final.args[1]]);
      ret = S.nativeToScVal(blocked);
    } else {
      assert.equal(method, "spend");
      assert.deepEqual(call, final);
      ret = S.nativeToScVal({approved:!blocked, reason:blocked ? 25 : 0}, {type:{reason:["symbol","u32"]}});
    }
    return {latestLedger:rows[26].ledger + 42, result:{retval:ret}};
  }};
  for (blocked of [true, false]) {
    const result = await simulateDesk(S, bytes, rpc);
    assert.equal(result.approved, !blocked);
    assert.equal(result.reason, blocked ? 25 : 0);
    assert.equal(result.blocked, blocked);
    assert.equal(result.quorum, 2);
    assert.equal(result.proofs, 1n);
    assert.equal(result.first, rows[26].ledger + 42);
  }
  assert.deepEqual(contracts, new Set([registry, ...[7,8,9].map(i =>
    S.Address.fromScAddress(invocation(i).contractAddress).toString())]));
});

test("live desk rejects an unavailable ledger, a restore request and inconsistent links", async () => {
  const bytes = read("docs/desk.json.gz");
  for (const reply of [{error:"offline"}, {restorePreamble:{}}, {latestLedger:1},
    {latestLedger:8000000, result:{retval:S.nativeToScVal("unlinked")}}]) {
    await assert.rejects(simulateDesk(S, bytes, {simulateTransaction:async () => reply}));
  }
});
