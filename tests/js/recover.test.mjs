import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import * as S from "@stellar/stellar-sdk";
import {checkReplay, lookupPayment, recover} from "../../docs/recover.mjs";
import {workerRecords} from "../../docs/worker-records.mjs";
import {routeCosts} from "../../docs/route-cost.mjs";

const data = file => JSON.parse(readFileSync(new URL("../../docs/" + file + ".json", import.meta.url)));
const handoff = data("handoff");
const race = data("worker-race");
const [, grant, paid, refused] = race;
const request = {grantId:grant.hash, owner:grant.source_account, vault:race[0].asset_balance_changes[0].to};

function operation(row) {
  return {id:"28089519907614721", type:"invoke_host_function", transaction_successful:true,
    transaction_hash:row.hash, source_account:row.source_account, asset_balance_changes:row.asset_balance_changes,
    parameters:row.parameters.map(value => ({value}))};
}

function lookup(mutate = () => {}) {
  const calls = [operation(refused), operation(paid)];
  mutate(calls);
  const page = records => ({_embedded:{records}});
  return async url => {
    if (url.endsWith(grant.hash + "/operations")) return page([operation(grant)]);
    if (url.includes("/accounts/" + paid.asset_balance_changes[0].to + "/operations?")) {
      assert.match(url, /cursor=28089519907614721$/);
      return page(calls);
    }
    const row = race.find(r => url.endsWith("/transactions/" + r.hash));
    return {...row, successful:true, operation_count:1, fee_account:row.source_account};
  };
}

test("start with a grant, ignore unrelated history and find the transfer in either position", async () => {
  const rows = await recover(S, lookup(ops => ops.unshift(operation(grant))));
  assert.deepEqual(rows.map(r => [r.hash,r.paid,r.fee]), [[refused.hash,false,21020],[paid.hash,true,115783]]);
  checkReplay(rows, race);
  assert.throws(() => checkReplay(rows, [race[0], grant, paid, paid]));
  assert.throws(() => checkReplay([rows[0],rows[0]], race));
  assert.throws(() => checkReplay(rows.map(r => ({...r, paid:!r.paid})), race));
});

test("single payment on the inclusive expiry ledger, found after a full page", async () => {
  const get = lookup(ops => ops.shift());
  const expiry = S.scValToNative(S.xdr.ScVal.fromXDR(grant.parameters[7], "base64"));
  const page = { _embedded:{records:Array(200).fill({paging_token:"28089519907614999"})} };
  const fetchPage = async url => {
    if (url.endsWith("cursor=28089519907614721")) return page;
    const result = await get(url.replace("cursor=28089519907614999","cursor=28089519907614721"));
    return result.hash === paid.hash ? {...result,ledger:expiry} : result;
  };
  const {receipts} = await lookupPayment(S, request, fetchPage);
  assert.deepEqual(receipts.map(r => r.hash), [paid.hash]);
  await assert.rejects(lookupPayment(S, request, async url => {
    const row = await fetchPage(url);
    return row.hash === paid.hash ? {...row,ledger:expiry+1} : row;
  }));
});

test("a conflicting envelope, result or stalled page cannot resolve a payment", async () => {
  const get = lookup();
  for (const field of ["envelope_xdr","result_xdr","fee_charged"]) {
    await assert.rejects(lookupPayment(S, request, async url => {
      const row = await get(url);
      return row.hash === paid.hash ? {...row,[field]:refused[field]} : row;
    }));
  }
  await assert.rejects(lookupPayment(S, request, async url => url.includes("cursor=")
    ? {_embedded:{records:Array(200).fill({paging_token:"28089519907614721"})}} : get(url)));
});

test("both published inputs must match the archived bytes before browser use", async () => {
  for (const file of ["handoff.json","worker-race.json"]) {
    const bytes = readFileSync(new URL("../../docs/" + file, import.meta.url));
    assert.deepEqual(await workerRecords(file, () => new Response(bytes)), JSON.parse(bytes));
    await assert.rejects(workerRecords(file, () => new Response("{}")), /changed/);
  }
});

test("incomplete, conflicting or unavailable history never gives a recovered receipt", async () => {
  for (const mutation of [
    ops => ops.pop(), ops => ops.push(...Array(198).fill(operation(grant))),
    ops => {ops[1].parameters[6].value = ops[1].parameters[5].value;},
    ops => {ops[0].asset_balance_changes = ops[1].asset_balance_changes;},
    ops => {ops[1].asset_balance_changes = null;},
    ops => {delete ops[0].asset_balance_changes;},
    ops => {ops[1].asset_balance_changes = [{...ops[1].asset_balance_changes[0],amount:"0.1000000"}];},
    ops => {ops[0].transaction_hash = ops[1].transaction_hash;},
    ops => {ops[0].transaction_successful = false;},
  ]) await assert.rejects(recover(S, lookup(mutation)));
  await assert.rejects(recover(S, async () => { throw Error("timeout"); }), /timeout/);
});

const normal = {retries:10, refund:0, review:0, database:0, freshIds:false};
const model = overrides => routeCosts(handoff, race, {...normal,...overrides});
test("an existing stable ID, SQLite and signed copies tie on a plain retry", () => {
  const costs = model();
  assert.deepEqual(costs.id, costs.database);
  assert.deepEqual(costs.database, costs.sealed);
  assert.equal(costs.sealed.total, 62021000);
  assert.equal(costs.grant.total, 990 * 230827 + 10 * 250514);
  assert.equal(model({retries:0}).grant.total, 230827000);
  assert.equal(model({retries:1000}).grant.total, 250514000);
});
test("new IDs, principal refunds, staff and storage are priced separately", () => {
  const costs = model({freshIds:true, refund:60, database:5, review:30});
  assert.deepEqual(costs.id,{network:62641210, loss:60000000, overhead:0, total:122641210});
  assert.equal(costs.grant.overhead, 1000000000);
  assert.equal(costs.database.total, 112021000);
  assert.equal(model({freshIds:true,refund:100}).id.total,62641210);
  for (const v of [-1,1001,NaN,0.7]) assert.throws(() => model({retries:v}));
  assert.throws(() => model({refund:101}));
  assert.throws(() => model({review:Infinity}));
  assert.throws(() => model({freshIds:"false"}));
});
test("fee crossover with new IDs and no refunds occurs at twelve races per thousand", () => {
  const low = model({freshIds:true,retries:11}), high = model({freshIds:true,retries:12});
  assert.ok(low.grant.total > low.id.total);
  assert.ok(high.grant.total < high.id.total);
  assert.ok(high.grant.total > high.database.total);
  assert.equal(high.id.total - high.grant.total, 11702008);
  assert.equal(high.grant.total - high.database.total, 169042244);
  for (const retries of [77, 78]) {
    const costs = model({freshIds:true, review:30, retries});
    assert.equal(costs.grant.total < costs.id.total, retries === 78);
  }
});
