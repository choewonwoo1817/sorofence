import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {handoffRows, matchesHandoff} from "../../docs/handoff.mjs";

function trial() {
  const data = {network:"testnet", agent:"G" + "A".repeat(55), merchant:"G" + "B".repeat(55),
    transactions:[], vaults:{}, costs:{}, attempts:{}};
  // The table order is fixed even if activity from different vaults is interleaved.
  for (const [i, arm] of ["grant", "sqlite", "sealed"].entries()) {
    data.vaults[arm] = "C" + "ABC"[i].repeat(55);
    data.attempts[arm] = {workers:3, dispatches:arm === "sqlite" ? 1 : 3,
      recovery_sends:0, report_sha256:"a".repeat(64)};
    data.costs[arm] = {setup_stroops:300, payment_stroops:100 + i,
      grant_stroops:arm === "grant" ? 50 : 0, seller_stroops:15_000_000};
    data.transactions.push({arm, kind:arm === "grant" ? "spend_with_capability" : "spend",
      hash:String(i).repeat(64)});
  }
  data.transactions.unshift({arm:"grant", kind:"register_capability", hash:"f".repeat(64)});
  return data;
}

test("the published Testnet comparison has equal plain payment fees and one grant", () => {
  const data = JSON.parse(readFileSync(new URL("../../docs/handoff.json", import.meta.url)));
  const rows = handoffRows(data);
  assert.deepEqual(rows.map(r => [r.dispatches, r.payment, r.grant, r.order]),
    [[1, 62021, 0, 62021], [3, 62021, 0, 62021], [3, 114041, 116786, 230827]]);
  for (const row of rows) {
    const spend = data.transactions.find(t => t.arm === row.arm && t.kind.startsWith("spend"));
    assert.equal(row.operations, "https://horizon-testnet.stellar.org/transactions/" + spend.hash + "/operations");
    assert.equal(row.setup, 4940018);
  }
});

test("each handoff links the payment and separates order fees from setup", () => {
  const rows = handoffRows(trial());
  assert.deepEqual(rows.map(r => [r.arm, r.dispatches, r.order, r.setup]),
    [["sqlite", 1, 101, 300], ["sealed", 3, 102, 300], ["grant", 3, 150, 300]]);
  rows.forEach((row, i) => {
    const hash = "120"[i].repeat(64);
    assert.equal(row.operations, "https://horizon-testnet.stellar.org/transactions/" + hash + "/operations");
  });
});

test("incomplete, duplicated or inconsistent handoff records cannot populate the table", () => {
  for (const edit of [
    d => d.network = "public",
    d => d.vaults.grant = d.vaults.sealed,
    d => d.transactions.pop(),
    d => d.transactions.shift(),
    d => d.transactions.push(d.transactions[2]),
    d => d.transactions[1].kind = "spend",
    d => d.transactions[1].hash = d.transactions[2].hash,
    d => d.transactions[1].hash = "invalid",
    d => d.costs.grant.seller_stroops--,
    d => d.costs.sqlite.payment_stroops = -1,
    d => d.costs.grant.grant_stroops = 0,
    d => d.attempts.sealed.dispatches = 1,
    d => d.attempts.sqlite.workers = 1,
    d => d.attempts.grant.recovery_sends++,
    d => delete d.attempts.sealed.report_sha256,
  ]) {
    const data = trial();
    edit(data);
    assert.throws(() => handoffRows(data), Error, String(edit));
  }
});

test("Horizon must show exactly one successful native transfer to the test seller per payment", () => {
  for (const row of handoffRows(trial())) {
    const transfer = {type:"transfer", asset_type:"native", amount:"1.5000000", from:row.vault, to:row.merchant};
    const op = {transaction_hash:row.hash, transaction_successful:true, source_account:row.agent,
      type:"invoke_host_function", asset_balance_changes:[transfer]};
    assert.equal(matchesHandoff(row, [op]), true);
    for (const records of [null, [], [null], [op, op]]) assert.equal(matchesHandoff(row, records), false);
    for (const field of Object.keys(op)) assert.equal(matchesHandoff(row, [{...op, [field]:null}]), false, field);
    for (const changes of [[], [transfer, transfer], [null], [{...transfer, type:"mint"}],
      [{...transfer, asset_type:"credit_alphanum4"}], [{...transfer, amount:"1.5000001"}],
      [{...transfer, from:row.agent}], [{...transfer, to:row.agent}]]) {
      assert.equal(matchesHandoff(row, [{...op, asset_balance_changes:changes}]), false);
    }
  }
});
