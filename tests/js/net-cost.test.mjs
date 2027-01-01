import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compareNet, vendorTotals } from "../../docs/net-cost.mjs";

const read = file => JSON.parse(readFileSync(new URL("../../docs/" + file, import.meta.url)));
const data = read("economics.json");
const {fees, vendors} = read("vendor-recovery.json");

test("only the payment ID receives a modeled refund for A", () => {
  assert.deepEqual(compareNet(data, fees, 0, "0"), {id:14860522, db:-153210});
  assert.deepEqual(compareNet(data, fees, 50, "0"), {id:7360522, db:-153210});
  assert.deepEqual(compareNet(data, fees, 100, "0"), {id:-139478, db:-153210});
});

test("apply signed overhead once per run, exactly to the stroop", () => {
  assert.deepEqual(compareNet(data, fees, 0, "1.4860522"), {id:0, db:-15013732});
  assert.deepEqual(compareNet(data, fees, 100, "-0.015321"), {id:13732, db:0});
  assert.deepEqual(compareNet(data, fees, 100, "-.0153211"), {id:13733, db:1});
  assert.deepEqual(compareNet(data, fees, 0, "+0.0000001"), {id:14860521, db:-153211});
});

test("reject invalid scenarios and incomplete or inconsistent measurements", () => {
  for (const cost of ["", " ", "-", ".", "0.00000001", "1e2", "NaN", null, "900719925.4740991"]) {
    assert.throws(() => compareNet(data, fees, 0, cost));
  }
  for (const rate of [-1, 100.1, 101, NaN]) assert.throws(() => compareNet(data, fees, rate, "0"));
  for (const field of Object.keys(fees)) {
    assert.throws(() => compareNet(data, {...fees, [field]:null}, 0, "0"));
  }
  const changed = structuredClone(data);
  changed.three_requests.identifier.total++;
  assert.throws(() => compareNet(changed, fees, 0, "0"));
});

test("the five vendor cases use cumulative dollar cents, separate from the Testnet calculation", () => {
  assert.deepEqual(vendorTotals(vendors), {excess:41659927, first:37599248, later:41659927});
  assert.throws(() => vendorTotals(vendors.slice(1)));
  for (const later of [0, null, vendors[0].excess_cents + 1]) {
    assert.throws(() => vendorTotals([{...vendors[0], later_recovered_cents:later}, ...vendors.slice(1)]));
  }
});
