import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compare, compareRefund } from "../../docs/economics.js";

const data = JSON.parse(readFileSync(new URL("../../docs/economics.json", import.meta.url)));

test("same three grants with existing approvals or three extra manual reviews", () => {
  const trial = compare(data, 1.5, 100, 30, 12);
  assert.equal(trial.reviewSeconds, 90);
  assert.equal(trial.premium.toFixed(7), "0.0129702");
  assert.equal(trial.existing.toFixed(4), "0.8647");
  assert.equal(trial.manual.toFixed(4), "7.5313");
  // Whole errors needed per 1,000 orders under the published full-prevention example.
  assert.deepEqual([trial.existing, trial.manual].map(rate => Math.ceil(rate * 10)), [9, 76]);
  assert.equal(compare(data, 1.5, 50, 0, 12).manual.toFixed(4), "1.7294");
  assert.ok(compare(data, 0.01, 100, 0, 0).existing > 100);
  assert.equal(compare(data, 1.5, 0, 30, 12).existing, null);
});

test("invalid or incomplete assumptions cannot produce a break-even estimate", () => {
  for (const args of [[0, 50, 1, 0], [1, -1, 0, 0], [1, 101, 1, 0], [1, 100, -1, 0],
    [1, 100, 1, NaN], [Infinity, 50, 1, 1], [1, 100, 10, -1]]) {
    assert.throws(() => compare(data, ...args));
  }
});

test("refunding the wrong report can reverse the Testnet cost comparison", () => {
  assert.equal(compareRefund(data, 0), 14860522);
  assert.equal(compareRefund(data, 50), 7360522);
  assert.equal(compareRefund(data, 100), -139478);
  for (const rate of [-1, 101, NaN, 0.5]) assert.throws(() => compareRefund(data, rate));
  const changed = structuredClone(data);
  changed.three_requests.identifier.total++;
  assert.throws(() => compareRefund(changed, 0));
  assert.throws(() => compareRefund({...data, unit:"XLM"}, 0));
});
