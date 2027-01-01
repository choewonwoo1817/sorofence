import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createSoroFenceGuard, evaluatePolicy, stroopsToXlm, xlmToStroops } from "@sorofence/sdk";

import { evaluatePolicy as browserPolicy } from "@sorofence/sdk/policy";

const path = new URL("../../../shared/parity_vectors.json", import.meta.url);
const fixture = JSON.parse(readFileSync(path, "utf8"));
const { vectors, i128_max: max } = fixture;
function asRequest(vector) {
  return {
    paused: vector.paused,
    policy: vector.registered ? vector.policy : null,
    spent_day: vector.spent_day,
    spent_today: vector.spent_today,
    vault_balance: vector.vault_balance,
    now: vector.now,
    merchant: vector.request.merchant,
    amount: vector.request.amount,
  };
}

test("every shared base-policy vector matches the SDK", () => {
  assert.equal(browserPolicy, evaluatePolicy);
  assert.equal(fixture.version, 1);
  assert.equal(fixture.decimals, 7);
  assert.equal(fixture.day_seconds, 86400);
  assert.equal(max, ((1n << 127n) - 1n).toString());
  assert.equal(vectors.length, 26);
  assert.equal(new Set(vectors.map(v => v.id)).size, vectors.length);
  for (const vector of vectors) {
    assert.ok(typeof vector.id === "string" && vector.id.trim());
    assert.equal(vector.registered, vector.policy !== null, vector.id);
    const result = evaluatePolicy(asRequest(vector));
    const expected = vector.expect.error ? {
      error: vector.expect.error, approved: false, reason: vector.expect.error,
      spent_today: "0", daily_remaining: "0", day: Math.floor(vector.now / 86400),
    } : { ...vector.expect, error: null };
    assert.deepEqual(result, expected, vector.id);
  }
});

test("policy changes keep realized spend until UTC midnight", () => {
  const sample = asRequest(vectors.find((v) => v.id === "approved_within_limits"));
  const midnight = (Math.floor(sample.now / 86400) + 1) * 86400;
  const spend = (daily, previous, time, amount = "1", perTx = "2") => evaluatePolicy({
    ...sample,
    policy: {
      ...sample.policy,
      expires_at: 0,
      per_tx_limit: xlmToStroops(perTx),
      daily_limit: xlmToStroops(daily),
    },
    spent_day: previous?.day ?? midnight / 86400 - 1,
    spent_today: previous?.spent_today ?? "0",
    vault_balance: xlmToStroops("50"),
    amount: xlmToStroops(amount),
    now: time,
  });
  const first = spend("10", null, midnight - 1, "5", "5");
  assert.ok(first.approved);
  const denied = spend("4", first, midnight - 1);
  assert.equal(denied.reason, "AmountExceedsDailyLimit");
  assert.deepEqual([denied.approved, denied.spent_today, denied.daily_remaining], [false, "50000000", "0"]);
  const exact = spend("6", denied, midnight - 1);
  assert.deepEqual([exact.approved, exact.spent_today, exact.daily_remaining], [true, "60000000", "0"]);
  const fresh = spend("6", exact, midnight);
  assert.equal(fresh.day, exact.day + 1);
  assert.deepEqual([fresh.approved, fresh.spent_today, fresh.daily_remaining], [true, "10000000", "50000000"]);
});

test("policy receipts are JSON-safe and preserve a one-stroop remainder at the i128 limit", () => {
  const sample = asRequest(vectors.find((v) => v.id === "approved_within_limits"));
  const snapshot = Object.freeze({
    ...sample,
    policy: { ...sample.policy, per_tx_limit: max, daily_limit: max },
    vault_balance: max,
    amount: BigInt(max) - 1n,
  });
  const result = evaluatePolicy(snapshot);
  assert.equal(result.approved, true);
  assert.equal(result.daily_remaining, "1");
  assert.equal(JSON.parse(JSON.stringify(result)).spent_today, snapshot.amount.toString());
  assert.throws(() => evaluatePolicy({ ...snapshot, amount: Number(max) }), RangeError);
  assert.throws(() => evaluatePolicy({ ...snapshot, amount: BigInt(max) + 1n }), RangeError);
});

test("guard and policy inputs use integer stroops without implicit rounding", async () => {
  const guard = createSoroFenceGuard({ contractId: "sample", fastLaneLimitStroops: "9007199254740993" });
  assert.equal(guard.requiresCosigner(9007199254740993n), false);
  assert.equal(guard.requiresCosigner("9007199254740994"), true);
  await assert.rejects(guard.evaluateSpend({ merchantId: "coffee", amountStroops: 1.5 }), RangeError);
  assert.throws(() => guard.requiresCosigner("1e7"), TypeError);
});

test("XLM conversion preserves the last stroop across integer ranges", () => {
  for (const [text, units] of [
    ["-0.0000001", -1n], ["0", 0n], ["0.0000001", 1n], ["1.5", 15000000n],
    ["12345.6789012", 123456789012n], ["900719925.4740993", 9007199254740993n],
    ["17014118346046923173168730371588.4105727", BigInt(max)],
    ["-17014118346046923173168730371588.4105728", -BigInt(max) - 1n],
  ]) {
    assert.equal(xlmToStroops(text), units);
    assert.equal(stroopsToXlm(units), text);
    assert.equal(stroopsToXlm(units.toString()), text);
  }
  assert.equal(stroopsToXlm(xlmToStroops(" 0002.0500000 ")), "2.05");
  assert.equal(stroopsToXlm(xlmToStroops("-0.0000000")), "0");
  for (const value of [1.5, "", ".", ".5", "1e-7", "1,000", "0.00000001", "1.00000000"]) {
    assert.throws(() => xlmToStroops(value), TypeError);
  }
  assert.throws(() => xlmToStroops("17014118346046923173168730371588.4105728"), RangeError);
  assert.throws(() => stroopsToXlm(Number.MAX_SAFE_INTEGER + 1), RangeError);
});
