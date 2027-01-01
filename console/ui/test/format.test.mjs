import assert from "node:assert/strict";
import test from "node:test";
import { TABLES, budgetDay, budgetPercent, fmtTimeShort, fmtUtc, formatUnits, formatXlm, interpolate, translate } from "../src/i18n.ts";

test("display exact stroop values without rounding or coercing unsafe numbers", () => {
  assert.equal(formatXlm("1"), "0.0000001 XLM");
  assert.equal(formatXlm("-1"), "-0.0000001 XLM");
  assert.equal(formatUnits(10000000001n), "1,000.0000001");
  assert.equal(formatUnits(10000000001n, 7, false), "1000.0000001");
  assert.equal(formatUnits("170141183460469231731687303715884105727", 7, false),
    "17014118346046923173168730371588.4105727");
  for (const value of [null, undefined, "", "1.23", "1e7", 1.1, 2 ** 53]) {
    assert.equal(formatXlm(value), "—");
  }
});

test("UTC receipts preserve distinct seconds and the day boundary", () => {
  assert.equal(fmtUtc(0), "1970-01-01 00:00:00 UTC");
  assert.equal(fmtUtc(86399), "1970-01-01 23:59:59 UTC");
  assert.equal(fmtUtc(86400), "1970-01-02 00:00:00 UTC");
  assert.equal(fmtTimeShort(0), "00:00:00 UTC");
  assert.equal(fmtUtc(253402300799), "9999-12-31 23:59:59 UTC");
  assert.equal(fmtTimeShort(253402300799), "23:59:59 UTC");
  for (const value of [undefined, null, NaN, Infinity, -1, 253402300800, Number.MAX_VALUE]) {
    assert.equal(fmtUtc(value), "—");
    assert.equal(fmtTimeShort(value), "—");
  }
});

test("substitution preserves literal values and translation-specific order", () => {
  const vars = { shown: 2, total: 13 };
  assert.equal(interpolate(translate("en", "esc.diff.days"), { n: "+1" }), "+1 day");
  assert.equal(interpolate(translate("en", "decisions.count"), vars), "2 of 13 events");
  assert.equal(interpolate(translate("ko", "decisions.count"), vars), "이벤트 13개 중 2개");
  assert.equal(interpolate("{a} {b} {a} {c}", { a: "$& {b}", b: 0 }), "$& {b} 0 $& {b} {c}");
});

test("English and Korean messages share keys and placeholders before fallback", () => {
  const variables = (message) => Array.from(message.matchAll(/\{(\w+)\}/g), m => m[1]).sort();
  assert.deepEqual(Object.keys(TABLES.en).sort(), Object.keys(TABLES.ko).sort());
  for (const [key, text] of Object.entries(TABLES.en)) {
    assert.deepEqual(variables(text), variables(TABLES.ko[key]), key);
  }
});

test("daily budgets use the recorded UTC day and distinguish missing amounts from zero", () => {
  assert.equal(budgetDay(20814), "2026-12-27 UTC");
  for (const lang of ["ko", "en"]) {
    const message = interpolate(translate(lang, "esc.prepared.projected"), { date: budgetDay(0) });
    assert.equal(message.match(/UTC/g)?.length, 1);
  }
  assert.equal(budgetDay(0), "1970-01-01 UTC");
  for (const day of [null, undefined, -1, 1.5, Number.MAX_SAFE_INTEGER]) assert.equal(budgetDay(day), "—");
  assert.equal(budgetPercent("0", "100"), 0);
  assert.equal(budgetPercent("9007199254740993", "18014398509481986"), 50);
  assert.equal(budgetPercent("11", "10"), 100);
  for (const value of [undefined, null, "", "N/A", "-1", "1.2", 1]) {
    assert.equal(budgetPercent(value, "100"), null);
    assert.equal(budgetPercent("10", value), null);
  }
  assert.equal(budgetPercent("0", "0"), null);
});
