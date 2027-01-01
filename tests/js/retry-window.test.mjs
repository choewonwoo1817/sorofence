import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compareWindow } from "../../docs/retry-window.mjs";

const data = JSON.parse(readFileSync(new URL("../../docs/buyer-retry.json", import.meta.url)));

test("the timer includes the 18-second retry and the 24-second new order at their exact boundaries", () => {
  for (let seconds = 0; seconds <= 60; seconds++) {
    assert.deepEqual(compareWindow(data, seconds), {
      timer: {caught: Number(seconds >= 18), held: Number(seconds >= 24)},
      key: {caught: 1, held: 0},
    }, seconds + " seconds");
  }
});

test("the timer needs both seller and price even with an intervening purchase", () => {
  for (const field of ["recipient", "micros"]) {
    const edited = structuredClone(data);
    edited.receipts[4][field] = edited.receipts[0][field];
    assert.deepEqual(compareWindow(edited, 30).timer, {caught: 1, held: 0});
  }
});

test("out-of-range windows and incomplete or reordered payment records fail closed", () => {
  for (const seconds of [-1, 61, NaN, 18.5]) assert.throws(() => compareWindow(data, seconds));
  const rows = data.receipts;
  for (const receipts of [rows.slice(1), rows.toReversed(), [rows[1], ...rows.slice(1)],
    [{...rows[0], order:""}, ...rows.slice(1)]]) {
    assert.throws(() => compareWindow({...data, receipts}, 30));
  }
});
