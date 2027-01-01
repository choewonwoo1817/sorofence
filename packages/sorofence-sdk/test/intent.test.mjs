import test from "node:test";
import assert from "node:assert/strict";
import { canonicalIntentJson, intentHash } from "../dist/index.js";

const sample = {
  merchant: "A", resource: "data", action: "x402.purchase", qty: 1,
  max_unit_price: 10n, currency: "XLM", task_id: "001",
};

test("intent.v1 matches the Python x402 constructor", () => {
  assert.equal(intentHash(sample), "0b42bd7ae2a08c24e6a920a0a00f07dc9b2835ce280526ecad24ec23124adde5");
  assert.equal(intentHash({ ...sample, max_unit_price: 10 }), intentHash(sample));
  assert.equal(canonicalIntentJson({ ...sample, max_unit_price: 9007199254740993n }),
    '{"action":"x402.purchase","currency":"XLM","max_unit_price":9007199254740993,"merchant":"A","qty":1,"resource":"data","task_id":"001"}');
});

test("intent.v1 preserves Unicode and field values exactly", () => {
  const intent = { ...sample, resource: " 동네 가게 🧾 ", task_id: "a\\b\nc" };
  assert.equal(JSON.parse(canonicalIntentJson(intent)).resource, intent.resource);
  assert.equal(JSON.parse(canonicalIntentJson(intent)).task_id, intent.task_id);
  assert.equal(intentHash(Object.fromEntries(Object.entries(intent).reverse())), intentHash(intent));
  assert.notEqual(intentHash({ ...intent, resource: intent.resource.trim() }), intentHash(intent));
});

test("intent.v1 rejects incomplete records and inexact quantities", () => {
  for (const qty of [0, -1, 1.2, true, "1", 2 ** 53, 2n ** 127n]) {
    assert.throws(() => intentHash({ ...sample, qty }));
  }
  for (const merchant of ["", "\u0085", "\ud800", null]) {
    assert.throws(() => intentHash({ ...sample, merchant }));
  }
  assert.throws(() => intentHash({ ...sample, extra: true }));
  assert.throws(() => intentHash({ ...sample, max_unit_price: -1 }));
  assert.throws(() => intentHash({ merchant: "A" }));
});

test("intent.v1 enforces the same upper bound for quantity and unit price", () => {
  const maximum = (1n << 127n) - 1n;
  for (const field of ["qty", "max_unit_price"]) {
    assert.ok(canonicalIntentJson({ ...sample, [field]: maximum }).includes(maximum.toString()));
    assert.throws(() => canonicalIntentJson({ ...sample, [field]: maximum + 1n }), RangeError);
  }
});
