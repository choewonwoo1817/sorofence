import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { paymentDisplay, matchesBudgetRequest } from "../src/paymentDisplay.ts";

const session = JSON.parse(readFileSync(
  new URL("../../../deploy/x402-session-evidence.json", import.meta.url), "utf8",
)).x402;

function fromRecord(record) {
  return {
    checks: record.checks,
    http_status: record.http_status,
    outcome: record.code,
    receipt: record.receipt,
    steps: [{ id: "settle", ok: true, http_status: record.http_status }],
    tx: { hash: record.tx_hash, ledger: record.ledger },
  };
}

test("recorded policy decisions stay separate from receipt checks", () => {
  const outcomes = session.scenarios.map((record) => {
    const display = paymentDisplay(fromRecord(record));
    assert.equal(display.outcome, record.code);
    assert.equal(display.checks.length, record.checks.length - 1);
    assert.ok(display.checks.every((c) => c.id !== "outcome" && c.ok));
    return display.outcome;
  });
  assert.equal(outcomes.filter((value) => value === "settled").length, 5);
  assert.equal(outcomes.filter((value) => value === "policy_denied").length, 6);
});

test("a successful HTTP response alone cannot confirm a payment", () => {
  const r = fromRecord(session.scenarios.find((row) => row.http_status === 200));
  for (const patch of [
    { tx: { ...r.tx, hash: "unknown" }, receipt: { ...r.receipt, transaction: "unknown" } },
    { tx: { ...r.tx, ledger: 0 }, receipt: { ...r.receipt, ledger: 0 } },
    { receipt: null }, { tx: null }, { tx: { ...r.tx, ledger: 0 } },
    { steps: [] }, { steps: [{ ...r.steps[0], ok: false }] },
    { checks: [] }, { checks: r.checks.filter((c) => c.id !== "outcome") },
    { checks: r.checks.map((c) => ({ ...c, ok: c.id !== "outcome" })) },
    { checks: [...r.checks, { id: "amount", ok: false }] },
    { outcome: "unexpected" }, { http_status: 503 },
  ]) {
    assert.equal(paymentDisplay({ ...r, ...patch }).outcome, "unconfirmed");
  }
  assert.deepEqual(paymentDisplay(null), { checks: [], outcome: "unconfirmed" });
  // An unrelated demo step can fail after the receipt was confirmed.
  assert.equal(paymentDisplay({ ...r, passed: false }).outcome, "settled");
});

test("local budget results must describe the displayed request", () => {
  const pass = {
    bit_width: 16, plaintext_budget_onchain_bytes: 0,
    ok: true, approved: true, new_spent_units: 90, remaining_units: 10, limit_commitment_hex: "aa".repeat(64),
  };
  const held = { ...pass, ok: false, approved: false, new_spent_units: 110, remaining_units: -10 };
  assert.equal(matchesBudgetRequest(pass, 100, 40, 50), true);
  assert.equal(matchesBudgetRequest({ ...pass, bit_width: 12 }, 100, 40, 50), false);
  assert.equal(matchesBudgetRequest({ ...pass, plaintext_budget_onchain_bytes: 4 }, 100, 40, 50), false);
  assert.equal(matchesBudgetRequest(held, 100, 90, 20), true);
  assert.equal(matchesBudgetRequest(pass, 100, 90, 20), false);
  assert.equal(matchesBudgetRequest({ ...held, approved: true }, 100, 90, 20), false);
  assert.equal(matchesBudgetRequest({ ...pass, remaining_units: 9 }, 100, 40, 50), false);
  assert.equal(matchesBudgetRequest({ ...pass, limit_commitment_hex: "" }, 100, 40, 50), false);
});
