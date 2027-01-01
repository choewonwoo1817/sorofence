import assert from "node:assert/strict";
import test from "node:test";
import { replayPurchases } from "../src/recordedBudget.ts";

function session() {
  const receipts = ["1.5", "3", "0.5", "5"].map((price, i) => ({
    amount_xlm: price, amount: String(Number(price) * 10000000), resource_id: "item" + i,
    contract_id: "vault", tx_hash: "tx" + i, created_at: 100 + i, agent_id: "agent-research",
    outcome: "settled", verified: true,
  }));
  receipts.push({ ...receipts[0], outcome: "denied" }, { ...receipts[0], agent_id: "other" });
  return { available: true, source: "x402-session", contract_id: "vault",
    offset: 0, matched: receipts.length, receipts: receipts.reverse(), counts: { total: receipts.length } };
}

test("daily caps replay eligible purchases in order without mutating receipts", () => {
  const data = session();
  const before = structuredClone(data);
  const [low, high] = replayPurchases(data);
  assert.deepEqual(data, before);
  assert.equal(low.results[3].resource, "item3");
  assert.equal(low.results[3].decision.reason, "AmountExceedsDailyLimit");
  assert.equal(low.remaining, 30000000n);
  assert.ok(high.results.every(r => r.decision.approved));
  assert.equal(high.remaining, 0n);
});

test("incomplete or inconsistent examples produce no quotes", () => {
  for (const change of [{ verified: false }, { created_at: null }, { created_at: 86401 },
    { amount: "0" }, { contract_id: "other" }, { tx_hash: "tx0" }]) {
    const data = session();
    Object.assign(data.receipts[2], change);
    assert.throws(() => replayPurchases(data));
  }
  for (const paging of [{ offset: 1 }, { matched: 7 }, { counts: { total: 7 } }]) {
    assert.throws(() => replayPurchases({ ...session(), ...paging }));
  }
  const partial = session();
  partial.receipts.shift();
  assert.throws(() => replayPurchases(partial));
});
