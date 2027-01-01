import { Buffer } from "node:buffer";
import { createSoroFenceGuard, stroopsToXlm, canonicalIntentJson, intentHash, type PaymentIntent } from "@sorofence/sdk";
import { evaluatePolicy, xlmToStroops, type PolicyDecision } from "@sorofence/sdk/policy";

const guard = createSoroFenceGuard({
  contractId: "sample",
  immuneChecker: (address, { targetHash }) => {
    const text = typeof address === "string" ? address : address.toString("utf8");
    return text === "example" && targetHash.length > 0;
  },
});

void guard.evaluateSpend({ merchantId: "sample", merchantAddress: Buffer.from("sample"), amountStroops: 1n });
void guard.evaluateSpend({ merchantId: "sample", merchantAddress: "sample", amountStroops: 1n });
void guard.evaluateSpend({ merchantId: "sample", merchantAddress: new Uint8Array([1, 2]), amountStroops: 1n });

createSoroFenceGuard({
  contractId: "sample",
  // @ts-expect-error A string-only callback cannot accept every supported representation.
  immuneChecker: (address: string) => address === "example",
});

const result: PolicyDecision = evaluatePolicy({
  paused: false,
  policy: { active: true, per_tx_limit: 10n, daily_limit: "25", allowed_merchants: ["sample"], expires_at: 0 },
  spent_day: 0, spent_today: 0n, vault_balance: "50", now: 0, merchant: "sample", amount: 10,
});
const remaining: string = result.daily_remaining;

const exact: bigint = xlmToStroops("1.5000001");
const display: string = stroopsToXlm(exact);
// @ts-expect-error Floating point XLM values must be converted to decimal text by the caller.
xlmToStroops(1.5);

const intent: PaymentIntent = {
  merchant: "A", action: "x402.purchase", resource: "data", qty: 1,
  max_unit_price: exact, currency: "XLM", task_id: "001",
};
const canonical: string = canonicalIntentJson(intent);
const commitment: string = intentHash(intent);
// @ts-expect-error A numeric string is a different JSON type.
intentHash({ ...intent, qty: "1" });
