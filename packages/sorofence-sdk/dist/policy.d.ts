export type IntegerInput = bigint | number | string;
export declare function xlmToStroops(text: string): bigint;
export declare function stroopsToXlm(value: IntegerInput): string;
export interface PolicySnapshot {
  active: boolean;
  per_tx_limit: IntegerInput;
  daily_limit: IntegerInput;
  allowed_merchants: readonly string[];
  expires_at: IntegerInput;
}
export interface PolicyRequest {
  paused: boolean;
  policy: PolicySnapshot | null;
  spent_day: IntegerInput;
  spent_today: IntegerInput;
  vault_balance: IntegerInput;
  now: IntegerInput;
  merchant: string;
  amount: IntegerInput;
}
export interface PolicyDecision {
  approved: boolean;
  reason: "None" | "InvalidAmount" | "VaultPaused" | "AgentNotRegistered" | "AgentRevoked" |
    "PolicyExpired" | "MerchantNotAllowed" | "AmountExceedsPerTx" | "AmountExceedsDailyLimit" | "VaultInsufficient";
  spent_today: string;
  daily_remaining: string;
  day: number;
  error: "InvalidAmount" | null;
}
export declare function evaluatePolicy(request: PolicyRequest): PolicyDecision;
