import type { Buffer } from "node:buffer";

export interface PaymentIntent {
  merchant: string;
  resource: string;
  action: string;
  qty: number | bigint;
  max_unit_price: number | bigint;
  currency: string;
  task_id: string;
}

export declare function canonicalIntentJson(intent: PaymentIntent): string;
export declare function intentHash(intent: PaymentIntent): string;

export declare const MAX_MERKLE_DEPTH: number;
export declare const P256_ORDER: bigint;
export declare const P256_HALF_ORDER: bigint;
export declare const DENY_REASONS: readonly string[];

import type { IntegerInput } from "./policy.js";
export * from "./policy.js";

export interface MerkleProofBundle {
  id: string;
  leafSalt: string;
  proof: string[];
  root: string;
  depth: number;
}

export declare function normalizeP256LowS(sig64: Uint8Array | Buffer): Buffer;
export declare function merkleLeaf(merchantXdrOrLabel: string | Uint8Array, leafSalt: string | Uint8Array): Buffer;
export declare function merkleNode(a: string | Uint8Array, b: string | Uint8Array): Buffer;
export declare function verifyMerkleProof(params: {
  root: string | Uint8Array;
  merchantBytes: string | Uint8Array;
  leafSalt: string | Uint8Array;
  proof: (string | Uint8Array)[];
}): boolean;

export declare class MerkleAllowlist {
  constructor(entries: Array<[string, string | Uint8Array, string | Uint8Array]>);
  readonly rootHex: string;
  readonly depth: number;
  merchantFor(id: string): string | Buffer | undefined;
  proofFor(id: string): MerkleProofBundle;
}

export declare function computeCosignDigest(params: {
  contractXdr: Uint8Array;
  agentXdr: Uint8Array;
  merchantXdr: Uint8Array;
  amount: bigint | number | string;
  intentHash: string | Uint8Array;
  expiryLedger: number;
}): Buffer;

export declare function signWebAuthnAssertion(params: {
  privateKey: unknown;
  signaturePayload: Uint8Array | Buffer;
  rpId?: string;
  origin?: string;
}): {
  authenticatorData: Buffer;
  clientDataJson: Buffer;
  signature: Buffer;
};

export declare function addressToScValXdr(address: string): Buffer;
export declare function computeThreatHash(targetXdrOrLabel: string | Uint8Array): Buffer;

export interface SpendGuardEvaluation {
  allowed: boolean;
  reason: string;
  targetHash: string;
  merkleProof: MerkleProofBundle | null;
  requiresCosigner: boolean;
}

export declare function createSoroFenceGuard(config: {
  contractId: string;
  smartAccountId?: string | null;
  immuneRegistryId?: string | null;
  zkBudgetId?: string | null;
  rpcUrl?: string;
  merkleAllowlist?: MerkleAllowlist | null;
  fastLaneLimitStroops?: IntegerInput;
  immuneChecker?: ((merchant: string | Buffer, ctx: { immuneRegistryId: string | null; rpcUrl: string; targetHash: string }) => boolean | Promise<boolean>) | null;
}): {
  contractId: string;
  smartAccountId: string | null;
  immuneRegistryId: string | null;
  zkBudgetId: string | null;
  rpcUrl: string;
  fastLaneLimitStroops: bigint;
  requiresCosigner(amountStroops: bigint | number | string): boolean;
  attachMerkleProof(merchantId: string): MerkleProofBundle | null;
  evaluateSpend(params: {
    merchantId: string;
    merchantAddress?: string | Uint8Array;
    amountStroops: bigint | number | string;
    hasCosign?: boolean;
  }): Promise<SpendGuardEvaluation>;
};
