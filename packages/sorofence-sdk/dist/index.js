/**
 * @sorofence/sdk — SoroFence TypeScript/JS SDK for Stellar Soroban AI Agent Security.
 *
 * Local policy preflight and selected helpers for SoroFence contracts.
 * These functions do not fetch ledger state or submit payments.
 */
import crypto from "node:crypto";
import { integer } from "./integer.js";
export { evaluatePolicy, stroopsToXlm, xlmToStroops } from "./policy.js";

export const MAX_MERKLE_DEPTH = 20;
export const P256_ORDER = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
export const P256_HALF_ORDER = P256_ORDER >> 1n;

export const DENY_REASONS = Object.freeze([
  "None",
  "VaultPaused",
  "AgentNotRegistered",
  "AgentRevoked",
  "PolicyExpired",
  "MerchantNotAllowed",
  "AmountExceedsPerTx",
  "AmountExceedsDailyLimit",
  "VaultInsufficient",
  "CapabilityNotFound",
  "CapabilityRevoked",
  "CapabilityExpired",
  "CapabilityReplayed",
  "IntentMismatch",
  "CapabilityAgentMismatch",
  "CapabilityMerchantMismatch",
  "CapabilityTokenMismatch",
  "CapabilityAmountExceeds",
  "AgentQuarantined",
  "CapabilityParentRevoked",
  "CanaryTriggered",
  "MerkleProofInvalid",
  "CosignerRequired",
  "CosignerExpired",
  "CosignerReplayed",
  "ImmuneBlocked",
]);

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

const intentFields = ["action", "currency", "max_unit_price", "merchant", "qty", "resource", "task_id"];

/** SoroFence intent.v1. Emit bigint values as unquoted decimal JSON integers. */
export function canonicalIntentJson(intent) {
  if (intent === null || typeof intent !== "object" || Array.isArray(intent) ||
      Object.keys(intent).length !== intentFields.length || !intentFields.every(key => Object.hasOwn(intent, key))) {
    throw new TypeError("intent must contain exactly the seven intent.v1 fields");
  }
  const entries = intentFields.map(key => {
    const value = intent[key];
    if (key === "qty" || key === "max_unit_price") {
      if (typeof value !== "bigint" && !Number.isSafeInteger(value)) {
        throw new TypeError(key + " must be a safe integer or bigint");
      }
      return JSON.stringify(key) + ":" + integer(value, key, key === "qty" ? 1n : 0n).toString();
    }
    // Match Python str.strip() for validation only. Preserve the original text.
    if (typeof value !== "string" || !value.isWellFormed() || !/[^\p{White_Space}\u001c-\u001f]/u.test(value)) {
      throw new TypeError(key + " must be nonblank Unicode text");
    }
    return JSON.stringify(key) + ":" + JSON.stringify(value);
  });
  return "{" + entries.join(",") + "}";
}

/** Lowercase SHA-256 hex of the UTF-8 intent.v1 serialization. */
export function intentHash(intent) {
  return sha256(Buffer.from(canonicalIntentJson(intent), "utf8")).toString("hex");
}

function toBytes32(input) {
  if (input instanceof Uint8Array) {
    if (input.length !== 32) throw new Error(`expected 32 bytes, got ${input.length}`);
    return Buffer.from(input);
  }
  if (typeof input !== "string") throw new TypeError("expected hash text or Uint8Array");
  const s = input.toLowerCase();
  if (/^[0-9a-f]{64}$/.test(s)) return Buffer.from(s, "hex");
  if (/^0x/i.test(input) || Array.from(input).length === 64) throw new TypeError("expected 64 hex digits without a prefix");
  return sha256(Buffer.from(input, "utf8"));
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Decode a Stellar StrKey (`G...` or `C...`) into Soroban `ScVal::Address` XDR bytes. */
export function addressToScValXdr(address) {
  const text = String(address);
  if (!/^[GC][A-Z2-7]{55}$/.test(text)) {
    throw new Error(`not a Stellar G/C StrKey address: ${text}`);
  }
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of text) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  const raw = Buffer.from(out);
  // Stellar StrKey appends CRC-16/XMODEM in little-endian byte order.
  let checksum = 0;
  for (const byte of raw.subarray(0, 33)) {
    checksum ^= byte << 8;
    for (let bit = 0; bit < 8; bit++) {
      checksum = ((checksum << 1) ^ ((checksum & 0x8000) ? 0x1021 : 0)) & 0xffff;
    }
  }
  if (raw.readUInt16LE(33) !== checksum) throw new Error("invalid Stellar StrKey checksum");
  const version = raw[0];
  const payload = raw.subarray(1, 33);
  if (version === 6 << 3) {
    // SCV_ADDRESS (18) + SC_ADDRESS_TYPE_ACCOUNT (0) + PUBLIC_KEY_TYPE_ED25519 (0) + 32B
    return Buffer.concat([Buffer.from([0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0, 0]), payload]);
  }
  if (version === 2 << 3) {
    // SCV_ADDRESS (18) + SC_ADDRESS_TYPE_CONTRACT (1) + 32B
    return Buffer.concat([Buffer.from([0, 0, 0, 18, 0, 0, 0, 1]), payload]);
  }
  throw new Error(`unsupported StrKey version byte: ${version}`);
}

function encodeAddressOrUtf8(val) {
  if (val instanceof Uint8Array) return Buffer.from(val);
  if (typeof val !== "string") throw new TypeError("expected address text or Uint8Array");
  const text = String(val);
  if (/^[GC][A-Z2-7]{55}$/.test(text)) {
    return addressToScValXdr(text);
  }
  return Buffer.from(text, "utf8");
}

/**
 * Normalize an IEEE-P1363 64-byte P-256 (secp256r1) signature to low-S form
 * as required by Stellar CAP-0051 / Soroban `env.crypto().secp256r1_verify`.
 */
export function normalizeP256LowS(sig64) {
  if (!(sig64 instanceof Uint8Array)) throw new TypeError("signature must be a Uint8Array");
  const buf = Buffer.from(sig64);
  if (buf.length !== 64) throw new Error(`expected 64-byte P-256 signature, got ${buf.length}`);
  const r = buf.subarray(0, 32);
  const rVal = BigInt("0x" + r.toString("hex"));
  let s = BigInt("0x" + buf.subarray(32, 64).toString("hex"));
  if (rVal === 0n || rVal >= P256_ORDER || s === 0n || s >= P256_ORDER) {
    throw new RangeError("invalid P-256 signature scalar (r and s must be in [1, n-1])");
  }
  if (s > P256_HALF_ORDER) s = P256_ORDER - s;
  return Buffer.concat([r, Buffer.from(s.toString(16).padStart(64, "0"), "hex")]);
}

/** Compute `SF_MERKLE_LEAF_V1` hash (matching OrbitGuardPolicy). */
export function merkleLeaf(merchantXdrOrLabel, leafSalt) {
  const mBytes = encodeAddressOrUtf8(merchantXdrOrLabel);
  return sha256(Buffer.concat([Buffer.from("SF_MERKLE_LEAF_V1", "utf8"), mBytes, toBytes32(leafSalt)]));
}

/** Compute sorted-pair `SF_MERKLE_NODE_V1` internal node hash. */
export function merkleNode(a, b) {
  const ba = toBytes32(a);
  const bb = toBytes32(b);
  const [left, right] = Buffer.compare(ba, bb) <= 0 ? [ba, bb] : [bb, ba];
  return sha256(Buffer.concat([Buffer.from("SF_MERKLE_NODE_V1", "utf8"), left, right]));
}

/** Verify a salted O(log N) Merkle-Blind merchant inclusion proof locally. */
export function verifyMerkleProof({ root, merchantBytes, leafSalt, proof }) {
  if (!Array.isArray(proof) || proof.length > MAX_MERKLE_DEPTH) return false;
  let cur = merkleLeaf(merchantBytes, leafSalt);
  for (const sib of proof) {
    cur = merkleNode(cur, sib);
  }
  return cur.equals(toBytes32(root));
}

/** Compile up to 1,048,576 private merchants into a single 32-byte on-chain root. */
export class MerkleAllowlist {
  constructor(entries) {
    if (!Array.isArray(entries) || entries.length === 0) {
      throw new Error("MerkleAllowlist requires at least one entry");
    }
    if (entries.length > 1 << MAX_MERKLE_DEPTH) {
      throw new Error(`MerkleAllowlist supports at most ${1 << MAX_MERKLE_DEPTH} entries`);
    }
    this.indexById = new Map();
    this.entries = entries.map(([id, merchantBytes, salt], index) => {
      if (typeof id !== "string" || !id.trim()) throw new TypeError("expected a merchant ID");
      if (this.indexById.has(id)) throw new Error("duplicate merchant ID in MerkleAllowlist");
      this.indexById.set(id, index);
      const saltBuf = toBytes32(salt);
      const leaf = merkleLeaf(merchantBytes, saltBuf);
      // Keep the registered address independent of the caller's mutable buffer.
      const address = (merchantBytes instanceof Uint8Array) ? Buffer.from(merchantBytes) : merchantBytes;
      return { id, merchantBytes: address, saltHex: saltBuf.toString("hex"), leaf };
    });
    this.layers = [this.entries.map((e) => e.leaf)];
    while (this.layers[this.layers.length - 1].length > 1) {
      const prev = this.layers[this.layers.length - 1];
      const next = [];
      for (let i = 0; i < prev.length; i += 2) {
        next.push(merkleNode(prev[i], prev[i + 1] ?? prev[i]));
      }
      this.layers.push(next);
    }
  }

  get rootHex() {
    return this.layers[this.layers.length - 1][0].toString("hex");
  }

  get depth() {
    return this.layers.length - 1;
  }

  merchantFor(id) {
    const index = this.indexById.get(id);
    if (index === undefined) return undefined;
    const merchant = this.entries[index].merchantBytes;
    return (merchant instanceof Uint8Array) ? Buffer.from(merchant) : merchant;
  }

  proofFor(id) {
    const idx = this.indexById.get(id);
    if (idx === undefined) throw new Error(`merchant not in private allowlist: ${id}`);
    const proof = [];
    let pos = idx;
    for (let lvl = 0; lvl < this.layers.length - 1; lvl++) {
      const layer = this.layers[lvl];
      const sibPos = pos ^ 1;
      proof.push((layer[sibPos] ?? layer[pos]).toString("hex"));
      pos >>= 1;
    }
    const entry = this.entries[idx];
    return { id, leafSalt: entry.saltHex, proof, root: this.rootHex, depth: this.depth };
  }
}

/** Compute the exact 32-byte `SF_COSIGN_V1` digest signed by a Tier-2 Ed25519 co-signer. */
export function computeCosignDigest({ contractXdr, agentXdr, merchantXdr, amount, intentHash, expiryLedger }) {
  for (const field of [contractXdr, agentXdr, merchantXdr]) {
    if (!(field instanceof Uint8Array)) throw new TypeError("XDR inputs must be Uint8Array");
  }
  const amtBuf = Buffer.alloc(16);
  let v = integer(amount, "amount");
  for (let i = 15; i >= 0; i--) {
    amtBuf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  const expBuf = Buffer.alloc(4);
  expBuf.writeUInt32BE(Number(integer(expiryLedger, "expiryLedger", 0n, 0xffffffffn)), 0);
  return sha256(
    Buffer.concat([
      Buffer.from("SF_COSIGN_V1", "utf8"),
      Buffer.from(contractXdr),
      Buffer.from(agentXdr),
      Buffer.from(merchantXdr),
      amtBuf,
      toBytes32(intentHash),
      expBuf,
    ]),
  );
}

/** Build a WebAuthn P-256 (secp256r1) assertion payload for SoroFenceSmartAccount `__check_auth`. */
export function signWebAuthnAssertion({ privateKey, signaturePayload, rpId = "sorofence.stellar.org", origin = "https://sorofence.stellar.org" }) {
  if (!(signaturePayload instanceof Uint8Array) || signaturePayload.length !== 32) {
    throw new TypeError("signaturePayload must be a 32-byte Soroban authorization payload");
  }
  const rpIdHash = sha256(Buffer.from(rpId, "utf8"));
  const authenticatorData = Buffer.concat([rpIdHash, Buffer.from([0x05, 0, 0, 0, 1])]);
  const challenge = Buffer.from(signaturePayload).toString("base64url");
  const clientDataJson = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin }), "utf8");
  const clientHash = sha256(clientDataJson);
  const rawSig = crypto.sign("sha256", Buffer.concat([authenticatorData, clientHash]), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return { authenticatorData, clientDataJson, signature: normalizeP256LowS(rawSig) };
}

/** Compute `SF_THREAT_V1` blinded threat hash matching `SoroFenceImmuneRegistry::is_hash_blocked`. */
export function computeThreatHash(targetXdrOrLabel) {
  const bytes = encodeAddressOrUtf8(targetXdrOrLabel);
  return sha256(Buffer.concat([Buffer.from("SF_THREAT_V1", "utf8"), bytes]));
}

/** Create a drop-in `@x402/stellar` client guard wrapper for AI agents (Shared merchant warnings + Merkle-Blind + Tier-2 Co-Signer). */
export function createSoroFenceGuard({
  contractId,
  smartAccountId = null,
  immuneRegistryId = null,
  zkBudgetId = null,
  rpcUrl = "https://soroban-testnet.stellar.org",
  merkleAllowlist = null,
  fastLaneLimitStroops = 10_000_000n,
  immuneChecker = null,
}) {
  if (immuneRegistryId && typeof immuneChecker !== "function") {
    throw new Error("immuneChecker callback is required when immuneRegistryId is configured");
  }
  const threshold = integer(fastLaneLimitStroops, "fastLaneLimitStroops", 0n);
  return {
    contractId,
    smartAccountId,
    immuneRegistryId,
    zkBudgetId,
    rpcUrl,
    fastLaneLimitStroops: threshold,
    requiresCosigner(amountStroops) {
      return integer(amountStroops, "amountStroops") > threshold;
    },
    attachMerkleProof(merchantId) {
      if (!merkleAllowlist) return null;
      return merkleAllowlist.proofFor(merchantId);
    },
    async evaluateSpend({ merchantId, merchantAddress, amountStroops, hasCosign = false }) {
      if (typeof merchantId !== "string" || !merchantId.trim()) throw new TypeError("expected a merchant ID");
      if (typeof hasCosign !== "boolean") throw new TypeError("hasCosign must be a boolean");
      const registered = merkleAllowlist?.merchantFor(merchantId);
      if (merchantAddress === undefined) merchantAddress = registered ?? merchantId;
      if (!(typeof merchantAddress === "string" && merchantAddress.trim()) &&
          !((merchantAddress instanceof Uint8Array) && merchantAddress.length)) {
        throw new TypeError("expected a merchant address or serialized bytes");
      }
      const amount = integer(amountStroops, "amountStroops");
      if (amount <= 0n) {
        return {
          allowed: false,
          reason: "InvalidAmount",
          targetHash: computeThreatHash(merchantAddress).toString("hex"),
          merkleProof: null,
          requiresCosigner: false,
        };
      }
      // Use one snapshot for both the initial lookup and the post-await proof.
      const encodedMerchant = Buffer.from(encodeAddressOrUtf8(merchantAddress));
      const targetHash = computeThreatHash(encodedMerchant).toString("hex");
      if (immuneChecker) {
        const blocked = await immuneChecker(typeof merchantAddress === "string" ? merchantAddress : Buffer.from(encodedMerchant), {
          immuneRegistryId,
          rpcUrl,
          targetHash,
        });
        if (typeof blocked !== "boolean") throw new TypeError("immuneChecker must return a boolean");
        if (blocked) {
          return {
            allowed: false,
            reason: "ImmuneBlocked",
            targetHash,
            merkleProof: null,
            requiresCosigner: false,
          };
        }
      }
      let merkleProof = null;
      if (merkleAllowlist) {
        if (registered !== undefined) {
          merkleProof = merkleAllowlist.proofFor(merchantId);
        }
        if (!merkleProof || !verifyMerkleProof({ ...merkleProof, merchantBytes: encodedMerchant })) {
          return {
            allowed: false,
            reason: "MerkleProofInvalid",
            targetHash,
            merkleProof: null,
            requiresCosigner: false,
          };
        }
      }
      const needsCosign = amount > threshold;
      if (needsCosign && !hasCosign) {
        return {
          allowed: false,
          reason: "CosignerRequired",
          targetHash,
          merkleProof,
          requiresCosigner: true,
        };
      }
      return {
        allowed: true,
        reason: "None",
        targetHash,
        merkleProof,
        requiresCosigner: needsCosign,
      };
    },
  };
}
