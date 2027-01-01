#!/usr/bin/env node
/**
 * SoroFence on Stellar Testnet — Passkey and merchant verification.
 *
 * Deploys the current contracts for the scenarios using ephemeral in-memory
 * Friendbot keys (zero secrets written anywhere) and executes real Stellar Testnet
 * transactions proving:
 *
 *   Contract A — OrbitGuardPolicy:
 *     1. Merkle-Blind Private Merchant Allowlist (no stored plaintext allowlist!):
 *        - Register agent with `allowed_merchants: []`
 *        - Commit 4-merchant salted SHA-256 Merkle root (`set_merchant_merkle_root`)
 *        - `spend_guarded` with valid O(log N) Merkle proof -> APPROVED (1 XLM moved)
 *        - `spend_guarded` with rogue merchant / tampered proof -> DENIED:MerkleProofInvalid (0 XLM)
 *     2. Tier-2 Out-of-Band Semantic Firewall Ed25519 Co-Signer + Replay Nullifier:
 *        - `configure_cosigner(agent, cosigner_pk, fast_lane = 1 XLM, enabled = true)`
 *        - Tier-2 (3 XLM) without co-sign -> DENIED:CosignerRequired (0 XLM)
 *        - Tier-2 (3 XLM) with valid Ed25519 signature over `SF_COSIGN_V1` -> APPROVED (3 XLM)
 *        - Replaying the EXACT same valid Ed25519 co-signature -> DENIED:CosignerReplayed (0 XLM)
 *
 *   Contract B — SoroFenceSmartAccount (Dual-Curve __check_auth):
 *     1. Owner Ed25519 attaches P-256 key and configures its WebAuthn RP/origin binding.
 *     2. Software-generated WebAuthn assertion (`AccountSignature::WebAuthn`, native `secp256r1_verify`)
 *        authorizes `add_session_key` for an AI Agent Ed25519 key!
 *     3. Passkey-granted AI Agent Ed25519 Session Key authorizes facilitator-sponsored
 *        native SEP-41 XLM SAC `transfer(1.5 XLM)` (`@x402/stellar` path!)
 *     4. Software-generated WebAuthn assertion (`AccountSignature::WebAuthn`)
 *        authorizes emergency `set_paused(true)` on-chain!
 *     5. Two separate authorization simulations. InvalidAction alone does not identify the contract code.
 *
 * Writes output/testnet-<run>/passkey-onchain-proof.json.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as StellarSdk from "@stellar/stellar-sdk";
import * as og from "./lib/orbitguard.mjs";

const {
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  nativeToScVal,
  scValToNative,
  xdr,
} = StellarSdk;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const POLICY_WASM = path.join(ROOT, "target/wasm32v1-none/release/orbitguard_policy.wasm");
const SMART_ACCOUNT_WASM = path.join(ROOT, "target/wasm32v1-none/release/sorofence_smart_account.wasm");
const XLM = og.ONE_XLM;

const P256_N = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const P256_HALF_N = P256_N >> 1n;

const log = (...parts) => console.log(`[${new Date().toISOString().slice(11, 19)}]`, ...parts);

const sha256Buf = (data) => crypto.createHash("sha256").update(data).digest();
const bytesScVal = (buf) => nativeToScVal(Buffer.from(buf), { type: "bytes" });
const addrScVal = (addr) => Address.fromString(addr).toScVal();
const i128ScVal = (val) => nativeToScVal(BigInt(val), { type: "i128" });
const u32ScVal = (val) => nativeToScVal(Number(val), { type: "u32" });
const boolScVal = (val) => nativeToScVal(Boolean(val));
const optBytesScVal = (buf) => (buf ? bytesScVal(buf) : xdr.ScVal.scvVoid());

function lowS(sig) {
  const r = sig.subarray(0, 32);
  let s = BigInt("0x" + sig.subarray(32, 64).toString("hex"));
  if (s > P256_HALF_N) s = P256_N - s;
  const sBuf = Buffer.from(s.toString(16).padStart(64, "0"), "hex");
  return Buffer.concat([r, sBuf]);
}

function merkleLeaf(merchantAddr, saltBuf) {
  const addrXdr = Address.fromString(merchantAddr).toScVal().toXDR();
  return sha256Buf(Buffer.concat([Buffer.from("SF_MERKLE_LEAF_V1", "utf8"), addrXdr, saltBuf]));
}

function merkleNode(a, b) {
  const [left, right] = Buffer.compare(a, b) <= 0 ? [a, b] : [b, a];
  return sha256Buf(Buffer.concat([Buffer.from("SF_MERKLE_NODE_V1", "utf8"), left, right]));
}

function computeCosignDigest({ contractId, agentAddr, merchantAddr, amount, intentHash, expiryLedger }) {
  const amtBuf = Buffer.alloc(16);
  let v = BigInt(amount);
  for (let i = 15; i >= 0; i--) {
    amtBuf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  const expBuf = Buffer.alloc(4);
  expBuf.writeUInt32BE(Number(expiryLedger), 0);
  return sha256Buf(
    Buffer.concat([
      Buffer.from("SF_COSIGN_V1", "utf8"),
      Address.fromString(contractId).toScVal().toXDR(),
      Address.fromString(agentAddr).toScVal().toXDR(),
      Address.fromString(merchantAddr).toScVal().toXDR(),
      amtBuf,
      intentHash,
      expBuf,
    ]),
  );
}

function sessionPolicyToScVal(policy) {
  const merchants = policy.allowed_merchants.map((m) => addrScVal(m));
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("active"), val: boolScVal(policy.active) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("allowed_merchants"), val: xdr.ScVal.scvVec(merchants) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("allowed_token"), val: addrScVal(policy.allowed_token) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("daily_limit"), val: i128ScVal(policy.daily_limit) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("expires_at"), val: nativeToScVal(BigInt(policy.expires_at), { type: "u64" }) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("per_tx_limit"), val: i128ScVal(policy.per_tx_limit) }),
  ]);
}

function ed25519AccountSigner(keypair) {
  return async (_preimage, payload) => ({
    signatureScVal: xdr.ScVal.scvVec([
      xdr.ScVal.scvSymbol("Ed25519"),
      bytesScVal(keypair.rawPublicKey()),
      bytesScVal(keypair.sign(Buffer.from(payload))),
    ]),
  });
}

function webauthnAccountSigner(p256PrivateKey, { overrideChallenge = null } = {}) {
  return async (_preimage, payload) => {
    const rpIdHash = sha256Buf(Buffer.from("sorofence.stellar.org", "utf8"));
    const authData = Buffer.concat([rpIdHash, Buffer.from([0x05, 0, 0, 0, 1])]); // UP|UV flags
    const challenge = overrideChallenge || Buffer.from(payload).toString("base64url");
    const clientDataJson = Buffer.from(
      JSON.stringify({
        type: "webauthn.get", challenge, origin: "https://sorofence.stellar.org", crossOrigin: false,
        other_keys_can_be_added_here: "do not compare clientDataJSON against a template",
      }),
      "utf8",
    );
    const clientHash = sha256Buf(clientDataJson);
    const sig = lowS(
      crypto.sign("sha256", Buffer.concat([authData, clientHash]), {
        key: p256PrivateKey,
        dsaEncoding: "ieee-p1363",
      }),
    );
    return {
      signatureScVal: xdr.ScVal.scvVec([
        xdr.ScVal.scvSymbol("WebAuthn"),
        xdr.ScVal.scvMap([
          new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("authenticator_data"), val: bytesScVal(authData) }),
          new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("client_data_json"), val: bytesScVal(clientDataJson) }),
          new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("signature"), val: bytesScVal(sig) }),
        ]),
      ]),
    };
  };
}

async function simulateView({ rpc, sourcePubkey, contractId, method, args = [] }) {
  const account = await og.retryRpc(() => rpc.getAccount(sourcePubkey), { label: `view-acct:${method}` });
  const tx = new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase: og.TESTNET.networkPassphrase,
  })
    .addOperation(new Contract(contractId).call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await og.retryRpc(() => rpc.simulateTransaction(tx), { label: `view:${method}` });
  if (StellarSdk.rpc.Api.isSimulationError(sim) || !sim.result?.retval) {
    throw new Error(`view ${method} failed: ${sim.error || "no retval"}`);
  }
  return scValToNative(sim.result.retval);
}

async function callPolicy({ rpc, contractId, signer, method, args, id, label }) {
  const contract = new Contract(contractId);
  const submitted = await og.submitOps({
    rpc,
    sourceKeypair: signer,
    operations: [contract.call(method, ...args)],
    label: id,
  });
  const metrics = submitted.metrics;
  const { outcome, decoded } = og.policyObservation(method, args, submitted);
  const step = {
    id,
    label,
    method,
    tx_hash: submitted.hash,
    ledger: submitted.ledger,
    status: "SUCCESS",
    explorer_url: `${og.TESTNET.explorerBase}/tx/${submitted.hash}`,
    outcome,
    ...metrics,
  };
  log(`  [${id}] ${method} -> ${outcome} | tx ${submitted.hash.slice(0, 10)}… (L${submitted.ledger}) | fee ${metrics.fee_charged_stroops} | cpu ${metrics.cpu_insns}`);
  return { step, decoded };
}

async function invokeWithSmartAccountAuth({
  rpc,
  sponsorKeypair,
  smartAccountId,
  signerFn,
  signerMode,
  targetContractId,
  method,
  args,
  id,
  label,
  expectedCode = null,
}) {
  const target = new Contract(targetContractId);
  const sponsorAccount = await og.retryRpc(() => rpc.getAccount(sponsorKeypair.publicKey()), { label: `acct:${id}` });
  const probeTx = new TransactionBuilder(sponsorAccount, {
    fee: BASE_FEE,
    networkPassphrase: og.TESTNET.networkPassphrase,
  })
    .addOperation(target.call(method, ...args))
    .setTimeout(60)
    .build();

  const recSim = await og.retryRpc(() => rpc.simulateTransaction(probeTx), { label: `rec:${id}` });
  if (StellarSdk.rpc.Api.isSimulationError(recSim)) {
    throw new Error(`[${id}] recording simulation failed: ${recSim.error}`);
  }
  const latestLedger = (await rpc.getLatestLedger()).sequence;
  const validUntil = latestLedger + 100;
  const rawAuths = recSim.result?.auth || [];
  if (rawAuths.length === 0) throw new Error(`[${id}] expected >=1 auth entry`);

  const signedAuths = [];
  for (const entry of rawAuths) {
    const signed = await authorizeEntry(entry, signerFn, validUntil, og.TESTNET.networkPassphrase, smartAccountId);
    signedAuths.push(signed);
  }

  const invokeOp = Operation.invokeHostFunction({
    func: xdr.HostFunction.hostFunctionTypeInvokeContract(
      new xdr.InvokeContractArgs({
        contractAddress: Address.fromString(targetContractId).toScAddress(),
        functionName: method,
        args,
      }),
    ),
    auth: signedAuths,
  });
  const sponsorAccount2 = await og.retryRpc(() => rpc.getAccount(sponsorKeypair.publicKey()), { label: `acct2:${id}` });
  const signedTx = new TransactionBuilder(sponsorAccount2, {
    fee: BASE_FEE,
    networkPassphrase: og.TESTNET.networkPassphrase,
  })
    .addOperation(invokeOp)
    .setTimeout(60)
    .build();

  const enfSim = await og.retryRpc(() => rpc.simulateTransaction(signedTx), { label: `enf:${id}` });
  if (expectedCode !== null) {
    if (!StellarSdk.rpc.Api.isSimulationError(enfSim)) {
      throw new Error(`[${id}] expected __check_auth rejection, but simulation succeeded!`);
    }
    return og.authorizationSimulationObservation(enfSim, expectedCode);
  }
  if (StellarSdk.rpc.Api.isSimulationError(enfSim)) {
    throw new Error(`[${id}] enforcing __check_auth simulation failed: ${enfSim.error}`);
  }

  const assembled = StellarSdk.rpc.assembleTransaction(signedTx, enfSim).build();
  assembled.sign(sponsorKeypair);
  const sendRes = await og.retryRpc(() => rpc.sendTransaction(assembled), { label: `send:${id}` });
  if (sendRes.status === "ERROR") throw new Error(`[${id}] sendTransaction error: ${JSON.stringify(sendRes.errorResult)}`);

  let finalTx = null;
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const poll = await og.retryRpc(() => rpc.getTransaction(sendRes.hash), { label: `poll:${id}` });
    if (poll.status === "SUCCESS") {
      finalTx = poll;
      break;
    }
    if (poll.status === "FAILED") throw new Error(`[${id}] tx FAILED: ${sendRes.hash}`);
  }
  if (!finalTx) throw new Error(`[${id}] poll timeout: ${sendRes.hash}`);
  const metrics = og.transactionMetrics(finalTx);
  const step = {
    id,
    label,
    method,
    signer_mode: signerMode,
    tx_hash: sendRes.hash,
    ledger: finalTx.ledger,
    status: "SUCCESS",
    explorer_url: `${og.TESTNET.explorerBase}/tx/${sendRes.hash}`,
    outcome: `AUTHORIZED_BY___check_auth(${signerMode})`,
    ...metrics,
  };
  log(`  [${id}] ${method} (${signerMode}) -> SUCCESS | tx ${sendRes.hash.slice(0, 10)}… (L${finalTx.ledger}) | fee ${metrics.fee_charged_stroops} | cpu ${metrics.cpu_insns}`);
  return { step };
}

async function main() {
  const runDir = og.proofRunDirectory(ROOT, process.argv.slice(2));
  const OUTPUT_PATH = path.join(runDir, "passkey-onchain-proof.json");
  const rpc = og.createRpcServer();
  const policyWasmBuf = fs.readFileSync(POLICY_WASM);
  const saWasmBuf = fs.readFileSync(SMART_ACCOUNT_WASM);
  const policyWasmSha = sha256Buf(policyWasmBuf).toString("hex");
  const saWasmSha = sha256Buf(saWasmBuf).toString("hex");
  log(`Loaded WASMs: OrbitGuardPolicy (${policyWasmBuf.length} B), SoroFenceSmartAccount (${saWasmBuf.length} B)`);

  // Ephemeral in-memory Friendbot accounts (zero secrets saved)
  const owner = Keypair.random();
  const agent = Keypair.random();
  const facilitator = Keypair.random();
  const m0 = Keypair.random();
  const m1 = Keypair.random();
  const m2 = Keypair.random();
  const m3 = Keypair.random();
  const rogue = Keypair.random();
  const cosigner = Keypair.random();
  const saOwnerEd = Keypair.random();
  const saSessionEd = Keypair.random();

  // Ephemeral software P-256 (secp256r1) key pair for the passkey demo
  const { publicKey: p256Pub, privateKey: p256Priv } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const jwk = p256Pub.export({ format: "jwk" });
  const passkeyPk65 = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ]);

  log("Funding ephemeral Stellar Testnet accounts via Friendbot...");
  await Promise.all([
    og.fundWithFriendbot(owner.publicKey()),
    og.fundWithFriendbot(agent.publicKey()),
    og.fundWithFriendbot(facilitator.publicKey()),
    og.fundWithFriendbot(m2.publicKey()),
    og.fundWithFriendbot(rogue.publicKey()),
  ]);

  // =========================================================================
  // PART A — OrbitGuardPolicy (Merkle-Blind Allowlist + Tier-2 Co-Signer)
  // =========================================================================
  log("\n=== PART A: Deploying OrbitGuardPolicy ===");
  const policyDeployed = await og.deployContract({
    rpc,
    ownerKeypair: owner,
    wasm: policyWasmBuf,
    constructorArgs: [addrScVal(owner.publicKey()), addrScVal(og.NATIVE_SAC_TESTNET)],
  });
  const policyId = policyDeployed.contractId;
  log(`Deployed OrbitGuardPolicy: ${policyId}`);

  await og.submitOps({
    rpc,
    sourceKeypair: owner,
    operations: [new Contract(policyId).call("deposit", i128ScVal(20n * XLM))],
    label: "deposit",
  });
  // Register agent with EMPTY plaintext merchant list (payment destinations remain visible)
  await og.submitOps({
    rpc,
    sourceKeypair: owner,
    operations: [
      new Contract(policyId).call(
        "register_agent",
        addrScVal(agent.publicKey()),
        og.policyToScVal({
          active: true,
          per_tx_limit: 5n * XLM,
          daily_limit: 10n * XLM,
          allowed_merchants: [],
          expires_at: 0,
        }),
      ),
    ],
    label: "register_agent_empty_plaintext",
  });

  // Build 4-merchant salted SHA-256 Merkle tree (depth 2)
  const s0 = sha256Buf(Buffer.from("v8-salt-0"));
  const s1 = sha256Buf(Buffer.from("v8-salt-1"));
  const s2 = sha256Buf(Buffer.from("v8-salt-2"));
  const s3 = sha256Buf(Buffer.from("v8-salt-3"));
  const l0 = merkleLeaf(m0.publicKey(), s0);
  const l1 = merkleLeaf(m1.publicKey(), s1);
  const l2 = merkleLeaf(m2.publicKey(), s2);
  const l3 = merkleLeaf(m3.publicKey(), s3);
  const n01 = merkleNode(l0, l1);
  const n23 = merkleNode(l2, l3);
  const merkleRoot = merkleNode(n01, n23);
  const proofM2 = [l3, n01];
  const proofM2ScVal = xdr.ScVal.scvVec(proofM2.map((b) => bytesScVal(b)));

  const policySteps = [];

  // v8-01: Commit 32-byte Merkle root on-chain
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: owner,
        method: "set_merchant_merkle_root",
        args: [addrScVal(agent.publicKey()), bytesScVal(merkleRoot)],
        id: "v8-01-set-merkle-root",
        label: "Owner commits 32-byte Merkle-Blind merchant root (no stored plaintext allowlist)",
      })
    ).step,
  );

  // Verify pure view `verify_merkle_proof` returns true on-chain!
  const merkleCheck = await simulateView({
    rpc,
    sourcePubkey: owner.publicKey(),
    contractId: policyId,
    method: "verify_merkle_proof",
    args: [bytesScVal(merkleRoot), addrScVal(m2.publicKey()), bytesScVal(s2), proofM2ScVal],
  });
  if (merkleCheck !== true) throw new Error(`on-chain verify_merkle_proof returned ${merkleCheck}`);
  log("  Verified on-chain verify_merkle_proof(m2) === true");

  // v8-02: Merkle-Blind spend APPROVED (1 XLM, 0 plaintext vendors stored)
  const intent1 = sha256Buf(Buffer.from("v8-intent-merkle-1xlm"));
  const r2 = await callPolicy({
    rpc,
    contractId: policyId,
    signer: agent,
    method: "spend_guarded",
    args: [
      addrScVal(agent.publicKey()),
      addrScVal(m2.publicKey()),
      i128ScVal(1n * XLM),
      optBytesScVal(s2),
      proofM2ScVal,
      bytesScVal(intent1),
      u32ScVal(0),
      optBytesScVal(null),
    ],
    id: "v8-02-merkle-approved",
    label: "Agent spends 1 XLM via O(log N) Merkle-Blind proof (no stored plaintext allowlist)",
  });
  if (r2.step.outcome !== "APPROVED") throw new Error(`expected APPROVED, got ${r2.step.outcome}`);
  policySteps.push(r2.step);

  // v8-03: Rogue merchant with stolen proof -> DENIED:MerkleProofInvalid (0 XLM moved!)
  const r3 = await callPolicy({
    rpc,
    contractId: policyId,
    signer: agent,
    method: "spend_guarded",
    args: [
      addrScVal(agent.publicKey()),
      addrScVal(rogue.publicKey()),
      i128ScVal(1n * XLM),
      optBytesScVal(s2),
      proofM2ScVal,
      bytesScVal(intent1),
      u32ScVal(0),
      optBytesScVal(null),
    ],
    id: "v8-03-merkle-rogue-denied",
    label: "Rogue merchant with stolen proof denied non-silently (MerkleProofInvalid, 0 XLM)",
  });
  if (r3.step.outcome !== "DENIED:MerkleProofInvalid") {
    throw new Error(`expected DENIED:MerkleProofInvalid, got ${r3.step.outcome}`);
  }
  policySteps.push(r3.step);

  // v8-04: Configure Tier-2 Semantic Firewall Ed25519 Co-Signer (fast_lane = 1 XLM)
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: owner,
        method: "configure_cosigner",
        args: [addrScVal(agent.publicKey()), bytesScVal(cosigner.rawPublicKey()), i128ScVal(1n * XLM), boolScVal(true)],
        id: "v8-04-configure-cosigner",
        label: "Owner arms Tier-2 Semantic Firewall Ed25519 co-signer (fast_lane = 1 XLM)",
      })
    ).step,
  );

  // v8-05: Tier-2 (3 XLM > 1 XLM) WITHOUT co-signer -> DENIED:CosignerRequired
  const intentTier2 = sha256Buf(Buffer.from("v8-intent-tier2-3xlm"));
  const latestLedger = (await rpc.getLatestLedger()).sequence;
  const cosignExpiry = latestLedger + 200;
  const r5 = await callPolicy({
    rpc,
    contractId: policyId,
    signer: agent,
    method: "spend_guarded",
    args: [
      addrScVal(agent.publicKey()),
      addrScVal(m2.publicKey()),
      i128ScVal(3n * XLM),
      optBytesScVal(s2),
      proofM2ScVal,
      bytesScVal(intentTier2),
      u32ScVal(cosignExpiry),
      optBytesScVal(null),
    ],
    id: "v8-05-tier2-missing-cosign",
    label: "Tier-2 spend (3 XLM > 1 XLM fast-lane) without co-signer denied (CosignerRequired)",
  });
  if (r5.step.outcome !== "DENIED:CosignerRequired") {
    throw new Error(`expected DENIED:CosignerRequired, got ${r5.step.outcome}`);
  }
  policySteps.push(r5.step);

  // Compute SF_COSIGN_V1 digest locally and cross-check bit-for-bit with on-chain `compute_cosign_digest`!
  const localDigest = computeCosignDigest({
    contractId: policyId,
    agentAddr: agent.publicKey(),
    merchantAddr: m2.publicKey(),
    amount: 3n * XLM,
    intentHash: intentTier2,
    expiryLedger: cosignExpiry,
  });
  const onchainDigest = Buffer.from(
    await simulateView({
      rpc,
      sourcePubkey: owner.publicKey(),
      contractId: policyId,
      method: "compute_cosign_digest",
      args: [
        addrScVal(agent.publicKey()),
        addrScVal(m2.publicKey()),
        i128ScVal(3n * XLM),
        bytesScVal(intentTier2),
        u32ScVal(cosignExpiry),
      ],
    }),
  );
  if (!localDigest.equals(onchainDigest)) {
    throw new Error(`SF_COSIGN_V1 mismatch! local=${localDigest.toString("hex")} onchain=${onchainDigest.toString("hex")}`);
  }
  log(`  Verified SF_COSIGN_V1 digest bit-for-bit with on-chain view: ${localDigest.toString("hex").slice(0, 16)}…`);

  // Real Ed25519 co-signature by independent Semantic Firewall!
  const cosignSig = cosigner.sign(localDigest);

  // v8-06: Tier-2 (3 XLM) WITH Merkle proof + valid Ed25519 co-signature -> APPROVED!
  const r6 = await callPolicy({
    rpc,
    contractId: policyId,
    signer: agent,
    method: "spend_guarded",
    args: [
      addrScVal(agent.publicKey()),
      addrScVal(m2.publicKey()),
      i128ScVal(3n * XLM),
      optBytesScVal(s2),
      proofM2ScVal,
      bytesScVal(intentTier2),
      u32ScVal(cosignExpiry),
      optBytesScVal(cosignSig),
    ],
    id: "v8-06-tier2-cosigned-approved",
    label: "Tier-2 spend (3 XLM) approved with Merkle-Blind proof + Semantic Firewall Ed25519 co-sign",
  });
  if (r6.step.outcome !== "APPROVED") throw new Error(`expected APPROVED, got ${r6.step.outcome}`);
  policySteps.push(r6.step);

  // v8-07: Replaying EXACT SAME valid Ed25519 co-signature -> DENIED:CosignerReplayed!
  const r7 = await callPolicy({
    rpc,
    contractId: policyId,
    signer: agent,
    method: "spend_guarded",
    args: [
      addrScVal(agent.publicKey()),
      addrScVal(m2.publicKey()),
      i128ScVal(3n * XLM),
      optBytesScVal(s2),
      proofM2ScVal,
      bytesScVal(intentTier2),
      u32ScVal(cosignExpiry),
      optBytesScVal(cosignSig),
    ],
    id: "v8-07-tier2-cosign-replayed",
    label: "Replaying consumed Tier-2 Ed25519 co-signature blocked (CosignerReplayed, 0 XLM)",
  });
  if (r7.step.outcome !== "DENIED:CosignerReplayed") {
    throw new Error(`expected DENIED:CosignerReplayed, got ${r7.step.outcome}`);
  }
  policySteps.push(r7.step);

  const auditHead = await simulateView({
    rpc,
    sourcePubkey: owner.publicKey(),
    contractId: policyId,
    method: "get_audit_chain",
    args: [],
  });
  log(`  OrbitGuardPolicy audit chain: seq #${auditHead.seq}, head ${Buffer.from(auditHead.head).toString("hex")}`);

  // =========================================================================
  // PART B — SoroFenceSmartAccount (Dual-Curve WebAuthn/Passkey + Ed25519)
  // =========================================================================
  log("\n=== PART B: Deploying SoroFenceSmartAccount (Dual-Curve secp256r1 + Ed25519) ===");
  const saDeployed = await og.deployContract({
    rpc,
    ownerKeypair: facilitator,
    wasm: saWasmBuf,
    constructorArgs: [bytesScVal(saOwnerEd.rawPublicKey())],
  });
  const saId = saDeployed.contractId;
  log(`Deployed SoroFenceSmartAccount: ${saId}`);

  // Fund Smart Account with 10 XLM via native SAC transfer
  const fundTx = await og.submitOps({
    rpc,
    sourceKeypair: facilitator,
    operations: [
      new Contract(og.NATIVE_SAC_TESTNET).call(
        "transfer",
        addrScVal(facilitator.publicKey()),
        addrScVal(saId),
        i128ScVal(10n * XLM),
      ),
    ],
    label: "fund_smart_account_v2",
  });
  log(`  Funded SmartAccount v2 with 10 XLM: tx ${fundTx.hash.slice(0, 10)}…`);

  const saSteps = [];

  // sa-v8-01: Owner Ed25519 attaches 65-byte P-256 Passkey via __check_auth
  saSteps.push(
    (
      await invokeWithSmartAccountAuth({
        rpc,
        sponsorKeypair: facilitator,
        smartAccountId: saId,
        signerFn: ed25519AccountSigner(saOwnerEd),
        signerMode: "OwnerEd25519",
        targetContractId: saId,
        method: "set_owner_passkey",
        args: [bytesScVal(passkeyPk65)],
        id: "sa-v8-01-attach-passkey",
        label: "Owner Ed25519 attaches 65-byte SEC1 P-256 Passkey via __check_auth",
      })
    ).step,
  );

  // sa-v8-02: Software-generated WebAuthn assertion (`secp256r1_verify`) authorizes AI Ed25519 Session Key!!
  saSteps.push((await invokeWithSmartAccountAuth({
    rpc, sponsorKeypair: facilitator, smartAccountId: saId,
    signerFn: ed25519AccountSigner(saOwnerEd), signerMode: "OwnerEd25519",
    targetContractId: saId, method: "set_webauthn_policy",
    args: [xdr.ScVal.scvMap([
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("origin"), val: bytesScVal(Buffer.from("https://sorofence.stellar.org")) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("rp_id_hash"), val: bytesScVal(sha256Buf(Buffer.from("sorofence.stellar.org"))) }),
    ])],
    id: "sa-v8-01b-bind-webauthn", label: "Owner binds WebAuthn RP ID, origin and mandatory UP/UV",
  })).step);
  const sessionPolicyScVal = sessionPolicyToScVal({
    active: true,
    allowed_token: og.NATIVE_SAC_TESTNET,
    allowed_merchants: [m2.publicKey()],
    per_tx_limit: 2n * XLM,
    daily_limit: 5n * XLM,
    expires_at: Math.floor(Date.now() / 1000) + 86_400,
  });
  saSteps.push(
    (
      await invokeWithSmartAccountAuth({
        rpc,
        sponsorKeypair: facilitator,
        smartAccountId: saId,
        signerFn: webauthnAccountSigner(p256Priv),
        signerMode: "WebAuthn_secp256r1",
        targetContractId: saId,
        method: "add_session_key",
        args: [bytesScVal(saSessionEd.rawPublicKey()), sessionPolicyScVal],
        id: "sa-v8-02-webauthn-add-session",
        label: "Software-generated WebAuthn assertion (native secp256r1_verify) grants scoped AI Ed25519 session key",
      })
    ).step,
  );

  // sa-v8-03: AI Agent Ed25519 Session Key authorizes facilitator-sponsored native SEP-41 XLM transfer (1.5 XLM)!
  saSteps.push(
    (
      await invokeWithSmartAccountAuth({
        rpc,
        sponsorKeypair: facilitator,
        smartAccountId: saId,
        signerFn: ed25519AccountSigner(saSessionEd),
        signerMode: "AgentSessionEd25519",
        targetContractId: og.NATIVE_SAC_TESTNET,
        method: "transfer",
        args: [addrScVal(saId), addrScVal(m2.publicKey()), i128ScVal(15_000_000n)],
        id: "sa-v8-03-session-x402-transfer",
        label: "Passkey-granted AI Ed25519 session key authorizes native SEP-41 XLM transfer (1.5 XLM)",
      })
    ).step,
  );

  const rejSelf = await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: facilitator,
    smartAccountId: saId,
    signerFn: ed25519AccountSigner(saSessionEd),
    signerMode: "AgentSessionEd25519",
    targetContractId: saId,
    method: "set_paused",
    args: [boolScVal(false)],
    id: "sa-v8-06-session-self-escalation-rejected",
    label: "AI session key attempting set_paused(false) rejected (#9 SelfCallForbidden)",
    expectedCode: 9,
  });

  // sa-v8-04: WebAuthn owner authorizes emergency pause.
  saSteps.push(
    (
      await invokeWithSmartAccountAuth({
        rpc,
        sponsorKeypair: facilitator,
        smartAccountId: saId,
        signerFn: webauthnAccountSigner(p256Priv),
        signerMode: "WebAuthn_secp256r1",
        targetContractId: saId,
        method: "set_paused",
        args: [boolScVal(true)],
        id: "sa-v8-04-passkey-emergency-pause",
        label: "Software-generated WebAuthn assertion (native secp256r1_verify) triggers emergency pause via __check_auth",
      })
    ).step,
  );

  // Negative live simulations on Testnet RPC:
  const rejReplay = await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: facilitator,
    smartAccountId: saId,
    signerFn: webauthnAccountSigner(p256Priv, { overrideChallenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }),
    signerMode: "WebAuthn_replayed_challenge",
    targetContractId: saId,
    method: "set_paused",
    args: [boolScVal(false)],
    id: "sa-v8-05-webauthn-replay-rejected",
    label: "Replayed WebAuthn assertion with wrong challenge rejected (#22)",
    expectedCode: 22,
  });



  const evidence = {
    schema: "sorofence.v8-onchain-proof.v1",
    generated_at: new Date().toISOString(),
    network: "testnet",
    rpc_url: og.TESTNET.rpcUrl,
    explorer_base: og.TESTNET.explorerBase,
    ephemeral_keys_note: "All Testnet Ed25519 and P-256 Passkey pairs were ephemeral in-memory keys; zero secrets written.",
    policy_v8: {
      contract_id: policyId,
      explorer_url: `${og.TESTNET.explorerBase}/contract/${policyId}`,
      owner: owner.publicKey(),
      agent: agent.publicKey(),
      cosigner_ed25519_pubkey_hex: Buffer.from(cosigner.rawPublicKey()).toString("hex"),
      plaintext_allowed_merchants_count: 0,
      merkle_tree_merchants_count: 4,
      merkle_root_hex: merkleRoot.toString("hex"),
      cosign_digest_hex: localDigest.toString("hex"),
      cosign_digest_onchain_matched: true,
      audit_head_seq: Number(auditHead.seq),
      audit_head_hex: Buffer.from(auditHead.head).toString("hex"),
      wasm: { size: policyWasmBuf.length, sha256: policyWasmSha },
      steps: policySteps,
    },
    smart_account_v2: {
      contract_id: saId,
      explorer_url: `${og.TESTNET.explorerBase}/contract/${saId}`,
      owner_ed25519_pubkey_hex: Buffer.from(saOwnerEd.rawPublicKey()).toString("hex"),
      owner_passkey_secp256r1_sec1_hex: passkeyPk65.toString("hex"),
      session_ed25519_pubkey_hex: Buffer.from(saSessionEd.rawPublicKey()).toString("hex"),
      facilitator: facilitator.publicKey(),
      merchant: m2.publicKey(),
      fund_tx_hash: fundTx.hash,
      wasm: { size: saWasmBuf.length, sha256: saWasmSha },
      steps: saSteps,
      rejected_simulations: [
        { id: "sa-v8-05-webauthn-replay-rejected", expected: "WebAuthnChallengeMismatch (#22)", ...rejReplay },
        { id: "sa-v8-06-session-self-escalation-rejected", expected: "SelfCallForbidden (#9)", ...rejSelf },
      ],
    },
    summary: {
      total_txs: policySteps.length + saSteps.length,
      policy_v8_txs: policySteps.length,
      smart_account_v2_txs: saSteps.length,
      rejected_simulations: 2,
      all_success: [...policySteps, ...saSteps].every((step) => step.status === "SUCCESS"),
    },
  };

  const secretHits = og.findSecretLikePaths(evidence);
  if (secretHits.length > 0) {
    throw new Error(`Refusing to write evidence: secret-like paths found: ${JSON.stringify(secretHits)}`);
  }

  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(evidence, null, 2) + "\n", "utf8");
  log(`\n=== TESTNET RECEIPTS (${evidence.summary.total_txs} SUCCESS txs + 2 separate authorization simulations) ===`);
  log(`Wrote ${path.relative(ROOT, OUTPUT_PATH)} (0 secrets)`);
}

main().catch((err) => {
  console.error("Passkey on-chain proof failed:", err);
  process.exit(1);
});
