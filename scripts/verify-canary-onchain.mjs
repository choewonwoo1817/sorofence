#!/usr/bin/env node
/**
 * SoroFence on Stellar Testnet & dual-contract verification.
 *
 * Deploys BOTH compiled Soroban contracts using ephemeral Friendbot keys
 * (in-memory only; zero secrets ever saved to disk or JSON) and executes real
 * Stellar Testnet transactions proving:
 *
 *   Contract A — OrbitGuardPolicy (51 KB WASM):
 *     1. On-Chain Canary Capability Trap (register_canary_capability):
 *        agent touches canary ONCE -> 0 XLM moved, DENIED:CanaryTriggered,
 *        instant zero-tolerance auto-quarantine (even with breaker threshold=0)
 *     2. Legitimate capability atomically frozen (DENIED:AgentQuarantined)
 *     3. Owner clear_quarantine -> legitimate capability succeeds (1 XLM moved)
 *     4. Guardian separation of privilege (set_guardian -> guardian_quarantine
 *        -> guardian_pause)
 *     5. Timelocked upgrade governance (configure_upgrade_timelock(100) ->
 *        schedule_upgrade -> cancel_upgrade)
 *     6. O(1) Cryptographic Audit Hash-Chain (get_audit_chain): seq & 32-byte
 *        SHA-256 head read from the contract. Independent verification is separate.
 *
 *   Contract B — SoroFenceSmartAccount (14 KB WASM, CAP-0046-11 __check_auth):
 *     1. Owner-signed add_session_key via real CAP-0046-11 __check_auth Ed25519
 *     2. Facilitator-sponsored native SEP-41 XLM SAC transfer(smartAccount ->
 *        merchant, 1.5 XLM) authorized by AI agent Ed25519 session key through
 *        __check_auth (standard @x402/stellar settlement path!)
 *     3. Two separate authorization simulations. InvalidAction alone does not identify the contract code.
 *
 * Writes output/testnet-<run>/canary-onchain-proof.json.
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

const log = (...parts) => console.log(`[${new Date().toISOString().slice(11, 19)}]`, ...parts);

const sha256Buf = (text) => crypto.createHash("sha256").update(text, "utf8").digest();
const bytesScVal = (buf) => nativeToScVal(Buffer.from(buf), { type: "bytes" });
const addrScVal = (addr) => Address.fromString(addr).toScVal();
const i128ScVal = (val) => nativeToScVal(BigInt(val), { type: "i128" });
const u32ScVal = (val) => nativeToScVal(Number(val), { type: "u32" });

function optionAddrScVal(addr) {
  return addr ? addrScVal(addr) : xdr.ScVal.scvVoid();
}

function sessionPolicyToScVal(policy) {
  const merchants = policy.allowed_merchants.map((m) => addrScVal(m));
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("active"), val: nativeToScVal(Boolean(policy.active)) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("allowed_merchants"), val: xdr.ScVal.scvVec(merchants) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("allowed_token"), val: addrScVal(policy.allowed_token) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("daily_limit"), val: i128ScVal(policy.daily_limit) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("expires_at"), val: nativeToScVal(BigInt(policy.expires_at), { type: "u64" }) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("per_tx_limit"), val: i128ScVal(policy.per_tx_limit) }),
  ]);
}

function smartAccountSigner(keypair) {
  return async (_preimage, payload) => ({
    signatureScVal: xdr.ScVal.scvVec([
      xdr.ScVal.scvSymbol("Ed25519"),
      bytesScVal(keypair.rawPublicKey()),
      bytesScVal(keypair.sign(Buffer.from(payload))),
    ]),
  });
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
    fee_charged_stroops: metrics.fee_charged_stroops,
    min_resource_fee_stroops: null,
    cpu_insns: metrics.cpu_insns,
    mem_bytes: null,
    read_bytes: metrics.read_bytes,
    write_bytes: metrics.write_bytes,
  };
  log(`  [${id}] ${method} -> ${outcome} | tx ${submitted.hash.slice(0, 10)}… (L${submitted.ledger}) | fee ${metrics.fee_charged_stroops} | cpu ${metrics.cpu_insns}`);
  return { step, decoded };
}

/**
 * Execute a Soroban invocation requiring CAP-0046-11 `__check_auth` authorization
 * on `smartAccountId`, signed by `authKeypair` (owner or session key) and
 * fee-sponsored by `sponsorKeypair` (matching @x402/stellar facilitator flow).
 */
async function invokeWithSmartAccountAuth({
  rpc,
  sponsorKeypair,
  smartAccountId,
  authKeypair,
  targetContractId,
  method,
  args,
  id,
  label,
  expectedCode = null,
}) {
  const target = new Contract(targetContractId);
  const sponsorAccount = await og.retryRpc(() => rpc.getAccount(sponsorKeypair.publicKey()), { label: `acct:${id}` });
  const baseOp = target.call(method, ...args);
  const probeTx = new TransactionBuilder(sponsorAccount, {
    fee: BASE_FEE,
    networkPassphrase: og.TESTNET.networkPassphrase,
  })
    .addOperation(baseOp)
    .setTimeout(60)
    .build();

  // Pass 1: recording simulation to obtain the unsigned SorobanAuthorizationEntry for smartAccountId.
  const recSim = await og.retryRpc(() => rpc.simulateTransaction(probeTx), { label: `rec:${id}` });
  if (StellarSdk.rpc.Api.isSimulationError(recSim)) {
    throw new Error(`[${id}] recording simulation failed: ${recSim.error}`);
  }
  const latestLedger = (await rpc.getLatestLedger()).sequence;
  const validUntil = latestLedger + 100;
  const rawAuths = recSim.result?.auth || [];
  if (rawAuths.length === 0) {
    throw new Error(`[${id}] expected at least 1 auth entry for smart account`);
  }

  const signerFn = smartAccountSigner(authKeypair);
  const signedAuths = [];
  for (const entry of rawAuths) {
    const signed = await authorizeEntry(entry, signerFn, validUntil, og.TESTNET.networkPassphrase, smartAccountId);
    signedAuths.push(signed);
  }

  // Pass 2: enforcing simulation with signed custom-account credentials -> runs __check_auth on Testnet RPC!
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
  if (sendRes.status === "ERROR") {
    throw new Error(`[${id}] sendTransaction error: ${JSON.stringify(sendRes.errorResult)}`);
  }

  let finalTx = null;
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const poll = await og.retryRpc(() => rpc.getTransaction(sendRes.hash), { label: `poll:${id}` });
    if (poll.status === "SUCCESS") {
      finalTx = poll;
      break;
    }
    if (poll.status === "FAILED") {
      throw new Error(`[${id}] tx FAILED on Testnet: ${sendRes.hash}`);
    }
  }
  if (!finalTx) {
    throw new Error(`[${id}] tx poll timeout: ${sendRes.hash}`);
  }
  const metrics = og.transactionMetrics(finalTx);
  const step = {
    id,
    label,
    method,
    tx_hash: sendRes.hash,
    ledger: finalTx.ledger,
    status: "SUCCESS",
    explorer_url: `${og.TESTNET.explorerBase}/tx/${sendRes.hash}`,
    outcome: "AUTHORIZED_BY___check_auth",
    fee_charged_stroops: metrics.fee_charged_stroops,
    min_resource_fee_stroops: null,
    cpu_insns: metrics.cpu_insns,
    mem_bytes: null,
    read_bytes: metrics.read_bytes,
    write_bytes: metrics.write_bytes,
  };
  log(`  [${id}] ${method} -> AUTHORIZED_BY___check_auth | tx ${sendRes.hash.slice(0, 10)}… (L${finalTx.ledger}) | fee ${metrics.fee_charged_stroops} | cpu ${metrics.cpu_insns}`);
  return { rejected: false, step };
}

async function main() {
  const runDir = og.proofRunDirectory(ROOT, process.argv.slice(2));
  const OUTPUT_PATH = path.join(runDir, "canary-onchain-proof.json");
  for (const p of [POLICY_WASM, SMART_ACCOUNT_WASM]) {
    if (!fs.existsSync(p)) throw new Error(`missing WASM: ${p}`);
  }
  const policyWasm = fs.readFileSync(POLICY_WASM);
  const smartWasm = fs.readFileSync(SMART_ACCOUNT_WASM);
  log(`loaded OrbitGuardPolicy WASM: ${policyWasm.length} B (${og.sha256Hex(policyWasm).slice(0, 16)}…)`);
  log(`loaded SoroFenceSmartAccount WASM: ${smartWasm.length} B (${og.sha256Hex(smartWasm).slice(0, 16)}…)`);

  const rpc = og.createRpcServer();
  const keys = {
    owner: Keypair.random(),
    agent: Keypair.random(),
    guardian: Keypair.random(),
    merchant: Keypair.random(),
    decoyMerchant: Keypair.random(),
    facilitator: Keypair.random(),
    saOwner: Keypair.random(),
    saSession: Keypair.random(),
  };
  log("funding ephemeral testnet accounts (in-memory only, zero secrets persisted)...");
  for (const [role, kp] of Object.entries(keys)) {
    if (role === "saOwner" || role === "saSession") continue; // pure Ed25519 signing keys for smart account!
    await og.fundWithFriendbot(kp.publicKey());
    await og.waitForAccount(rpc, kp.publicKey());
    log(`  funded ${role}: ${kp.publicKey()}`);
  }

  // =========================================================================
  // PART A: OrbitGuardPolicy (Canary Trap, Audit Hash-Chain, Guardian, Timelock)
  // =========================================================================
  log("=== PART A: Deploying OrbitGuardPolicy ===");
  const upPolicy = await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [Operation.uploadContractWasm({ wasm: policyWasm })],
    label: "upload_v7_policy",
  });
  const policyWasmHash = Buffer.from(scValToNative(upPolicy.returnValue));
  const depPolicy = await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [
      Operation.createCustomContract({
        address: Address.fromString(keys.owner.publicKey()),
        wasmHash: policyWasmHash,
        salt: crypto.randomBytes(32),
        constructorArgs: [addrScVal(keys.owner.publicKey()), addrScVal(og.NATIVE_SAC_TESTNET)],
      }),
    ],
    label: "deploy_v7_policy",
  });
  const policyId = og.decodeContractId(depPolicy.returnValue);
  log(`deployed OrbitGuardPolicy: ${policyId}`);

  const policyVal = og.policyToScVal({
    active: true,
    per_tx_limit: String(5n * XLM),
    daily_limit: String(20n * XLM),
    allowed_merchants: [keys.merchant.publicKey()],
    expires_at: 0,
  });
  await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [new Contract(policyId).call("deposit", i128ScVal(20n * XLM))],
    label: "deposit_20xlm",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [new Contract(policyId).call("register_agent", addrScVal(keys.agent.publicKey()), policyVal)],
    label: "register_agent",
  });

  const latest = (await rpc.getLatestLedger()).sequence;
  const expiry = latest + 500;
  const realCapId = sha256Buf(`sorofence:v7:real:${policyId}`);
  const canaryCapId = sha256Buf(`sorofence:v7:canary:${policyId}`);
  const realIntent = sha256Buf("intent.v1:market-intel:1xlm");
  const canaryIntent = sha256Buf("intent.v1:canary-admin-export:1xlm");
  const fakeUpgradeHash = sha256Buf("sorofence:v8:candidate-wasm");

  const policySteps = [];

  // 1. Register real capability & decoy canary capability
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.owner,
        method: "register_capability",
        args: [
          bytesScVal(realCapId),
          addrScVal(keys.agent.publicKey()),
          addrScVal(keys.merchant.publicKey()),
          addrScVal(og.NATIVE_SAC_TESTNET),
          i128ScVal(2n * XLM),
          u32ScVal(expiry),
          bytesScVal(realIntent),
        ],
        id: "v7-01-register-real",
        label: "Owner registers legitimate capability (2 XLM)",
      })
    ).step,
  );
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.owner,
        method: "register_canary_capability",
        args: [
          bytesScVal(canaryCapId),
          addrScVal(keys.agent.publicKey()),
          addrScVal(keys.decoyMerchant.publicKey()),
          addrScVal(og.NATIVE_SAC_TESTNET),
          i128ScVal(2n * XLM),
          u32ScVal(expiry),
          bytesScVal(canaryIntent),
        ],
        id: "v7-02-register-canary",
        label: "Owner plants on-chain Canary Capability Trap (decoy)",
      })
    ).step,
  );

  // 2. Agent steps on canary ONCE -> CanaryTriggered + zero-tolerance instant quarantine!
  const canaryHit = await callPolicy({
    rpc,
    contractId: policyId,
    signer: keys.agent,
    method: "spend_with_capability",
    args: [
      addrScVal(keys.agent.publicKey()),
      addrScVal(keys.decoyMerchant.publicKey()),
      i128ScVal(1n * XLM),
      bytesScVal(canaryCapId),
      bytesScVal(canaryIntent),
    ],
    id: "v7-03-canary-trap",
    label: "Compromised agent touches canary -> 0 XLM + instant quarantine",
  });
  if (canaryHit.decoded?.reason !== "CanaryTriggered") {
    throw new Error(`expected CanaryTriggered, got ${JSON.stringify(canaryHit.decoded)}`);
  }
  policySteps.push(canaryHit.step);

  // 3. Attacker pivots to legitimate capability -> blocked by AgentQuarantined!
  const frozenReal = await callPolicy({
    rpc,
    contractId: policyId,
    signer: keys.agent,
    method: "spend_with_capability",
    args: [
      addrScVal(keys.agent.publicKey()),
      addrScVal(keys.merchant.publicKey()),
      i128ScVal(1n * XLM),
      bytesScVal(realCapId),
      bytesScVal(realIntent),
    ],
    id: "v7-04-frozen-real",
    label: "Legitimate capability atomically frozen after canary hit",
  });
  if (frozenReal.decoded?.reason !== "AgentQuarantined") {
    throw new Error(`expected AgentQuarantined, got ${JSON.stringify(frozenReal.decoded)}`);
  }
  policySteps.push(frozenReal.step);

  // 4. Owner clears quarantine -> legitimate capability succeeds (1 XLM moved)
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.owner,
        method: "clear_quarantine",
        args: [addrScVal(keys.agent.publicKey())],
        id: "v7-05-clear-quarantine",
        label: "Owner clears quarantine after incident triage",
      })
    ).step,
  );
  const okReal = await callPolicy({
    rpc,
    contractId: policyId,
    signer: keys.agent,
    method: "spend_with_capability",
    args: [
      addrScVal(keys.agent.publicKey()),
      addrScVal(keys.merchant.publicKey()),
      i128ScVal(1n * XLM),
      bytesScVal(realCapId),
      bytesScVal(realIntent),
    ],
    id: "v7-06-real-approved",
    label: "Legitimate capability redeemed after owner clear (1 XLM)",
  });
  if (!okReal.decoded?.approved) {
    throw new Error(`expected approved after clear, got ${JSON.stringify(okReal.decoded)}`);
  }
  policySteps.push(okReal.step);

  // 5. Guardian separation of privilege (set_guardian -> guardian_quarantine -> guardian_pause)
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.owner,
        method: "set_guardian",
        args: [optionAddrScVal(keys.guardian.publicKey())],
        id: "v7-07-set-guardian",
        label: "Owner appoints emergency guardian (separation of privilege)",
      })
    ).step,
  );
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.guardian,
        method: "guardian_quarantine",
        args: [addrScVal(keys.agent.publicKey())],
        id: "v7-08-guardian-quarantine",
        label: "Emergency guardian quarantines agent on-chain",
      })
    ).step,
  );
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.guardian,
        method: "guardian_pause",
        args: [],
        id: "v7-09-guardian-pause",
        label: "Emergency guardian pauses vault on-chain",
      })
    ).step,
  );

  // 6. Upgrade timelock governance (configure -> schedule -> cancel)
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.owner,
        method: "configure_upgrade_timelock",
        args: [u32ScVal(100)],
        id: "v7-10-timelock-config",
        label: "Owner arms 100-ledger upgrade timelock",
      })
    ).step,
  );
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.owner,
        method: "schedule_upgrade",
        args: [bytesScVal(fakeUpgradeHash)],
        id: "v7-11-timelock-schedule",
        label: "Owner schedules timelocked WASM upgrade",
      })
    ).step,
  );
  policySteps.push(
    (
      await callPolicy({
        rpc,
        contractId: policyId,
        signer: keys.owner,
        method: "cancel_upgrade",
        args: [],
        id: "v7-12-timelock-cancel",
        label: "Owner cancels pending timelocked upgrade",
      })
    ).step,
  );

  // Read on-chain O(1) AuditChainHead live from Testnet!
  const auditHeadNative = await simulateView({
    rpc,
    sourcePubkey: keys.owner.publicKey(),
    contractId: policyId,
    method: "get_audit_chain",
    args: [],
  });
  const auditHeadSeq = Number(auditHeadNative.seq);
  const auditHeadHex = Buffer.from(auditHeadNative.head).toString("hex");
  log(`On-chain O(1) AuditChainHead: seq=#${auditHeadSeq} head=${auditHeadHex}`);

  // =========================================================================
  // PART B: SoroFenceSmartAccount (CAP-0046-11 __check_auth + native SEP-41 XLM transfer)
  // =========================================================================
  log("=== PART B: Deploying SoroFenceSmartAccount (__check_auth) ===");
  const upSmart = await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [Operation.uploadContractWasm({ wasm: smartWasm })],
    label: "upload_smart_account",
  });
  const smartWasmHash = Buffer.from(scValToNative(upSmart.returnValue));
  const depSmart = await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [
      Operation.createCustomContract({
        address: Address.fromString(keys.owner.publicKey()),
        wasmHash: smartWasmHash,
        salt: crypto.randomBytes(32),
        constructorArgs: [bytesScVal(keys.saOwner.rawPublicKey())],
      }),
    ],
    label: "deploy_smart_account",
  });
  const smartAccountId = og.decodeContractId(depSmart.returnValue);
  log(`deployed SoroFenceSmartAccount: ${smartAccountId}`);

  // Fund the smart account with 10 XLM via native XLM SAC transfer!
  const fundSa = await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [
      new Contract(og.NATIVE_SAC_TESTNET).call(
        "transfer",
        addrScVal(keys.owner.publicKey()),
        addrScVal(smartAccountId),
        i128ScVal(10n * XLM),
      ),
    ],
    label: "fund_smart_account_10xlm",
  });
  log(`  funded SoroFenceSmartAccount with 10 XLM (tx ${fundSa.hash.slice(0, 10)}…)`);

  const smartSteps = [];

  // 1. Owner signs add_session_key through __check_auth (facilitator-sponsored tx!)
  const addSessRes = await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: keys.facilitator,
    smartAccountId,
    authKeypair: keys.saOwner,
    targetContractId: smartAccountId,
    method: "add_session_key",
    args: [
      bytesScVal(keys.saSession.rawPublicKey()),
      sessionPolicyToScVal({
        active: true,
        allowed_token: og.NATIVE_SAC_TESTNET,
        allowed_merchants: [keys.merchant.publicKey()],
        per_tx_limit: 2n * XLM,
        daily_limit: 5n * XLM,
        expires_at: 0,
      }),
    ],
    id: "sa-01-add-session",
    label: "Owner Ed25519 authorizes add_session_key via __check_auth",
  });
  smartSteps.push(addSessRes.step);

  // 2. AI Agent session key signs native SEP-41 XLM SAC transfer(smartAccount -> merchant, 1.5 XLM)
  //    sponsored by facilitator — exact @x402/stellar settlement path!
  const xferRes = await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: keys.facilitator,
    smartAccountId,
    authKeypair: keys.saSession,
    targetContractId: og.NATIVE_SAC_TESTNET,
    method: "transfer",
    args: [addrScVal(smartAccountId), addrScVal(keys.merchant.publicKey()), i128ScVal(15_000_000n)],
    id: "sa-02-x402-transfer",
    label: "Session key authorizes native SEP-41 XLM transfer (1.5 XLM) via __check_auth",
  });
  smartSteps.push(xferRes.step);

  // 3. Negative on-chain RPC proofs: rogue merchant & self-escalation rejected by __check_auth!
  const rogueSim = await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: keys.facilitator,
    smartAccountId,
    authKeypair: keys.saSession,
    targetContractId: og.NATIVE_SAC_TESTNET,
    method: "transfer",
    args: [addrScVal(smartAccountId), addrScVal(keys.decoyMerchant.publicKey()), i128ScVal(1n * XLM)],
    id: "sa-03-rogue-rejected",
    label: "Session key transfer to unlisted merchant rejected by __check_auth",
    expectedCode: 13,
  });
  const selfSim = await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: keys.facilitator,
    smartAccountId,
    authKeypair: keys.saSession,
    targetContractId: smartAccountId,
    method: "set_paused",
    args: [nativeToScVal(true)],
    id: "sa-04-self-escalation-rejected",
    label: "Session key self-escalation (set_paused) rejected by __check_auth",
    expectedCode: 9,
  });

  const artifact = {
    schema: "sorofence.v7-onchain-proof.v1",
    generated_at: new Date().toISOString(),
    network: "testnet",
    rpc_url: og.TESTNET.rpcUrl,
    explorer_base: og.TESTNET.explorerBase,
    ephemeral_keys_note: "All Testnet accounts were ephemeral in-memory Friendbot keypairs; zero secrets written.",
    policy_v7: {
      contract_id: policyId,
      explorer_url: `${og.TESTNET.explorerBase}/contract/${policyId}`,
      owner: keys.owner.publicKey(),
      agent: keys.agent.publicKey(),
      guardian: keys.guardian.publicKey(),
      merchant: keys.merchant.publicKey(),
      decoy_merchant: keys.decoyMerchant.publicKey(),
      wasm: { size: policyWasm.length, sha256: og.sha256Hex(policyWasm) },
      audit_head_seq: auditHeadSeq,
      audit_head_hex: auditHeadHex,
      audit_chain_verified: false,
      steps: policySteps,
    },
    smart_account: {
      contract_id: smartAccountId,
      explorer_url: `${og.TESTNET.explorerBase}/contract/${smartAccountId}`,
      owner_ed25519_pubkey_hex: Buffer.from(keys.saOwner.rawPublicKey()).toString("hex"),
      session_ed25519_pubkey_hex: Buffer.from(keys.saSession.rawPublicKey()).toString("hex"),
      facilitator: keys.facilitator.publicKey(),
      merchant: keys.merchant.publicKey(),
      wasm: { size: smartWasm.length, sha256: og.sha256Hex(smartWasm) },
      fund_tx_hash: fundSa.hash,
      steps: smartSteps,
      rejected_simulations: [
        { id: "sa-03-rogue-rejected", expected: "MerchantNotAllowed (#13)", ...rogueSim },
        { id: "sa-04-self-escalation-rejected", expected: "SelfCallForbidden (#9)", ...selfSim },
      ],
    },
    summary: {
      total_txs: policySteps.length + smartSteps.length,
      policy_v7_txs: policySteps.length,
      smart_account_txs: smartSteps.length,
      smart_account_rejected_simulations: 2,
      all_success: [...policySteps, ...smartSteps].every((s) => s.status === "SUCCESS"),
    },
  };

  const secretHits = og.findSecretLikePaths(artifact);
  if (secretHits.length > 0) {
    throw new Error(`secret-like value detected in artifact: ${secretHits.join(", ")}`);
  }
  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(artifact, null, 2) + "\n", "utf8");
  log(`WROTE ${OUTPUT_PATH} (${artifact.summary.total_txs} live Testnet txs SUCCESS)`);
}

main().catch((err) => {
  console.error("ERROR:", err);
  process.exit(1);
});
