#!/usr/bin/env node
/**
 * SoroFence scenario rehearsal on Stellar Testnet.
 * Requires --deploy-testnet. The local WASM may differ from the historical build.
 *
 * Runs with ephemeral Friendbot accounts. Checks the returned decisions for
 * single-use spending, delegated amounts, parent revocation, quarantine and
 * recovery. Checks the remaining parent allowance after each delegation.
 *
 * Records simulation budgets and transaction results for measured calls.
 * Fields include tx_hash, ledger, fee_charged_stroops, min_resource_fee_stroops,
 * cpu_insns, read_bytes, write_bytes. Writes output/testnet-<run>/capability-onchain-benchmark.json.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as StellarSdk from "@stellar/stellar-sdk";
import * as og from "./lib/orbitguard.mjs";

const { Address, BASE_FEE, Contract, Keypair, Operation, TransactionBuilder, nativeToScVal, scValToNative } = StellarSdk;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_WASM = path.join(ROOT, "target/wasm32v1-none/release/orbitguard_policy.wasm");
const XLM = og.ONE_XLM;

const log = (...parts) => console.log(`[${new Date().toISOString().slice(11, 19)}]`, ...parts);

function sha256Buf(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest();
}

function bytes32ScVal(buf) {
  return nativeToScVal(buf, { type: "bytes" });
}

function addrScVal(pubkey) {
  return Address.fromString(pubkey).toScVal();
}

function i128ScVal(val) {
  return nativeToScVal(BigInt(val), { type: "i128" });
}

function u32ScVal(val) {
  return nativeToScVal(Number(val), { type: "u32" });
}

export function extractSimMetrics(sim) {
  const data = sim.transactionData?.build?.() ?? sim.transactionData;
  const fee = sim.minResourceFee == null ? null : Number(sim.minResourceFee);
  return {
    ...og.resourceBudgets(data?.resources),
    min_resource_fee_stroops: Number.isSafeInteger(fee) && fee >= 0 ? fee : null,
  };
}

// Validate the returned values before labeling any rehearsal step successful.
export function rehearsalOutcome(method, native, expectedReason, expectedAmount) {
  if (method === "spend" || method === "spend_with_capability") {
    const receipt = og.spendReceiptFromNative(native);
    if (receipt.reason !== expectedReason) {
      throw new Error(`Expected ${expectedReason}, received ${receipt.reason}`);
    }
    return receipt.approved ? "APPROVED" : `DENIED:${receipt.reason}`;
  }
  if (method === "register_capability" || method === "delegate_capability") {
    if (native?.active !== true || typeof expectedAmount !== "bigint" || native.max_amount !== expectedAmount) {
      throw new Error(`Unexpected capability from ${method}`);
    }
    const action = method === "register_capability" ? "REGISTERED" : "DELEGATED";
    return `${action} (${og.formatUnits(expectedAmount)} XLM)`;
  }
  if (method === "enable_delegation" && native?.max_depth === 2) return "ENABLED (depth<=2)";
  if (method === "revoke_capability" && native == null) return "ROOT REVOKED";
  if (method === "configure_circuit_breaker" && native?.max_consecutive_denials === 2 &&
      native.quarantined === false && native.consecutive_denials === 0) return "ARMED (max=2)";
  if (method === "clear_quarantine" && native?.quarantined === false && native.consecutive_denials === 0) {
    return "QUARANTINE CLEARED";
  }
  throw new Error(`Unexpected return value from ${method}`);
}

async function callAndMeasure({ rpc, contractId, signer, method, args, id, label, expectedReason, expectedAmount, expectedRemaining }) {
  const contract = new Contract(contractId);
  const op = contract.call(method, ...args);

  // Measure real Soroban simulation resources first.
  const account = await og.retryRpc(() => rpc.getAccount(signer.publicKey()), { label: `sim:${id}` });
  const simTx = new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase: og.TESTNET.networkPassphrase,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const sim = await og.retryRpc(() => rpc.simulateTransaction(simTx), { label: `sim:${id}` });
  if (StellarSdk.rpc.Api.isSimulationError(sim)) {
    throw new Error(`[${id}] simulation error on ${method}: ${sim.error}`);
  }
  const metrics = extractSimMetrics(sim);

  // Submit the real transaction on Stellar Testnet.
  const submitted = await og.submitOps({
    rpc,
    sourceKeypair: signer,
    operations: [contract.call(method, ...args)],
    label: id,
  });

  const feeCharged = submitted.metrics.fee_charged_stroops;
  if (!submitted.returnValue) throw new Error(`[${id}] missing contract return value`);
  const native = scValToNative(submitted.returnValue);
  const outcomeText = rehearsalOutcome(method, native, expectedReason, expectedAmount);

  let remaining;
  if (method === "delegate_capability") {
    const read = method => og.simulateCall({
      rpc, contractId, sourcePublicKey: signer.publicKey(), method, args: [args[0]],
    });
    const parent = await read("get_capability");
    const lineage = await read("get_delegation_meta");
    remaining = parent.native?.max_amount;
    const delegated = lineage.native?.delegated_amount;
    if (!parent.ok || !lineage.ok || typeof remaining !== "bigint" || typeof delegated !== "bigint" ||
        remaining !== expectedRemaining || remaining + delegated !== 5n * XLM) {
      throw new Error(`[${id}] parent and delegated amounts do not match the original 5 XLM grant`);
    }
  }
  const step = {
    ...(remaining === undefined ? {} : { parent_remaining_stroops: String(remaining) }),
    id,
    label,
    method,
    tx_hash: submitted.hash,
    ledger: submitted.ledger,
    status: "SUCCESS",
    explorer_url: `${og.TESTNET.explorerBase}/tx/${submitted.hash}`,
    outcome: outcomeText,
    fee_charged_stroops: feeCharged,
    min_resource_fee_stroops: metrics.min_resource_fee_stroops,
    cpu_insns: metrics.cpu_insns,
    mem_bytes: null,
    read_bytes: metrics.read_bytes,
    write_bytes: metrics.write_bytes,
  };
  log(
    `  [${id}] ${method} -> ${outcomeText} | tx ${submitted.hash.slice(0, 10)}… (L${submitted.ledger}) | fee ${feeCharged ?? "?"} stroops | cpu ${metrics.cpu_insns ?? "?"}`,
  );
  return step;
}

async function main() {
  const runDir = og.proofRunDirectory(ROOT, process.argv.slice(2), { allowWasm: true });
  const OUTPUT_PATH = path.join(runDir, "capability-onchain-benchmark.json");
  const wasmPath = process.argv[3] ? path.resolve(process.argv[3]) : DEFAULT_WASM;
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`WASM not found at ${wasmPath}`);
  }
  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmHash = og.sha256Hex(wasmBytes);
  log(`loaded WASM: ${wasmBytes.length} bytes, sha256=${wasmHash.slice(0, 16)}…`);

  const rpc = og.createRpcServer();
  const keys = {
    owner: Keypair.random(),
    planner: Keypair.random(),
    worker: Keypair.random(),
    merchant: Keypair.random(),
    rogue: Keypair.random(),
  };
  log("generated 5 ephemeral testnet keypairs IN MEMORY ONLY (never saved)");

  for (const [role, kp] of Object.entries(keys)) {
    await og.fundWithFriendbot(kp.publicKey());
    await og.waitForAccount(rpc, kp.publicKey());
    log(`  funded ${role}: ${kp.publicKey()}`);
  }

  // Ensure owner has enough testnet XLM for WASM upload + deploy + 50 XLM deposit.
  await og.collectTestnetXlm({
    rpc,
    recipient: keys.owner.publicKey(),
    targetBalanceStroops: 15_000n * XLM,
    log,
  });

  // Upload WASM and deploy OrbitGuardPolicy(owner, native XLM SAC).
  log("uploading WASM to Stellar Testnet...");
  const upload = await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [Operation.uploadContractWasm({ wasm: wasmBytes })],
    label: "upload_wasm",
  });
  const uploadedWasmHash = Buffer.from(scValToNative(upload.returnValue));
  log(`  uploaded WASM hash: ${uploadedWasmHash.toString("hex")} (tx ${upload.hash.slice(0, 10)}…)`);

  const salt = crypto.randomBytes(32);
  const deploy = await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [
      Operation.createCustomContract({
        address: Address.fromString(keys.owner.publicKey()),
        wasmHash: uploadedWasmHash,
        salt,
        constructorArgs: [addrScVal(keys.owner.publicKey()), addrScVal(og.NATIVE_SAC_TESTNET)],
      }),
    ],
    label: "deploy_v6_vault",
  });
  const contractId = og.decodeContractId(deploy.returnValue);
  if (!contractId || !contractId.startsWith("C")) {
    throw new Error("failed to decode deployed contract ID");
  }
  log(`deployed SoroFence vault: ${contractId}`);

  // Setup: deposit 50 XLM and register planner & worker policies.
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
    operations: [new Contract(contractId).call("deposit", i128ScVal(50n * XLM))],
    label: "deposit_50xlm",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [new Contract(contractId).call("register_agent", addrScVal(keys.planner.publicKey()), policyVal)],
    label: "register_planner",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: keys.owner,
    operations: [new Contract(contractId).call("register_agent", addrScVal(keys.worker.publicKey()), policyVal)],
    label: "register_worker",
  });

  const latestLedger = (await rpc.getLatestLedger()).sequence;
  const expiryRoot = latestLedger + 500;
  const expiryChild = latestLedger + 300;
  const rootCapId = sha256Buf(`sorofence:v6:root:${contractId}`);
  const childACapId = sha256Buf(`sorofence:v6:childA:${contractId}`);
  const childBCapId = sha256Buf(`sorofence:v6:childB:${contractId}`);
  const intentRoot = sha256Buf("intent.v1:market-intel:5xlm");
  const intentChildA = sha256Buf("intent.v1:sub-research:2xlm");
  const intentSwapped = sha256Buf("intent.v1:poisoned-swap:2xlm");
  const intentChildB = sha256Buf("intent.v1:sub-verify:1xlm");

  const steps = [];

  // 1. Register root capability (5 XLM) for planner.
  const s1 = await callAndMeasure({
    expectedAmount: 5n * XLM,
    rpc,
    contractId,
    signer: keys.owner,
    method: "register_capability",
    args: [
      bytes32ScVal(rootCapId),
      addrScVal(keys.planner.publicKey()),
      addrScVal(keys.merchant.publicKey()),
      addrScVal(og.NATIVE_SAC_TESTNET),
      i128ScVal(5n * XLM),
      u32ScVal(expiryRoot),
      bytes32ScVal(intentRoot),
    ],
    id: "v5-register-cap",
    label: "Owner registers 5 XLM single-use root capability",
  });
  steps.push(s1);

  // 2. Owner enables A2A sub-delegation (max_depth = 2).
  const s2 = await callAndMeasure({
    rpc,
    contractId,
    signer: keys.owner,
    method: "enable_delegation",
    args: [bytes32ScVal(rootCapId), u32ScVal(2)],
    id: "v6-enable-delegation",
    label: "Owner opts root capability into A2A sub-delegation (max_depth=2)",
  });
  steps.push(s2);

  // 3. Planner delegates 2 XLM to the worker.
  const s3 = await callAndMeasure({
    expectedAmount: 2n * XLM,
    expectedRemaining: 3n * XLM,
    rpc,
    contractId,
    signer: keys.planner,
    method: "delegate_capability",
    args: [
      bytes32ScVal(rootCapId),
      bytes32ScVal(childACapId),
      addrScVal(keys.worker.publicKey()),
      i128ScVal(2n * XLM),
      u32ScVal(expiryChild),
      bytes32ScVal(intentChildA),
    ],
    id: "v6-delegate-child-a",
    label: "Planner delegates 2 XLM to Worker",
  });
  steps.push(s3);

  // 4. Worker tries same-merchant intent swap -> IntentMismatch on-chain!
  const s4 = await callAndMeasure({
    expectedReason: "IntentMismatch",
    rpc,
    contractId,
    signer: keys.worker,
    method: "spend_with_capability",
    args: [
      addrScVal(keys.worker.publicKey()),
      addrScVal(keys.merchant.publicKey()),
      i128ScVal(2n * XLM),
      bytes32ScVal(childACapId),
      bytes32ScVal(intentSwapped),
    ],
    id: "v5-intent-swap-denied",
    label: "Same-merchant intent swap under cap blocked on-chain (non-silent)",
  });
  steps.push(s4);

  // 5. Worker redeems child A with exact intent -> Approved, nullifier consumed!
  const s5 = await callAndMeasure({
    expectedReason: "None",
    rpc,
    contractId,
    signer: keys.worker,
    method: "spend_with_capability",
    args: [
      addrScVal(keys.worker.publicKey()),
      addrScVal(keys.merchant.publicKey()),
      i128ScVal(2n * XLM),
      bytes32ScVal(childACapId),
      bytes32ScVal(intentChildA),
    ],
    id: "v5-capability-approved",
    label: "Worker redeems exact delegated capability (2 XLM + nullifier set)",
  });
  steps.push(s5);

  // 6. Worker replays child A -> CapabilityReplayed on-chain!
  const s6 = await callAndMeasure({
    expectedReason: "CapabilityReplayed",
    rpc,
    contractId,
    signer: keys.worker,
    method: "spend_with_capability",
    args: [
      addrScVal(keys.worker.publicKey()),
      addrScVal(keys.merchant.publicKey()),
      i128ScVal(2n * XLM),
      bytes32ScVal(childACapId),
      bytes32ScVal(intentChildA),
    ],
    id: "v5-replay-denied",
    label: "Double-spend replay of consumed capability blocked on-chain",
  });
  steps.push(s6);

  // 7. Planner delegates 1 XLM child B -> Owner revokes root -> Child B denied CapabilityParentRevoked!
  const s7 = await callAndMeasure({
    expectedAmount: 1n * XLM,
    expectedRemaining: 2n * XLM,
    rpc,
    contractId,
    signer: keys.planner,
    method: "delegate_capability",
    args: [
      bytes32ScVal(rootCapId),
      bytes32ScVal(childBCapId),
      addrScVal(keys.worker.publicKey()),
      i128ScVal(1n * XLM),
      u32ScVal(expiryChild),
      bytes32ScVal(intentChildB),
    ],
    id: "v6-delegate-child-b",
    label: "Planner delegates 1 XLM child B",
  });
  steps.push(s7);

  const s8 = await callAndMeasure({
    rpc,
    contractId,
    signer: keys.owner,
    method: "revoke_capability",
    args: [bytes32ScVal(rootCapId)],
    id: "v6-revoke-root",
    label: "Owner revokes ONLY root capability (cascading kill-switch)",
  });
  steps.push(s8);

  const s9 = await callAndMeasure({
    expectedReason: "CapabilityParentRevoked",
    rpc,
    contractId,
    signer: keys.worker,
    method: "spend_with_capability",
    args: [
      addrScVal(keys.worker.publicKey()),
      addrScVal(keys.merchant.publicKey()),
      i128ScVal(1n * XLM),
      bytes32ScVal(childBCapId),
      bytes32ScVal(intentChildB),
    ],
    id: "v6-cascading-revoke-denied",
    label: "Child B immediately blocked by cascading parent revocation on-chain",
  });
  steps.push(s9);

  // 8. Autonomous Non-Silent Circuit Breaker: arm(2) -> 2 probes -> Auto-Quarantined -> valid spend blocked -> owner clears!
  const s10 = await callAndMeasure({
    rpc,
    contractId,
    signer: keys.owner,
    method: "configure_circuit_breaker",
    args: [addrScVal(keys.planner.publicKey()), u32ScVal(2)],
    id: "v6-cb-arm",
    label: "Owner arms autonomous on-chain circuit breaker (threshold=2 denials)",
  });
  steps.push(s10);

  const s11 = await callAndMeasure({
    expectedReason: "MerchantNotAllowed",
    rpc,
    contractId,
    signer: keys.planner,
    method: "spend",
    args: [addrScVal(keys.planner.publicKey()), addrScVal(keys.rogue.publicKey()), i128ScVal(1n * XLM)],
    id: "v6-cb-probe-1",
    label: "First unlisted merchant denial",
  });
  steps.push(s11);

  const s12 = await callAndMeasure({
    expectedReason: "MerchantNotAllowed",
    rpc,
    contractId,
    signer: keys.planner,
    method: "spend",
    args: [addrScVal(keys.planner.publicKey()), addrScVal(keys.rogue.publicKey()), i128ScVal(1n * XLM)],
    id: "v6-cb-probe-2-trip",
    label: "Second unlisted merchant denial before the quarantine check",
  });
  steps.push(s12);

  const s13 = await callAndMeasure({
    expectedReason: "AgentQuarantined",
    rpc,
    contractId,
    signer: keys.planner,
    method: "spend",
    args: [addrScVal(keys.planner.publicKey()), addrScVal(keys.merchant.publicKey()), i128ScVal(1n * XLM)],
    id: "v6-cb-quarantined-block",
    label: "Valid spend to allowlisted merchant blocked by autonomous quarantine",
  });
  steps.push(s13);

  const s14 = await callAndMeasure({
    rpc,
    contractId,
    signer: keys.owner,
    method: "clear_quarantine",
    args: [addrScVal(keys.planner.publicKey())],
    id: "v6-cb-owner-clear",
    label: "Owner clears autonomous quarantine on-chain",
  });
  steps.push(s14);

  const s15 = await callAndMeasure({
    expectedReason: "None",
    rpc,
    contractId,
    signer: keys.planner,
    method: "spend",
    args: [addrScVal(keys.planner.publicKey()), addrScVal(keys.merchant.publicKey()), i128ScVal(1n * XLM)],
    id: "v6-cb-resumed-spend",
    label: "Valid spend succeeds after owner clears quarantine (1 XLM)",
  });
  steps.push(s15);

  const report = {
    schema: "sorofence.v6-onchain-benchmark.v2",
    kind: "rehearsal",
    status: "VERIFIED",
    network: "testnet",
    rpc_url: og.TESTNET.rpcUrl,
    contract_id: contractId,
    explorer_url: `${og.TESTNET.explorerBase}/contract/${contractId}`,
    generated_at: new Date().toISOString(),
    note: "REHEARSAL ONLY — produced with ephemeral in-memory Friendbot keys (discarded at exit). Checks contract return values on Stellar Testnet. Instruction counts are simulation budgets. Fees come from transaction results.",
    wasm: {
      size: wasmBytes.length,
      sha256: wasmHash,
    },
    accounts: Object.fromEntries(Object.entries(keys).map(([k, v]) => [k, v.publicKey()])),
    deploy_tx: { hash: deploy.hash, ledger: deploy.ledger, explorer_url: `${og.TESTNET.explorerBase}/tx/${deploy.hash}` },
    steps,
    summary: {
      measured_txs: steps.length,
      all_success: steps.every((s) => s.status === "SUCCESS"),
      v6_scenarios_checked: 6,
      scenarios: [
        "v5_intent_swap_blocked_onchain (IntentMismatch)",
        "v5_single_use_nullifier_replay_blocked_onchain (CapabilityReplayed)",
        "v6_a2a_delegated_amounts (5 XLM root, 2 XLM and 1 XLM children)",
        "v6_cascading_owner_revocation_onchain (CapabilityParentRevoked)",
        "v6_autonomous_non_silent_circuit_breaker_onchain (two merchant denials -> AgentQuarantined)",
        "v6_owner_quarantine_clear_recovery_onchain (clear_quarantine -> APPROVED)",
      ],
    },
  };

  const secretHits = og.findSecretLikePaths(report);
  if (secretHits.length > 0) {
    throw new Error(`ABORT: secret-like values found: ${secretHits.join(", ")}`);
  }
  fs.writeFileSync(OUTPUT_PATH, `${JSON.stringify(report, null, 2)}\n`, { flag: "wx" });
  log(`WROTE ${OUTPUT_PATH} (${steps.length} verified Testnet transactions, 0 secrets).`);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch((err) => {
    console.error("Capability on-chain benchmark failed:", err.message);
    process.exitCode = 1;
  });
}
