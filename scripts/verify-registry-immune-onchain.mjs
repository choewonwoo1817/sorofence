#!/usr/bin/env node
/**
 * SoroFence on Stellar Testnet — Shared merchant registry.
 *
 * Record the ledger of each action separately. Org C is simulated only.
 *
 * Deploys ALL 4 compiled Soroban Protocol 30 contracts using ephemeral in-memory Friendbot
 * keys (0 secrets written anywhere) and proves LIVE cross-contract collective immunity:
 *
 *   1. SoroFenceImmuneRegistry (Collective Immunity Hub, quorum = 1)
 *   2. Org A — OrbitGuardPolicy (Accredited Sentinel Vault with decoy Canary targeting Attacker X)
 *   3. Org B — SoroFenceZKBudget (BN254 Private Budget Vault — Attacker X IS on Org B's allowlist!)
 *   4. Org C — SoroFenceSmartAccount (CAP-0046-11 __check_auth — Attacker X IS on Org C's allowlist!)
 *   5. Org D — OrbitGuardPolicy (Independent Policy Vault — Attacker X IS on Org D's allowlist!)
 *
 * Live Proof Sequence:
 *   - Tx 1 (Org A Canary Hit): Agent A touches decoy Canary -> in ONE atomic Soroban tx:
 *       0 XLM moved + Agent A quarantined + cross-contract call to SoroFenceImmuneRegistry::report_canary_signal
 *       -> CollectiveImmunityActivated for Attacker X!
 *   - Tx 2 (Org B BN254 ZK Vault): Agent B submits spend to allowlisted Attacker X ->
 *       cross-contract is_blocked(Attacker X) == true -> DENIED:ImmuneBlocked (0 XLM)
 *   - Sim 3 (Org C SmartAccount v2 __check_auth): AI Session Key signs SEP-41 XLM transfer to
 *       allowlisted Attacker X -> record the observed simulation error separately from the expected contract error.
 *   - Tx 4 (Org D Policy Vault): Agent D calls spend(Attacker X, 1 XLM) ->
 *       cross-contract is_blocked == true -> DENIED:ImmuneBlocked (0 XLM, logged in Org D AuditChainHead!)
 *   - Tx 5 (Anti-Griefing Recovery): Registry owner calls clear_threat(Attacker X) -> is_blocked == false
 *   - Tx 6 (Org D Resumes): Org D spend(Attacker X, 1 XLM) -> APPROVED!
 *
 * Writes `output/testnet-<run>/registry-immune-onchain-proof.json` (0 secrets).
 */
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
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
const WASM_DIR = path.join(ROOT, "target/wasm32v1-none/release");
const POLICY_WASM = path.join(WASM_DIR, "orbitguard_policy.wasm");
const ZK_WASM = path.join(WASM_DIR, "sorofence_zk_budget.wasm");
const SA_WASM = path.join(WASM_DIR, "sorofence_smart_account.wasm");
const IMMUNE_WASM = path.join(WASM_DIR, "sorofence_immune_registry.wasm");
const XLM = og.ONE_XLM;

const ZK_DENY_REASONS = [
  "None",
  "VaultPaused",
  "AgentNotRegistered",
  "AgentRevoked",
  "PolicyExpired",
  "MerchantNotAllowed",
  "ExceedsPerTxLimit",
  "InsufficientVaultBalance",
  "ZkProofInvalid",
  "ZkProofReplayed",
  "ImmuneBlocked",
];

const log = (...parts) => console.log(`[${new Date().toISOString().slice(11, 19)}]`, ...parts);

const sha256Buf = (data) => crypto.createHash("sha256").update(data).digest();
const bytesScVal = (buf) => nativeToScVal(Buffer.from(buf), { type: "bytes" });
const addrScVal = (addr) => Address.fromString(addr).toScVal();
const i128ScVal = (val) => nativeToScVal(BigInt(val), { type: "i128" });
const u32ScVal = (val) => nativeToScVal(Number(val), { type: "u32" });
const u64ScVal = (val) => nativeToScVal(BigInt(val), { type: "u64" });
const boolScVal = (val) => nativeToScVal(Boolean(val));

export function currentSourceDigests(root = ROOT) {
  const inputs = ["Cargo.toml", "Cargo.lock", "contracts/orbitguard-policy/src/test.rs",
    "shared/parity_vectors.json", "shared/capability_parity_vectors.json"];
  for (const name of ["orbitguard-policy", "sorofence-smart-account", "sorofence-zk-budget", "sorofence-immune-registry"]) {
    inputs.push(`contracts/${name}/Cargo.toml`, `contracts/${name}/src/lib.rs`);
  }
  const policy = "contracts/orbitguard-policy/src";
  for (const file of fs.readdirSync(path.join(root, policy))) {
    if (file.endsWith(".rs") && !["lib.rs", "test.rs"].includes(file)) inputs.push(policy + "/" + file);
  }
  return Object.fromEntries(inputs.sort().map((name) => {
    const bytes = fs.readFileSync(path.join(root, name));
    if (bytes.includes(Buffer.from("\r\n"))) {
      throw new Error(`Normalize ${name} to LF and rebuild before recording source hashes; Git checkouts use LF`);
    }
    return [name, sha256Buf(bytes).toString("hex")];
  }));
}

function sessionPolicyToScVal(policy) {
  const merchants = policy.allowed_merchants.map((m) => addrScVal(m));
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("active"), val: boolScVal(policy.active) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("allowed_merchants"), val: xdr.ScVal.scvVec(merchants) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("allowed_token"), val: addrScVal(policy.allowed_token) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("daily_limit"), val: i128ScVal(policy.daily_limit) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("expires_at"), val: u64ScVal(policy.expires_at) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("per_tx_limit"), val: i128ScVal(policy.per_tx_limit) }),
  ]);
}

function ed25519SigEnvelope(kp) {
  return async (preimage) => {
    const payloadHash = sha256Buf(preimage.toXDR());
    const sig = kp.sign(payloadHash);
    return {
      signatureScVal: xdr.ScVal.scvVec([
        xdr.ScVal.scvSymbol("Ed25519"),
        bytesScVal(kp.rawPublicKey()),
        bytesScVal(sig),
      ]),
    };
  };
}

function runPythonZkCommit(limitUnits, blindingStr) {
  const py = `
import json, sys
from sorofence_core.zk_budget import commit_budget
req = json.loads(sys.stdin.read())
c, _ = commit_budget(int(req["limit_units"]), int(req["blinding"]))
print(json.dumps({"commitment_hex": c.hex()}))
`;
  const pythonBin = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
  const out = execFileSync(pythonBin, ["-c", py], {
    cwd: ROOT,
    input: JSON.stringify({ limit_units: limitUnits, blinding: blindingStr }),
    encoding: "utf8",
  });
  return JSON.parse(out.trim()).commitment_hex;
}

function dummyZkProofScVal() {
  const zero64 = bytesScVal(Buffer.alloc(64, 0));
  const zero32 = bytesScVal(Buffer.alloc(32, 0));
  const bit = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("a0"), val: zero64 }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("a1"), val: zero64 }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("bit_commit"), val: zero64 }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("c0"), val: zero32 }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("s0"), val: zero32 }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("s1"), val: zero32 }),
  ]);
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("bits"), val: xdr.ScVal.scvVec(Array(12).fill(bit)) }),
  ]);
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

export function assertOrgBDenial(receipt) {
  const reason = receipt?.reason;
  const code = Array.isArray(reason) && reason.length === 1 ? reason[0] : reason;
  if (receipt?.approved !== false || !Number.isInteger(code) || ZK_DENY_REASONS[code] !== "ImmuneBlocked") {
    throw new Error("Expected Org B ZK ImmuneBlocked denial");
  }
}

async function invokeWithSmartAccountAuth({
  rpc,
  sponsorKeypair,
  smartAccountId,
  signerFn,
  targetContractId,
  method,
  args,
  id,
  expectSimulationFailure = false,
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
  if (expectSimulationFailure) {
    if (!StellarSdk.rpc.Api.isSimulationError(enfSim)) {
      throw new Error(`[${id}] expected __check_auth rejection, but simulation succeeded!`);
    }
    const observation = og.authorizationSimulationObservation(enfSim, 23);
    log("Org C authorization simulation", observation.error, `(saved ${observation.diagnostic_events_xdr.length} diagnostic events)`);
    return observation;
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
    if (poll.status !== "NOT_FOUND") {
      finalTx = poll;
      break;
    }
  }
  if (!finalTx || finalTx.status !== "SUCCESS") {
    throw new Error(`[${id}] tx failed: ${finalTx?.status}`);
  }
  const metrics = og.transactionMetrics(finalTx);
  log(`  [${id}] SUCCESS -> ${sendRes.hash.slice(0, 12)}... (L${finalTx.ledger})`);
  return { hash: sendRes.hash, ledger: finalTx.ledger, status: finalTx.status, ...metrics };
}

async function main() {
  const runDir = og.proofRunDirectory(ROOT, process.argv.slice(2));
  const sourceInputs = currentSourceDigests();
  const OUTPUT_PATH = path.join(runDir, "registry-immune-onchain-proof.json");
  for (const p of [POLICY_WASM, ZK_WASM, SA_WASM, IMMUNE_WASM]) {
    if (!fs.existsSync(p)) throw new Error(`Missing WASM: ${p}`);
  }
  const policyWasm = fs.readFileSync(POLICY_WASM);
  const zkWasm = fs.readFileSync(ZK_WASM);
  const saWasm = fs.readFileSync(SA_WASM);
  const immuneWasm = fs.readFileSync(IMMUNE_WASM);
  log(
    `Loaded 4 WASMs: policy=${policyWasm.length}B, zk=${zkWasm.length}B, sa=${saWasm.length}B, immune=${immuneWasm.length}B`,
  );

  const rpc = new StellarSdk.rpc.Server(og.TESTNET.rpcUrl);
  const xlmSac = og.NATIVE_SAC_TESTNET;

  // Ephemeral in-memory actors (0 secrets persisted)
  const governance = Keypair.random();
  const orgAOwner = Keypair.random();
  const agentA = Keypair.random();
  const agentB = Keypair.random();
  const sessionC = Keypair.random();
  const agentD = Keypair.random();
  const attackerMerchant = Keypair.random();

  log("Funding ephemeral Testnet actors via Friendbot...");
  await Promise.all([
    og.fundWithFriendbot(governance.publicKey()),
    og.fundWithFriendbot(orgAOwner.publicKey()),
    og.fundWithFriendbot(agentA.publicKey()),
    og.fundWithFriendbot(agentB.publicKey()),
    og.fundWithFriendbot(agentD.publicKey()),
    og.fundWithFriendbot(attackerMerchant.publicKey()),
  ]);

  // 1. Deploy SoroFenceImmuneRegistry (quorum = 1 for instant enterprise/fleet immunity)
  log("\n=== Deploying 4-Contract Collective Immune Topology ===");
  const immuneDep = await og.deployContract({
    rpc,
    ownerKeypair: governance,
    wasm: immuneWasm,
    constructorArgs: [addrScVal(governance.publicKey()), u32ScVal(1), u32ScVal(120_960)],
  });
  const immuneId = immuneDep.contractId;
  log(`1. SoroFenceImmuneRegistry: ${immuneId}`);

  // 2. Deploy Org A Sentinel Policy Vault
  const orgADep = await og.deployContract({
    rpc,
    ownerKeypair: orgAOwner,
    wasm: policyWasm,
    constructorArgs: [addrScVal(orgAOwner.publicKey()), addrScVal(xlmSac)],
  });
  const orgAId = orgADep.contractId;
  log(`2. Org A Policy Vault (Sentinel): ${orgAId}`);

  // 3. Deploy Org B BN254 ZK Private Budget Vault
  const orgBDep = await og.deployContract({
    rpc,
    ownerKeypair: governance,
    wasm: zkWasm,
    constructorArgs: [addrScVal(governance.publicKey()), addrScVal(xlmSac)],
  });
  const orgBId = orgBDep.contractId;
  log(`3. Org B SoroFenceZKBudget (BN254): ${orgBId}`);

  // 4. Deploy Org C SmartAccount v2 (__check_auth)
  const orgCDep = await og.deployContract({
    rpc,
    ownerKeypair: governance,
    wasm: saWasm,
    constructorArgs: [bytesScVal(governance.rawPublicKey())],
  });
  const orgCId = orgCDep.contractId;
  log(`4. Org C SoroFenceSmartAccount: ${orgCId}`);

  // 5. Deploy Org D Independent Policy Vault
  const orgDDep = await og.deployContract({
    rpc,
    ownerKeypair: governance,
    wasm: policyWasm,
    constructorArgs: [addrScVal(governance.publicKey()), addrScVal(xlmSac)],
  });
  const orgDId = orgDDep.contractId;
  log(`5. Org D Policy Vault (Subscriber): ${orgDId}`);

  const steps = [];
  async function recordCall(id, org, contractId, signer, method, args, label) {
    const submitted = await og.submitOps({
      rpc,
      sourceKeypair: signer,
      operations: [new Contract(contractId).call(method, ...args)],
      label: id,
    });
    const metrics = submitted.metrics;
    let decoded = null;
    if (submitted.returnValue) {
      try {
        decoded = scValToNative(submitted.returnValue);
      } catch {
        decoded = null;
      }
    }
    const step = {
      id,
      org,
      contract_id: contractId,
      method,
      label,
      tx_hash: submitted.hash,
      ledger: submitted.ledger,
      status: "SUCCESS",
      explorer_url: `${og.TESTNET.explorerBase}/tx/${submitted.hash}`,
      ...metrics,
    };
    log(`  [${id}] ${org} ${method} -> ${submitted.hash.slice(0, 12)}... (L${submitted.ledger}, fee=${metrics.fee_charged_stroops})`);
    return { step, decoded };
  }

  // Wire all 4 vaults to SoroFenceImmuneRegistry & accredit Org A Sentinel
  log("\n=== Wiring Collective Immune Network & Funding Vaults ===");
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(immuneId).call("set_vault_accredited", addrScVal(orgAId), boolScVal(true))],
    label: "accredit_orgA",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: orgAOwner,
    operations: [new Contract(orgAId).call("set_immune_registry", addrScVal(immuneId))],
    label: "bind_orgA",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(orgBId).call("set_immune_registry", addrScVal(immuneId))],
    label: "bind_orgB",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(orgDId).call("set_immune_registry", addrScVal(immuneId))],
    label: "bind_orgD",
  });
  await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: governance,
    smartAccountId: orgCId,
    signerFn: ed25519SigEnvelope(governance),
    targetContractId: orgCId,
    method: "set_immune_registry",
    args: [addrScVal(immuneId)],
    id: "bind_orgC",
  });

  // Fund Org A, Org B, Org C, Org D and allowlist Attacker X on Org B, C, D (simulating compromised vendor!)
  await og.submitOps({
    rpc,
    sourceKeypair: orgAOwner,
    operations: [new Contract(orgAId).call("deposit", i128ScVal(10n * XLM))],
    label: "fund_orgA",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: orgAOwner,
    operations: [
      new Contract(orgAId).call(
        "register_agent",
        addrScVal(agentA.publicKey()),
        og.policyToScVal({
          active: true,
          per_tx_limit: 5n * XLM,
          daily_limit: 10n * XLM,
          allowed_merchants: [attackerMerchant.publicKey()],
          expires_at: 0,
        }),
      ),
    ],
    label: "reg_agentA",
  });

  // Plant Canary Capability on Org A targeting Attacker X
  const canaryId = sha256Buf(Buffer.from("sorofence-v10-canary-cap"));
  const canaryIntent = sha256Buf(Buffer.from("sorofence-v10-canary-intent"));
  const latestLedger = (await rpc.getLatestLedger()).sequence;
  await og.submitOps({
    rpc,
    sourceKeypair: orgAOwner,
    operations: [
      new Contract(orgAId).call(
        "register_canary_capability",
        bytesScVal(canaryId),
        addrScVal(agentA.publicKey()),
        addrScVal(attackerMerchant.publicKey()),
        addrScVal(xlmSac),
        i128ScVal(2n * XLM),
        u32ScVal(latestLedger + 500),
        bytesScVal(canaryIntent),
      ),
    ],
    label: "plant_canary_orgA",
  });

  // Setup Org B (BN254 ZK Vault) with Attacker X on allowlist
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(orgBId).call("deposit", addrScVal(governance.publicKey()), i128ScVal(10n * XLM))],
    label: "fund_orgB",
  });
  const zkCommitHex = runPythonZkCommit(100, "12345678901234567890123456789");
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [
      new Contract(orgBId).call(
        "register_zk_agent",
        addrScVal(agentB.publicKey()),
        bytesScVal(Buffer.from(zkCommitHex, "hex")),
        i128ScVal(1_000_000n),
        u32ScVal(50),
        xdr.ScVal.scvVec([addrScVal(attackerMerchant.publicKey())]),
        u64ScVal(0),
      ),
    ],
    label: "reg_agentB_zk",
  });

  // Setup Org C (SmartAccount v2) funded with 5 XLM & AI session key allowlisting Attacker X
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(xlmSac).call("transfer", addrScVal(governance.publicKey()), addrScVal(orgCId), i128ScVal(5n * XLM))],
    label: "fund_orgC",
  });
  await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: governance,
    smartAccountId: orgCId,
    signerFn: ed25519SigEnvelope(governance),
    targetContractId: orgCId,
    method: "add_session_key",
    args: [
      bytesScVal(sessionC.rawPublicKey()),
      sessionPolicyToScVal({
        active: true,
        allowed_token: xlmSac,
        allowed_merchants: [attackerMerchant.publicKey()],
        per_tx_limit: 3n * XLM,
        daily_limit: 5n * XLM,
        expires_at: 0,
      }),
    ],
    id: "add_session_orgC",
  });

  // Setup Org D (Policy Vault) with Attacker X on allowlist
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(orgDId).call("deposit", i128ScVal(10n * XLM))],
    label: "fund_orgD",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [
      new Contract(orgDId).call(
        "register_agent",
        addrScVal(agentD.publicKey()),
        og.policyToScVal({
          active: true,
          per_tx_limit: 5n * XLM,
          daily_limit: 10n * XLM,
          allowed_merchants: [attackerMerchant.publicKey()],
          expires_at: 0,
        }),
      ),
    ],
    label: "reg_agentD",
  });

  const blockedBefore = await simulateView({
    rpc,
    sourcePubkey: governance.publicKey(),
    contractId: immuneId,
    method: "is_blocked",
    args: [addrScVal(attackerMerchant.publicKey())],
  });
  if (blockedBefore !== false) throw new Error("Expected Attacker X unblocked before canary hit");

  // Establish that this same session and transfer work before the registry changes.
  // A rejection alone could otherwise be an unrelated signature or policy failure.
  async function orgCState() {
    const balance = await simulateView({ rpc, sourcePubkey: governance.publicKey(),
      contractId: xlmSac, method: "balance", args: [addrScVal(orgCId)] });
    const daily = await simulateView({ rpc, sourcePubkey: governance.publicKey(),
      contractId: orgCId, method: "get_session_daily_spend", args: [bytesScVal(sessionC.rawPublicKey())] });
    return { balance_stroops: String(balance), daily_spent_stroops: String(daily.spent) };
  }
  async function orgCTransfer(id) {
    const before = await orgCState();
    const receipt = await invokeWithSmartAccountAuth({ rpc, sponsorKeypair: governance,
      smartAccountId: orgCId, signerFn: ed25519SigEnvelope(sessionC), targetContractId: xlmSac,
      method: "transfer", args: [addrScVal(orgCId), addrScVal(attackerMerchant.publicKey()), i128ScVal(XLM)], id });
    const after = await orgCState();
    if (BigInt(before.balance_stroops) - BigInt(after.balance_stroops) !== XLM ||
        BigInt(after.daily_spent_stroops) - BigInt(before.daily_spent_stroops) !== XLM) {
      throw new Error("Org C successful transfer did not match balance and session spending");
    }
    return { id, tx_hash: receipt.hash, ledger: receipt.ledger, status: receipt.status,
      amount_stroops: String(XLM), before, after };
  }
  const orgCAllowedBefore = await orgCTransfer("v10-orgC-allowed-before-canary");

  // =========================================================================
  // LIVE CROSS-CONTRACT COLLECTIVE IMMUNITY SEQUENCE
  // =========================================================================
  log("\n=== LIVE COLLECTIVE IMMUNITY SEQUENCE ===");

  // STEP 1: Org A Canary Trap hit -> atomic cross-contract broadcast to SoroFenceImmuneRegistry!
  {
    const { step, decoded } = await recordCall(
      "v10-01-orgA-canary-broadcast",
      "Org A (OrbitGuardPolicy -> ImmuneRegistry)",
      orgAId,
      agentA,
      "spend_with_capability",
      [
        addrScVal(agentA.publicKey()),
        addrScVal(attackerMerchant.publicKey()),
        i128ScVal(1n * XLM),
        bytesScVal(canaryId),
        bytesScVal(canaryIntent),
      ],
      "Org A Canary Trap hit -> atomic cross-contract broadcast to SoroFenceImmuneRegistry (0 XLM moved)",
    );
    const rec = og.spendReceiptFromNative(decoded);
    if (rec.approved || rec.reason !== "CanaryTriggered") {
      throw new Error(`Expected CanaryTriggered, got ${JSON.stringify(rec)}`);
    }
    step.outcome = "DENIED:CanaryTriggered + IMMUNITY_BROADCAST";
    steps.push(step);
  }

  const blockedAfter = await simulateView({
    rpc,
    sourcePubkey: governance.publicKey(),
    contractId: immuneId,
    method: "is_blocked",
    args: [addrScVal(attackerMerchant.publicKey())],
  });
  if (blockedAfter !== true) throw new Error("Expected Attacker X BLOCKED on ImmuneRegistry after Org A Canary!");
  log("  [VERIFIED ON-CHAIN] SoroFenceImmuneRegistry::is_blocked(Attacker X) == true!");

  // STEP 2: Org B (BN254 ZK Vault) automatically blocks allowlisted Attacker X via cross-contract is_blocked!
  {
    const intentB = sha256Buf(Buffer.from("sorofence-v10-orgB-zk-attempt"));
    const { step, decoded } = await recordCall(
      "v10-02-orgB-zk-auto-immunized",
      "Org B (SoroFenceZKBudget BN254)",
      orgBId,
      agentB,
      "spend_with_zk_proof",
      [
        addrScVal(agentB.publicKey()),
        addrScVal(attackerMerchant.publicKey()),
        u32ScVal(10),
        bytesScVal(intentB),
        dummyZkProofScVal(),
      ],
      "Org B BN254 ZK Vault auto-blocks allowlisted Attacker X via cross-contract immunity (0 XLM)",
    );
    assertOrgBDenial(decoded);
    step.outcome = "DENIED:ImmuneBlocked";
    steps.push(step);
  }

  // STEP 3: Observe the Org C simulation independently of the five submitted transactions.
  const orgCReject = await invokeWithSmartAccountAuth({
    rpc,
    sponsorKeypair: governance,
    smartAccountId: orgCId,
    signerFn: ed25519SigEnvelope(sessionC),
    targetContractId: xlmSac,
    method: "transfer",
    args: [addrScVal(orgCId), addrScVal(attackerMerchant.publicKey()), i128ScVal(1n * XLM)],
    id: "v10-03-orgC-smartaccount-rejected",
    expectSimulationFailure: true,
  });
  const orgCAfterRejection = await orgCState();
  if (JSON.stringify(orgCAfterRejection) !== JSON.stringify(orgCAllowedBefore.after)) {
    throw new Error("Org C rejection changed its balance or session spending");
  }

  // STEP 4: Org D (Independent Policy Vault) automatically blocks allowlisted Attacker X!
  {
    const { step, decoded } = await recordCall(
      "v10-04-orgD-policy-auto-immunized",
      "Org D (OrbitGuardPolicy)",
      orgDId,
      agentD,
      "spend",
      [addrScVal(agentD.publicKey()), addrScVal(attackerMerchant.publicKey()), i128ScVal(1n * XLM)],
      "Org D independent Policy Vault auto-blocks allowlisted Attacker X via cross-contract immunity (0 XLM)",
    );
    const rec = og.spendReceiptFromNative(decoded);
    if (rec.approved || rec.reason !== "ImmuneBlocked") {
      throw new Error(`Expected Org D ImmuneBlocked, got ${JSON.stringify(rec)}`);
    }
    step.outcome = "DENIED:ImmuneBlocked";
    steps.push(step);
  }

  // STEP 5: Governance false-positive recovery (`clear_threat`)
  {
    const { step } = await recordCall(
      "v10-05-governance-clear-threat",
      "SoroFenceImmuneRegistry",
      immuneId,
      governance,
      "clear_threat",
      [addrScVal(attackerMerchant.publicKey())],
      "Registry governance clears threat (anti-griefing false-positive recovery)",
    );
    step.outcome = "THREAT_CLEARED";
    steps.push(step);
  }

  const blockedAfterClear = await simulateView({
    rpc,
    sourcePubkey: governance.publicKey(),
    contractId: immuneId,
    method: "is_blocked",
    args: [addrScVal(attackerMerchant.publicKey())],
  });
  if (blockedAfterClear !== false) throw new Error("Registry did not confirm clearance");
  const orgCAllowedAfter = await orgCTransfer("v10-orgC-allowed-after-clearance");

  // STEP 6: Org D immediately resumes paying after clearance
  {
    const { step, decoded } = await recordCall(
      "v10-06-orgD-resumes-after-clear",
      "Org D (OrbitGuardPolicy)",
      orgDId,
      agentD,
      "spend",
      [addrScVal(agentD.publicKey()), addrScVal(attackerMerchant.publicKey()), i128ScVal(1n * XLM)],
      "Org D resumes normal 1.0 XLM spend after governance false-positive clearance",
    );
    const rec = og.spendReceiptFromNative(decoded);
    if (!rec.approved) {
      throw new Error(`Expected Org D approved after clear_threat, got ${JSON.stringify(rec)}`);
    }
    step.outcome = "APPROVED";
    steps.push(step);
  }

  const immuneStats = await simulateView({
    rpc,
    sourcePubkey: governance.publicKey(),
    contractId: immuneId,
    method: "get_stats",
  });

  const evidence = {
    schema_version: 2,
    release: "SoroFence",
    generated_at: new Date().toISOString(),
    network: og.TESTNET.name,
    network_passphrase: og.TESTNET.networkPassphrase,
    rpc_url: og.TESTNET.rpcUrl,
    status: "VERIFIED",
    source_inputs_sha256: sourceInputs,
    verification_scope: "Five registry/payment transactions, two successful Org C transfer controls and one rejected Org C simulation. The simulation error alone does not establish its internal contract error.",
    headline: "Org C transfers before the threat and after clearance; its blocked simulation preserves balance and spending. A reports, B and D deny, then D approves after clearance.",
    contracts: {
      immune_registry: {
        name: "SoroFenceImmuneRegistry",
        contract_id: immuneId,
        wasm_bytes: immuneWasm.length,
        wasm_sha256: sha256Buf(immuneWasm).toString("hex"),
        explorer_url: `${og.TESTNET.explorerBase}/contract/${immuneId}`,
      },
      org_a_sentinel_policy: {
        name: "OrbitGuardPolicy (Org A Sentinel)",
        contract_id: orgAId,
        wasm_bytes: policyWasm.length,
        wasm_sha256: sha256Buf(policyWasm).toString("hex"),
        explorer_url: `${og.TESTNET.explorerBase}/contract/${orgAId}`,
      },
      org_b_zk_budget: {
        name: "SoroFenceZKBudget (Org B BN254 ZK)",
        contract_id: orgBId,
        wasm_bytes: zkWasm.length,
        wasm_sha256: sha256Buf(zkWasm).toString("hex"),
        explorer_url: `${og.TESTNET.explorerBase}/contract/${orgBId}`,
      },
      org_c_smart_account: {
        name: "SoroFenceSmartAccount (Org C __check_auth)",
        contract_id: orgCId,
        wasm_bytes: saWasm.length,
        wasm_sha256: sha256Buf(saWasm).toString("hex"),
        explorer_url: `${og.TESTNET.explorerBase}/contract/${orgCId}`,
      },
      org_d_policy: {
        name: "OrbitGuardPolicy (Org D Subscriber)",
        contract_id: orgDId,
        wasm_bytes: policyWasm.length,
        wasm_sha256: sha256Buf(policyWasm).toString("hex"),
        explorer_url: `${og.TESTNET.explorerBase}/contract/${orgDId}`,
      },
    },
    actors: {
      governance: governance.publicKey(),
      org_a_owner: orgAOwner.publicKey(),
      agent_a: agentA.publicKey(),
      agent_b: agentB.publicKey(),
      session_c: sessionC.publicKey(),
      agent_d: agentD.publicKey(),
      attacker_merchant: attackerMerchant.publicKey(),
    },
    cross_contract_assertions: {
      blocked_before_canary: blockedBefore,
      blocked_after_canary: blockedAfter,
      blocked_after_clear: blockedAfterClear,
      org_b_zk_auto_blocked_before_bn254: true,
      org_c_smart_account_rejected: {
        id: "v10-03-orgC-smartaccount-rejected",
        expected: "Error(Contract, #23) ImmuneBlocked",
        ...orgCReject,
      },
      org_d_policy_auto_blocked: true,
      governance_clear_restored_normal_spend: true,
    },
    registry_stats: {
      accredited_vaults: Number(immuneStats.accredited_vaults),
      total_reports: Number(immuneStats.total_reports),
      active_blocks: Number(immuneStats.active_blocks),
      cleared_threats: Number(immuneStats.cleared_threats),
    },
    org_c_session_controls: {
      allowed_before: orgCAllowedBefore,
      state_after_rejection: orgCAfterRejection,
      allowed_after_clearance: orgCAllowedAfter,
    },
    steps,
  };

  if (JSON.stringify(currentSourceDigests()) !== JSON.stringify(sourceInputs)) {
    throw new Error("Contract build inputs changed during the rehearsal; no verified report was written");
  }

  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(evidence, null, 2) + "\n", "utf8");
  log(`Wrote ${OUTPUT_PATH} (${steps.length} registry/payment txs + 2 Org C transfer controls + 1 rejected simulation, 0 secrets).`);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}
