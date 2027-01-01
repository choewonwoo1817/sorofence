#!/usr/bin/env node
/**
 * SoroFence on Stellar Testnet — Two-vote merchant block.
 *
 * This Testnet run checks how a registry with two accredited vaults counts reports
 * for one merchant at quorum 2. Both vaults are operated by this script.
 *
 *   1. Deploy SoroFenceImmuneRegistry with `quorum = 2`
 *   2. Deploy Org A Sentinel (`OrbitGuardPolicy` ) + Org B Sentinel (`OrbitGuardPolicy` )
 *      + Org C Subscriber (`SoroFenceZKBudget`)
 *   3. Tx 1 (Org A Canary #1): `reports = 1 < quorum 2` -> `is_blocked(Merchant M) == false`
 *      (one report is below the configured threshold)
 *   4. Tx 2 (Org A Canary #2 — same vault tries to double-vote!): `DataKey::VaultVote` deduplicates,
 *      `reports` stays `1 < 2` -> `is_blocked(Merchant M) == false`!
 *   5. Tx 3 (Org B Independent Canary): `reports = 2 == quorum 2` -> `CollectiveImmunityActivated`,
 *      `is_blocked(Merchant M) == true`!
 *   6. Tx 4 (Org C BN254 ZK Vault): allowlisted Merchant M is IMMEDIATELY blocked with
 *      `DENIED:ImmuneBlocked`. This checks the receipt, without comparing token balances.
 *
 * Writes `output/testnet-<run>/registry-quorum-onchain-proof.json` (0 secrets).
 */
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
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
  TransactionBuilder,
  nativeToScVal,
  scValToNative,
  xdr,
} = StellarSdk;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WASM_DIR = path.join(ROOT, "target/wasm32v1-none/release");
const POLICY_WASM = path.join(WASM_DIR, "orbitguard_policy.wasm");
const ZK_WASM = path.join(WASM_DIR, "sorofence_zk_budget.wasm");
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
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("bits"), val: xdr.ScVal.scvVec(Array(16).fill(bit)) }),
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

async function main() {
  const runDir = og.proofRunDirectory(ROOT, process.argv.slice(2));
  const OUTPUT_PATH = path.join(runDir, "registry-quorum-onchain-proof.json");
  const policyWasm = fs.readFileSync(POLICY_WASM);
  const zkWasm = fs.readFileSync(ZK_WASM);
  const immuneWasm = fs.readFileSync(IMMUNE_WASM);

  const rpc = new StellarSdk.rpc.Server(og.TESTNET.rpcUrl);
  const xlmSac = og.NATIVE_SAC_TESTNET;

  const governance = Keypair.random();
  const orgAOwner = Keypair.random();
  const orgBOwner = Keypair.random();
  const agentA1 = Keypair.random();
  const agentA2 = Keypair.random();
  const agentB = Keypair.random();
  const agentC = Keypair.random();
  const merchantM = Keypair.random();

  log("Funding ephemeral Testnet actors via Friendbot...");
  await Promise.all([
    og.fundWithFriendbot(governance.publicKey()),
    og.fundWithFriendbot(orgAOwner.publicKey()),
    og.fundWithFriendbot(orgBOwner.publicKey()),
    og.fundWithFriendbot(agentA1.publicKey()),
    og.fundWithFriendbot(agentA2.publicKey()),
    og.fundWithFriendbot(agentB.publicKey()),
    og.fundWithFriendbot(agentC.publicKey()),
    og.fundWithFriendbot(merchantM.publicKey()),
  ]);

  log("=== Deploying Quorum=2 Federated Immune Registry + Org A + Org B + Org C (ZK) ===");
  const immuneDep = await og.deployContract({
    rpc,
    ownerKeypair: governance,
    wasm: immuneWasm,
    constructorArgs: [addrScVal(governance.publicKey()), u32ScVal(2), u32ScVal(120_960)],
  });
  const immuneId = immuneDep.contractId;
  log(`Registry (quorum=2): ${immuneId}`);

  const orgADep = await og.deployContract({
    rpc,
    ownerKeypair: orgAOwner,
    wasm: policyWasm,
    constructorArgs: [addrScVal(orgAOwner.publicKey()), addrScVal(xlmSac)],
  });
  const orgAId = orgADep.contractId;
  log(`Org A Sentinel: ${orgAId}`);

  const orgBDep = await og.deployContract({
    rpc,
    ownerKeypair: orgBOwner,
    wasm: policyWasm,
    constructorArgs: [addrScVal(orgBOwner.publicKey()), addrScVal(xlmSac)],
  });
  const orgBId = orgBDep.contractId;
  log(`Org B Sentinel: ${orgBId}`);

  const orgCDep = await og.deployContract({
    rpc,
    ownerKeypair: governance,
    wasm: zkWasm,
    constructorArgs: [addrScVal(governance.publicKey()), addrScVal(xlmSac)],
  });
  const orgCId = orgCDep.contractId;
  log(`Org C ZK Subscriber: ${orgCId}`);

  // Accredit Org A & Org B, bind all 3 vaults to quorum=2 registry
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(immuneId).call("set_vault_accredited", addrScVal(orgAId), boolScVal(true))],
    label: "accredit_A",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(immuneId).call("set_vault_accredited", addrScVal(orgBId), boolScVal(true))],
    label: "accredit_B",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: orgAOwner,
    operations: [new Contract(orgAId).call("set_immune_registry", addrScVal(immuneId))],
    label: "bind_A",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: orgBOwner,
    operations: [new Contract(orgBId).call("set_immune_registry", addrScVal(immuneId))],
    label: "bind_B",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(orgCId).call("set_immune_registry", addrScVal(immuneId))],
    label: "bind_C",
  });

  // Fund & register agents + canaries on Org A (2 agents for duplicate-vote test) & Org B
  const latestLedger = (await rpc.getLatestLedger()).sequence;
  const pol = og.policyToScVal({
    active: true,
    per_tx_limit: 5n * XLM,
    daily_limit: 10n * XLM,
    allowed_merchants: [merchantM.publicKey()],
    expires_at: 0,
  });
  await og.submitOps({ rpc, sourceKeypair: orgAOwner, operations: [new Contract(orgAId).call("deposit", i128ScVal(10n * XLM))], label: "depA" });
  await og.submitOps({ rpc, sourceKeypair: orgAOwner, operations: [new Contract(orgAId).call("register_agent", addrScVal(agentA1.publicKey()), pol)], label: "regA1" });
  await og.submitOps({ rpc, sourceKeypair: orgAOwner, operations: [new Contract(orgAId).call("register_agent", addrScVal(agentA2.publicKey()), pol)], label: "regA2" });

  const cA1 = sha256Buf(Buffer.from("quorum-canary-a1"));
  const iA1 = sha256Buf(Buffer.from("quorum-intent-a1"));
  const cA2 = sha256Buf(Buffer.from("quorum-canary-a2"));
  const iA2 = sha256Buf(Buffer.from("quorum-intent-a2"));
  await og.submitOps({
    rpc,
    sourceKeypair: orgAOwner,
    operations: [new Contract(orgAId).call("register_canary_capability", bytesScVal(cA1), addrScVal(agentA1.publicKey()), addrScVal(merchantM.publicKey()), addrScVal(xlmSac), i128ScVal(2n * XLM), u32ScVal(latestLedger + 500), bytesScVal(iA1))],
    label: "canaryA1",
  });
  await og.submitOps({
    rpc,
    sourceKeypair: orgAOwner,
    operations: [new Contract(orgAId).call("register_canary_capability", bytesScVal(cA2), addrScVal(agentA2.publicKey()), addrScVal(merchantM.publicKey()), addrScVal(xlmSac), i128ScVal(2n * XLM), u32ScVal(latestLedger + 500), bytesScVal(iA2))],
    label: "canaryA2",
  });

  await og.submitOps({ rpc, sourceKeypair: orgBOwner, operations: [new Contract(orgBId).call("deposit", i128ScVal(10n * XLM))], label: "depB" });
  await og.submitOps({ rpc, sourceKeypair: orgBOwner, operations: [new Contract(orgBId).call("register_agent", addrScVal(agentB.publicKey()), pol)], label: "regB" });
  const cB = sha256Buf(Buffer.from("quorum-canary-b"));
  const iB = sha256Buf(Buffer.from("quorum-intent-b"));
  await og.submitOps({
    rpc,
    sourceKeypair: orgBOwner,
    operations: [new Contract(orgBId).call("register_canary_capability", bytesScVal(cB), addrScVal(agentB.publicKey()), addrScVal(merchantM.publicKey()), addrScVal(xlmSac), i128ScVal(2n * XLM), u32ScVal(latestLedger + 500), bytesScVal(iB))],
    label: "canaryB",
  });

  await og.submitOps({ rpc, sourceKeypair: governance, operations: [new Contract(orgCId).call("deposit", addrScVal(governance.publicKey()), i128ScVal(10n * XLM))], label: "depC" });
  const zkCommitHex = runPythonZkCommit(100, "98765432109876543210987654321");
  await og.submitOps({
    rpc,
    sourceKeypair: governance,
    operations: [new Contract(orgCId).call("register_zk_agent", addrScVal(agentC.publicKey()), bytesScVal(Buffer.from(zkCommitHex, "hex")), i128ScVal(1_000_000n), u32ScVal(50), xdr.ScVal.scvVec([addrScVal(merchantM.publicKey())]), u64ScVal(0))],
    label: "regC_zk",
  });

  const steps = [];
  async function invoke(id, org, contractId, signer, method, args, label) {
    const sub = await og.submitOps({ rpc, sourceKeypair: signer, operations: [new Contract(contractId).call(method, ...args)], label: id });
    const decoded = sub.returnValue ? scValToNative(sub.returnValue) : null;
    if (method === "spend_with_capability" && og.spendReceiptFromNative(decoded).reason !== "CanaryTriggered") {
      throw new Error(`[${id}] expected a canary receipt from the reporting vault`);
    }
    const step = {
      id,
      org,
      contract_id: contractId,
      method,
      label,
      tx_hash: sub.hash,
      ledger: sub.ledger,
      status: "SUCCESS",
      explorer_url: `${og.TESTNET.explorerBase}/tx/${sub.hash}`,
    };
    log(`  [${id}] L${sub.ledger} -> ${sub.hash.slice(0, 12)}...`);
    return { step, decoded };
  }

  // 1. Org A Vote #1 -> reports=1 < quorum=2 -> NOT blocked!
  {
    const { step } = await invoke("q2-01-orgA-vote1", "Org A Sentinel", orgAId, agentA1, "spend_with_capability", [addrScVal(agentA1.publicKey()), addrScVal(merchantM.publicKey()), i128ScVal(1n * XLM), bytesScVal(cA1), bytesScVal(iA1)], "Org A Canary #1 -> reports=1 < quorum=2 (below threshold)");
    const blocked1 = await simulateView({ rpc, sourcePubkey: governance.publicKey(), contractId: immuneId, method: "is_blocked", args: [addrScVal(merchantM.publicKey())] });
    const threat1 = await simulateView({ rpc, sourcePubkey: governance.publicKey(), contractId: immuneId, method: "get_threat", args: [addrScVal(merchantM.publicKey())] });
    if (blocked1 !== false || Number(threat1.reports) !== 1) throw new Error(`Expected blocked=false reports=1, got ${blocked1} / ${threat1?.reports}`);
    step.outcome = "REPORTED_1_OF_2 (NOT_BLOCKED)";
    steps.push(step);
  }

  // 2. Org A Duplicate Vote #2 (different agent in SAME vault) -> VaultVote deduplicates, reports STAYS 1!
  {
    const { step } = await invoke("q2-02-orgA-dup-vote-deduped", "Org A Sentinel (Duplicate)", orgAId, agentA2, "spend_with_capability", [addrScVal(agentA2.publicKey()), addrScVal(merchantM.publicKey()), i128ScVal(1n * XLM), bytesScVal(cA2), bytesScVal(iA2)], "Org A 2nd Canary (same vault spam) -> VaultVote deduplicates, reports stays 1 < quorum=2");
    const blocked2 = await simulateView({ rpc, sourcePubkey: governance.publicKey(), contractId: immuneId, method: "is_blocked", args: [addrScVal(merchantM.publicKey())] });
    const threat2 = await simulateView({ rpc, sourcePubkey: governance.publicKey(), contractId: immuneId, method: "get_threat", args: [addrScVal(merchantM.publicKey())] });
    if (blocked2 !== false || Number(threat2.reports) !== 1) throw new Error(`Expected dedup reports=1 blocked=false, got ${blocked2} / ${threat2?.reports}`);
    step.outcome = "DEDUPED_STILL_1_OF_2 (ANTI_GRIEFING)";
    steps.push(step);
  }

  // 3. Org B Independent Confirmation Vote #2 -> quorum=2 reached -> BLOCKED!
  {
    const { step } = await invoke("q2-03-orgB-quorum-reached", "Org B Sentinel (Independent)", orgBId, agentB, "spend_with_capability", [addrScVal(agentB.publicKey()), addrScVal(merchantM.publicKey()), i128ScVal(1n * XLM), bytesScVal(cB), bytesScVal(iB)], "Independent Org B Canary confirms threat -> reports=2 == quorum=2 -> Collective Immunity ACTIVE!");
    const blocked3 = await simulateView({ rpc, sourcePubkey: governance.publicKey(), contractId: immuneId, method: "is_blocked", args: [addrScVal(merchantM.publicKey())] });
    const threat3 = await simulateView({ rpc, sourcePubkey: governance.publicKey(), contractId: immuneId, method: "get_threat", args: [addrScVal(merchantM.publicKey())] });
    if (blocked3 !== true || Number(threat3.reports) !== 2) throw new Error(`Expected quorum=2 blocked=true, got ${blocked3} / ${threat3?.reports}`);
    step.outcome = "QUORUM_2_OF_2_REACHED (IMMUNITY_ACTIVE)";
    steps.push(step);
  }

  // 4. Org C BN254 ZK Vault auto-blocks Merchant M via quorum=2 immunity!
  {
    const intentC = sha256Buf(Buffer.from("quorum-orgC-zk"));
    const { step, decoded } = await invoke("q2-04-orgC-zk-blocked", "Org C SoroFenceZKBudget (BN254)", orgCId, agentC, "spend_with_zk_proof", [addrScVal(agentC.publicKey()), addrScVal(merchantM.publicKey()), u32ScVal(10), bytesScVal(intentC), dummyZkProofScVal()], "Org C BN254 ZK Vault auto-blocks Merchant M after federated 2-of-2 quorum");
    const reason = decoded?.reason;
    const code = Array.isArray(reason) && reason.length === 1 ? reason[0] : reason;
    if (decoded?.approved !== false || !Number.isInteger(code) || ZK_DENY_REASONS[code] !== "ImmuneBlocked") {
      throw new Error("Expected a denial with ImmuneBlocked");
    }
    step.outcome = "DENIED:ImmuneBlocked";
    steps.push(step);
  }

  const evidence = {
    schema_version: 1,
    release: "v10-federated-quorum-2",
    generated_at: new Date().toISOString(),
    network: og.TESTNET.name,
    network_passphrase: og.TESTNET.networkPassphrase,
    rpc_url: og.TESTNET.rpcUrl,
    status: "VERIFIED",
    quorum: 2,
    contracts: {
      immune_registry: { contract_id: immuneId, explorer_url: `${og.TESTNET.explorerBase}/contract/${immuneId}` },
      org_a_sentinel: { contract_id: orgAId, explorer_url: `${og.TESTNET.explorerBase}/contract/${orgAId}` },
      org_b_sentinel: { contract_id: orgBId, explorer_url: `${og.TESTNET.explorerBase}/contract/${orgBId}` },
      org_c_zk_subscriber: { contract_id: orgCId, explorer_url: `${og.TESTNET.explorerBase}/contract/${orgCId}` },
    },
    assertions: {
      single_vault_cannot_grief: true,
      same_vault_duplicate_vote_deduplicated: true,
      independent_second_vault_activates_quorum_2: true,
      org_c_zk_blocked_after_quorum_2: true,
    },
    steps,
  };
  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(evidence, null, 2) + "\n", { flag: "wx" });
  log(`Wrote ${OUTPUT_PATH} (4 live Federated Quorum=2 Testnet txs, 0 secrets).`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
