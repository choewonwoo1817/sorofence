#!/usr/bin/env node
/**
 * SoroFence on Stellar Testnet — Native BN254 Zero-Knowledge Private Budget.
 *
 * Deploys the compiled `SoroFenceZKBudget` Soroban Protocol 30 contract using ephemeral
 * in-memory Friendbot keys (zero secrets written anywhere), generates REAL 16-bit BN254
 * Pedersen + CDS Sigma OR-Proofs via `sorofence_core.zk_budget` (cross-language Python ->
 * Soroban Rust Protocol 30 parity!), and submits real Stellar Testnet transactions:
 *
 *   1. Deposit 20 XLM into `SoroFenceZKBudget`
 *   2. Register AI agent with hidden 10.0 XLM daily budget (`100` units @ `0.1 XLM/unit`):
 *      ONLY the 64-byte BN254 Pedersen commitment `C_limit = 100*G + r*H` is stored on-chain
 *      (0 bytes of plaintext daily limit!)
 *   3. Tx 1 — `spend_with_zk_proof(40 units = 4.0 XLM)`: valid 16-bit BN254 ZK proof -> APPROVED
 *   4. Tx 2 — `spend_with_zk_proof(50 units = 5.0 XLM, total 9.0 XLM <= hidden 10.0)`:
 *      valid 16-bit BN254 ZK proof -> APPROVED
 *   5. Tx 3 — Over-budget attack (`20 units = 2.0 XLM`, total 11.0 > hidden 10.0 XLM):
 *      replays prior proof -> NON-SILENTLY DENIED (`ZkProofInvalid`), 0 XLM moved!
 *   6. Tx 4 — Exact remaining budget (`10 units = 1.0 XLM`, total 10.0, rem = 0):
 *      valid 16-bit BN254 ZK proof -> APPROVED (proves exact zero-remainder boundary!)
 *   7. Tx 5 — Forged off-curve G1 point attack -> NON-SILENTLY DENIED (`ZkProofInvalid`),
 *      0 XLM moved, zero host trap!
 *
 * Writes `output/testnet-<run>/private-budget-onchain-proof.json` (zero secrets).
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
  TransactionBuilder,
  nativeToScVal,
  scValToNative,
  xdr,
} = StellarSdk;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIT_WIDTH = 16;
const ZK_WASM = path.join(ROOT, "target/wasm32v1-none/release/sorofence_zk_budget.wasm");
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

const bytesScVal = (buf) => nativeToScVal(Buffer.from(buf), { type: "bytes" });
const addrScVal = (addr) => Address.fromString(addr).toScVal();
const i128ScVal = (val) => nativeToScVal(BigInt(val), { type: "i128" });
const u32ScVal = (val) => nativeToScVal(Number(val), { type: "u32" });
const u64ScVal = (val) => nativeToScVal(BigInt(val), { type: "u64" });

function runPythonZk(payload) {
  const py = `
import json, sys
from sorofence_core.zk_budget import commit_budget, prove_zk_budget_spend, verify_zk_budget_proof
req = json.loads(sys.stdin.read())
cmd = req["cmd"]
if cmd == "commit":
    c, r = commit_budget(req["limit_units"], int(req["blinding"]))
    print(json.dumps({"commitment_hex": c.hex(), "blinding": str(r)}))
elif cmd == "prove":
    intent_b = bytes.fromhex(req["intent_hash_hex"])
    proof = prove_zk_budget_spend(
        contract=req["contract"],
        agent=req["agent"],
        merchant=req["merchant"],
        intent_hash=intent_b,
        day=int(req["day"]),
        limit_units=int(req["limit_units"]),
        blinding=int(req["blinding"]),
        spent_before_units=int(req["spent_before_units"]),
        spend_amount_units=int(req["spend_amount_units"]),
    )
    ok = verify_zk_budget_proof(
        contract=req["contract"],
        agent=req["agent"],
        merchant=req["merchant"],
        intent_hash=intent_b,
        day=int(req["day"]),
        limit_commitment=bytes.fromhex(req["limit_commitment_hex"]),
        new_spent_units=int(req["spent_before_units"]) + int(req["spend_amount_units"]),
        proof=proof,
    )
    if not ok:
        raise ValueError("python self-verify failed")
    print(json.dumps({"proof": proof.to_hex_dict(), "python_verified": ok}))
`;
  const pythonBin = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
  const out = execFileSync(pythonBin, ["-c", py], {
    cwd: ROOT,
    input: JSON.stringify(payload),
    encoding: "utf8",
    maxBuffer: 4 * 1024 * 1024,
  });
  return JSON.parse(out.trim());
}

function proofToScVal(proofDict) {
  if (proofDict.bit_width !== BIT_WIDTH || proofDict.bits.length !== BIT_WIDTH) {
    throw new Error("Unexpected proof width for this private budget run");
  }
  const bitVals = proofDict.bits.map((b) =>
    xdr.ScVal.scvMap([
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("a0"), val: bytesScVal(Buffer.from(b.a0, "hex")) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("a1"), val: bytesScVal(Buffer.from(b.a1, "hex")) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("bit_commit"), val: bytesScVal(Buffer.from(b.bit_commit, "hex")) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("c0"), val: bytesScVal(Buffer.from(b.c0, "hex")) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("s0"), val: bytesScVal(Buffer.from(b.s0, "hex")) }),
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("s1"), val: bytesScVal(Buffer.from(b.s1, "hex")) }),
    ]),
  );
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("bits"), val: xdr.ScVal.scvVec(bitVals) }),
  ]);
}

export function summarizeReceipt(raw, amount, cumulativeUnits) {
  const reason = raw?.reason;
  const code = Array.isArray(reason) && reason.length === 1 ? reason[0] : reason;
  if (!Number.isInteger(code) || !ZK_DENY_REASONS[code] ||
      raw.approved !== (code === 0) || raw.approved !== (amount > 0n) ||
      raw.amount_stroops !== amount || raw.spent_today_units !== cumulativeUnits) {
    throw new Error("Unexpected private-budget payment receipt");
  }
  return {
    approved: raw.approved,
    reason_code: code,
    reason: ZK_DENY_REASONS[code],
    amount_stroops: String(raw.amount_stroops),
    spent_today_units: raw.spent_today_units,
  };
}

export function checkFinalState(policy, stats, balance, commitmentHex, unitStroops) {
  if (policy?.active !== true || policy.unit_stroops !== unitStroops ||
      !(policy.limit_commitment instanceof Uint8Array) || policy.limit_commitment.length !== 64 ||
      Buffer.from(policy.limit_commitment).toString("hex") !== commitmentHex ||
      Object.hasOwn(policy, "daily_limit")) {
    throw new Error("Unexpected private-budget policy");
  }
  if (stats?.approved !== 3n || stats.denied !== 2n || stats.zk_proofs_verified !== 3n ||
      stats.total_spent_stroops !== 10n * XLM || balance !== 10n * XLM) {
    throw new Error("Unexpected private-budget totals or vault balance");
  }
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
  const OUTPUT_PATH = path.join(runDir, "private-budget-onchain-proof.json");
  if (!fs.existsSync(ZK_WASM)) {
    throw new Error(`Missing WASM: ${ZK_WASM}. Download sorofence_zk_budget.wasm from CI first.`);
  }
  const wasmBytes = fs.readFileSync(ZK_WASM);
  const wasmSha256 = crypto.createHash("sha256").update(wasmBytes).digest("hex");
  log(`Loaded sorofence_zk_budget.wasm (${wasmBytes.length} bytes, sha256 ${wasmSha256.slice(0, 12)}...)`);

  const rpc = new StellarSdk.rpc.Server(og.TESTNET.rpcUrl);
  const xlmSac = og.NATIVE_SAC_TESTNET;

  // Ephemeral in-memory Testnet actors (0 secrets ever written to disk)
  const owner = Keypair.random();
  const agent = Keypair.random();
  const merchant = Keypair.random();

  log("Funding ephemeral Testnet accounts via Friendbot...");
  await Promise.all([
    og.fundWithFriendbot(owner.publicKey()),
    og.fundWithFriendbot(agent.publicKey()),
    og.fundWithFriendbot(merchant.publicKey()),
  ]);

  log("Uploading & deploying SoroFenceZKBudget...");
  const deployed = await og.deployContract({
    rpc,
    ownerKeypair: owner,
    wasm: wasmBytes,
    constructorArgs: [addrScVal(owner.publicKey()), addrScVal(xlmSac)],
  });
  const contractId = deployed.contractId;
  log(`Deployed SoroFenceZKBudget: ${contractId}`);

  const contract = new Contract(contractId);
  const txs = [];

  async function invoke(id, label, signer, method, params) {
    const submitted = await og.submitOps({
      rpc,
      sourceKeypair: signer,
      operations: [contract.call(method, ...params)],
      label: id,
    });
    const metrics = submitted.metrics;
    const decoded = submitted.returnValue ? scValToNative(submitted.returnValue) : null;
    const txRec = {
      id,
      label,
      method,
      tx_hash: submitted.hash,
      ledger: submitted.ledger,
      status: "SUCCESS",
      explorer_url: `${og.TESTNET.explorerBase}/tx/${submitted.hash}`,
      ...metrics,
    };
    log(`  [${id}] ${method} -> ${submitted.hash.slice(0, 12)}... (L${submitted.ledger}, fee=${metrics.fee_charged_stroops}, cpu=${metrics.cpu_insns})`);
    return { txRec, decoded };
  }

  // 1. Deposit 20 XLM into ZK vault
  {
    const { txRec } = await invoke("zk-01-deposit", "Deposit 20 XLM into SoroFenceZKBudget", owner, "deposit", [
      addrScVal(owner.publicKey()),
      i128ScVal(20n * XLM),
    ]);
    txRec.outcome = "DEPOSITED_20_XLM";
    txs.push(txRec);
  }

  // 2. Commit hidden 10.0 XLM daily budget (100 units @ 0.1 XLM/unit) off-chain
  const hiddenLimitUnits = 100;
  const unitStroops = 1_000_000n; // 0.1 XLM per unit
  const blindingBig = BigInt("0x" + crypto.randomBytes(31).toString("hex")) + 1n;
  const { commitment_hex: limitCommitHex } = runPythonZk({
    cmd: "commit",
    limit_units: hiddenLimitUnits,
    blinding: blindingBig.toString(),
  });
  log(`Computed Pedersen commitment C_limit (0 plaintext budget on-chain): ${limitCommitHex.slice(0, 16)}...`);

  {
    const { txRec } = await invoke(
      "zk-02-register-hidden",
      "Register agent with hidden 10.0 XLM BN254 Pedersen commitment (0 plaintext budget)",
      owner,
      "register_zk_agent",
      [
        addrScVal(agent.publicKey()),
        bytesScVal(Buffer.from(limitCommitHex, "hex")),
        i128ScVal(unitStroops),
        u32ScVal(60),
        xdr.ScVal.scvVec([addrScVal(merchant.publicKey())]),
        u64ScVal(0),
      ],
    );
    txRec.outcome = "REGISTERED_HIDDEN_COMMITMENT";
    txs.push(txRec);
  }

  const utcDay = Math.floor((await og.ledgerTime(rpc)) / 86400);
  const shaHex = (s) => crypto.createHash("sha256").update(s).digest("hex");

  // 3. Spend 1: 4.0 XLM (40 units) with real 16-bit BN254 ZK proof -> APPROVED
  const intent1 = shaHex("sorofence-v9-zk-spend-1-4xlm");
  const t1 = Date.now();
  const { proof: proof1 } = runPythonZk({
    cmd: "prove",
    contract: contractId,
    agent: agent.publicKey(),
    merchant: merchant.publicKey(),
    intent_hash_hex: intent1,
    day: utcDay,
    limit_units: hiddenLimitUnits,
    blinding: blindingBig.toString(),
    spent_before_units: 0,
    spend_amount_units: 40,
    limit_commitment_hex: limitCommitHex,
  });
  const prove1Ms = Date.now() - t1;
  {
    const { txRec, decoded } = await invoke(
      "zk-03-spend-4xlm",
      "Spend 4.0 XLM (40 units) with native BN254 16-bit ZK Range Proof",
      agent,
      "spend_with_zk_proof",
      [
        addrScVal(agent.publicKey()),
        addrScVal(merchant.publicKey()),
        u32ScVal(40),
        bytesScVal(Buffer.from(intent1, "hex")),
        proofToScVal(proof1),
      ],
    );
    const rec = summarizeReceipt(decoded, 4n * XLM, 40);
    if (!rec.approved) throw new Error(`Expected spend 1 approved, got ${JSON.stringify(rec)}`);
    txRec.outcome = "APPROVED";
    txRec.receipt = rec;
    txRec.prover_ms = prove1Ms;
    txs.push(txRec);
  }

  // 4. Spend 2: 5.0 XLM (50 units, cumulative 9.0 <= hidden 10.0) -> APPROVED
  const intent2 = shaHex("sorofence-v9-zk-spend-2-5xlm");
  const t2 = Date.now();
  const { proof: proof2 } = runPythonZk({
    cmd: "prove",
    contract: contractId,
    agent: agent.publicKey(),
    merchant: merchant.publicKey(),
    intent_hash_hex: intent2,
    day: utcDay,
    limit_units: hiddenLimitUnits,
    blinding: blindingBig.toString(),
    spent_before_units: 40,
    spend_amount_units: 50,
    limit_commitment_hex: limitCommitHex,
  });
  const prove2Ms = Date.now() - t2;
  {
    const { txRec, decoded } = await invoke(
      "zk-04-spend-5xlm",
      "Spend 5.0 XLM (cumulative 9.0 <= hidden 10.0) with BN254 ZK Range Proof",
      agent,
      "spend_with_zk_proof",
      [
        addrScVal(agent.publicKey()),
        addrScVal(merchant.publicKey()),
        u32ScVal(50),
        bytesScVal(Buffer.from(intent2, "hex")),
        proofToScVal(proof2),
      ],
    );
    const rec = summarizeReceipt(decoded, 5n * XLM, 90);
    if (!rec.approved) throw new Error(`Expected spend 2 approved, got ${JSON.stringify(rec)}`);
    txRec.outcome = "APPROVED";
    txRec.receipt = rec;
    txRec.prover_ms = prove2Ms;
    txs.push(txRec);
  }

  // 5. Over-budget attack: 2.0 XLM (cumulative 11.0 > hidden 10.0) -> NON-SILENT DENY (ZkProofInvalid)
  const intentAttack = shaHex("sorofence-v9-zk-overbudget-attack-2xlm");
  {
    const { txRec, decoded } = await invoke(
      "zk-05-overbudget-denied",
      "Over-budget attack (2.0 XLM -> 11.0 > hidden 10.0) non-silently denied",
      agent,
      "spend_with_zk_proof",
      [
        addrScVal(agent.publicKey()),
        addrScVal(merchant.publicKey()),
        u32ScVal(20),
        bytesScVal(Buffer.from(intentAttack, "hex")),
        proofToScVal(proof2),
      ],
    );
    const rec = summarizeReceipt(decoded, 0n, 90);
    if (rec.approved || rec.reason !== "ZkProofInvalid") {
      throw new Error(`Expected ZkProofInvalid, got ${JSON.stringify(rec)}`);
    }
    txRec.outcome = "DENIED:ZkProofInvalid";
    txRec.receipt = rec;
    txs.push(txRec);
  }

  // 6. Exact remaining budget: 1.0 XLM (10 units, cumulative 10.0, rem = 0) -> APPROVED
  const intent3 = shaHex("sorofence-v9-zk-spend-3-exact-1xlm");
  const t3 = Date.now();
  const { proof: proof3 } = runPythonZk({
    cmd: "prove",
    contract: contractId,
    agent: agent.publicKey(),
    merchant: merchant.publicKey(),
    intent_hash_hex: intent3,
    day: utcDay,
    limit_units: hiddenLimitUnits,
    blinding: blindingBig.toString(),
    spent_before_units: 90,
    spend_amount_units: 10,
    limit_commitment_hex: limitCommitHex,
  });
  const prove3Ms = Date.now() - t3;
  {
    const { txRec, decoded } = await invoke(
      "zk-06-spend-1xlm-exact",
      "Spend exact remaining 1.0 XLM (cumulative 10.0, rem = 0) with BN254 ZK Proof",
      agent,
      "spend_with_zk_proof",
      [
        addrScVal(agent.publicKey()),
        addrScVal(merchant.publicKey()),
        u32ScVal(10),
        bytesScVal(Buffer.from(intent3, "hex")),
        proofToScVal(proof3),
      ],
    );
    const rec = summarizeReceipt(decoded, 1n * XLM, 100);
    if (!rec.approved) throw new Error(`Expected spend 3 approved, got ${JSON.stringify(rec)}`);
    txRec.outcome = "APPROVED";
    txRec.receipt = rec;
    txRec.prover_ms = prove3Ms;
    txs.push(txRec);
  }

  // 7. Forged off-curve G1 point attack -> NON-SILENT DENY (ZkProofInvalid), zero host trap!
  const intentOffCurve = shaHex("sorofence-v9-zk-off-curve-forged-point");
  const forgedProof = JSON.parse(JSON.stringify(proof3));
  forgedProof.bits[0].bit_commit = "01" + "00".repeat(63);
  {
    const { txRec, decoded } = await invoke(
      "zk-07-offcurve-denied",
      "Forged off-curve G1 point attack non-silently denied (0 host traps)",
      agent,
      "spend_with_zk_proof",
      [
        addrScVal(agent.publicKey()),
        addrScVal(merchant.publicKey()),
        u32ScVal(1),
        bytesScVal(Buffer.from(intentOffCurve, "hex")),
        proofToScVal(forgedProof),
      ],
    );
    const rec = summarizeReceipt(decoded, 0n, 100);
    if (rec.approved || rec.reason !== "ZkProofInvalid") {
      throw new Error(`Expected ZkProofInvalid on off-curve attack, got ${JSON.stringify(rec)}`);
    }
    txRec.outcome = "DENIED:ZkProofInvalid";
    txRec.receipt = rec;
    txs.push(txRec);
  }

  // Read on-chain final policy & stats (verifying 0 plaintext daily_limit on-chain!)
  const onchainPolicy = await simulateView({
    rpc,
    sourcePubkey: owner.publicKey(),
    contractId,
    method: "get_zk_policy",
    args: [addrScVal(agent.publicKey())],
  });
  const onchainStats = await simulateView({
    rpc,
    sourcePubkey: owner.publicKey(),
    contractId,
    method: "get_stats",
  });
  const vaultBal = await simulateView({
    rpc,
    sourcePubkey: owner.publicKey(),
    contractId,
    method: "vault_balance",
  });

  checkFinalState(onchainPolicy, onchainStats, vaultBal, limitCommitHex, unitStroops);

  const evidence = {
    schema_version: 1,
    release: "v9-zk-budget",
    generated_at: new Date().toISOString(),
    network: og.TESTNET.name,
    network_passphrase: og.TESTNET.networkPassphrase,
    rpc_url: og.TESTNET.rpcUrl,
    status: "VERIFIED",
    cryptography: {
      curve: "BN254 (alt_bn128) — Stellar Protocol 25/26+ native env.crypto().bn254()",
      commitment_scheme: "Pedersen C_limit = limit_units * G + r * H (zero trusted setup)",
      range_proof: "16-bit CDS 1-out-of-2 Sigma OR-Proof + native g1_msm homomorphic check",
      bit_width: BIT_WIDTH,
      max_hidden_units: 2 ** BIT_WIDTH - 1,
      plaintext_budget_bytes_onchain: 0,
    },
    contract: {
      name: "SoroFenceZKBudget",
      contract_id: contractId,
      wasm_hash: deployed.wasmHashHex,
      wasm_bytes: wasmBytes.length,
      wasm_sha256: wasmSha256,
      explorer_url: `${og.TESTNET.explorerBase}/contract/${contractId}`,
    },
    actors: {
      owner: owner.publicKey(),
      agent: agent.publicKey(),
      merchant: merchant.publicKey(),
      token_xlm_sac: xlmSac,
    },
    demo_scenario: {
      hidden_daily_limit_xlm: "10.0 (NEVER stored or transmitted on-chain)",
      unit_stroops: String(unitStroops),
      limit_commitment_hex: limitCommitHex,
      onchain_policy_fields: Object.keys(onchainPolicy || {}).sort(),
      has_plaintext_daily_limit_field: Object.prototype.hasOwnProperty.call(onchainPolicy || {}, "daily_limit"),
    },
    final_state: {
      approved: Number(onchainStats.approved),
      denied: Number(onchainStats.denied),
      zk_proofs_verified: Number(onchainStats.zk_proofs_verified),
      total_spent_stroops: String(onchainStats.total_spent_stroops),
      vault_balance_stroops: String(vaultBal),
    },
    steps: txs,
  };

  const secretHits = og.findSecretLikePaths(evidence);
  if (secretHits.length > 0) {
    throw new Error(`refusing to write secret-like paths: ${secretHits.join(", ")}`);
  }
  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(evidence, null, 2) + "\n", { flag: "wx" });
  log(`Wrote ${OUTPUT_PATH} (${txs.length} live Stellar Testnet txs, 0 secrets).`);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}
