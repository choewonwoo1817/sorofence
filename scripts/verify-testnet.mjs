#!/usr/bin/env node
/**
 * Read-only verification of a SoroFence Testnet deployment.
 *
 *   node scripts/verify-testnet.mjs                                    # verify deploy/testnet-evidence.json
 *   node scripts/verify-testnet.mjs --evidence deploy/rehearsal-evidence.json
 *
 * Checks (all by simulation / RPC queries — no signatures, no state changes):
 *  1. get_config(owner, token, paused) matches the evidence
 *  2. get_stats matches the recorded snapshot
 *  3. vault_balance matches the recorded snapshot
 *  4. every registered agent's on-chain policy matches the snapshot
 *  5. every recorded transaction hash is SUCCESS on-chain and spend receipts match
 *  6. the shared parity vectors pass through the deployed contract (evaluate_hypothetical)
 *  7. the evidence file contains no secret-like values
 */
import { spawnSync } from "node:child_process";
import { verifyEnvelope } from "./lib/verify-envelope.mjs";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as StellarSdk from "@stellar/stellar-sdk";
import * as og from "./lib/orbitguard.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_EVIDENCE = path.join(ROOT, "deploy/testnet-evidence.json");

function parseArgs(argv) {
  const out = { evidence: DEFAULT_EVIDENCE, parity: true, rpcUrl: og.TESTNET.rpcUrl };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--evidence" || arg === "--rpc") {
      const value = argv[++i];
      if (!value || value.startsWith("--")) throw new Error(`missing value for ${arg}`);
      if (arg === "--evidence") out.evidence = path.resolve(value);
      else out.rpcUrl = value;
    }
    else if (arg === "--horizon") out.horizon = true;
    else if (arg === "--no-parity") out.parity = false;
    else if (arg === "--help" || arg === "-h") out.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return out;
}

function validateEvidence(data) {
  if (data?.status !== "DEPLOYED" || !StellarSdk.StrKey.isValidContract(data.contract_id)) {
    throw new Error("Expected a DEPLOYED record with a Stellar contract ID");
  }
  if (data.network !== "testnet" || data.network_passphrase !== og.TESTNET.networkPassphrase ||
      data.contract?.token !== og.NATIVE_SAC_TESTNET) {
    throw new Error("Expected Stellar Testnet and its native XLM token");
  }
  const { snapshot, transactions } = data;
  if (!snapshot?.stats || typeof snapshot.paused !== "boolean" ||
      !Array.isArray(snapshot.agents) || !snapshot.agents.length ||
      new Set(snapshot.agents.map(a => a.address)).size !== snapshot.agents.length) {
    throw new Error("Missing or inconsistent vault snapshot");
  }
  if (!Array.isArray(transactions) || !transactions.length) throw new Error("No recorded transactions");
  const hashes = new Set();
  let approved = 0, denied = 0, spent = 0n;
  for (const [i, tx] of transactions.entries()) {
    if (tx.seq !== i + 1 || tx.status !== "SUCCESS" || !Number.isSafeInteger(tx.ledger) || tx.ledger <= 0 ||
        typeof tx.hash !== "string" || !/^[a-f0-9]{64}$/.test(tx.hash) || hashes.has(tx.hash)) {
      throw new Error(`Invalid or duplicate transaction at position ${i + 1}`);
    }
    hashes.add(tx.hash);
    if (tx.kind !== "spend") continue;
    if (typeof tx.approved !== "boolean" || tx.approved !== (tx.reason === "None") ||
        typeof tx.amount !== "string" || !/^[0-9]+$/.test(tx.amount) || BigInt(tx.amount) <= 0n) {
      throw new Error(`Invalid spend at position ${i + 1}`);
    }
    if (tx.approved) {
      approved++;
      spent += BigInt(tx.amount);
    } else denied++;
  }
  if (String(approved) !== snapshot.stats.approved_count || String(denied) !== snapshot.stats.denied_count ||
      spent.toString() !== snapshot.stats.total_spent) throw new Error("Spend totals differ from snapshot");
  if (data.kind === "submission" && (transactions.length !== 22 || approved + denied !== 13)) {
    throw new Error("Expected 22 transactions including 13 spends for the submission");
  }
}

let args, evidence;
try {
  args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log("Usage: node scripts/verify-testnet.mjs [--evidence <path>] [--rpc <url>] [--horizon] [--no-parity]");
    console.log("--no-parity skips contract simulations of the 26 shared cases and reports PARTIAL.");
    process.exit(0);
  }
  evidence = JSON.parse(fs.readFileSync(args.evidence, "utf8"));
  validateEvidence(evidence);
} catch (error) {
  console.error("Cannot verify:", error.message);
  process.exit(2);
}

const rpc = og.createRpcServer(args.rpcUrl);
const contractId = evidence.contract_id;
const snapshot = evidence.snapshot;
const sourcePublicKey = evidence.accounts?.owner ?? evidence.contract?.owner;
const checks = [];
let txCounter = 0;

function check(name, ok, detail = "") {
  checks.push({ name, ok: Boolean(ok), detail });
  console.log(`  ${ok ? "✓ PASS" : "✗ FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}

async function simulate(method, callArgs = []) {
  return og.simulateCall({ rpc, sourcePublicKey, contractId, method, args: callArgs });
}

function horizonBatch() {
  // Reuse the same operation-result checks as the Python receipt verifier.
  const result = spawnSync(process.execPath, [path.join(ROOT, "scripts/python.mjs"), "-m", "console.history"], {
    input: JSON.stringify(evidence), encoding: "utf8", cwd: ROOT, timeout: 150000, maxBuffer: 8 * 1024 * 1024,
  });
  if (result.status !== 0) throw new Error(result.stderr || "Horizon check failed. Install console/requirements.txt.");
  return JSON.parse(result.stdout);
}

async function main() {
  console.log(`Verifying ${path.relative(ROOT, args.evidence)} on Stellar testnet`);
  console.log(`contract: ${contractId}`);
  const latest = await og.retryRpc(() => rpc.getLatestLedger(), { label: "getLatestLedger" });
  console.log(`rpc: ${args.rpcUrl} (latest ledger ${latest.sequence})\n`);

  // 0. Evidence hygiene: no secrets in evidence.
  const secretHits = og.findSecretLikePaths(evidence);
  check("evidence contains no secret-like values", secretHits.length === 0, secretHits.join(", "));

  // 1. Config
  const configSim = await simulate("get_config");
  const config = configSim.ok ? configSim.native : null;
  check("get_config succeeds", configSim.ok, configSim.ok ? "" : configSim.error);
  check(
    "contract owner matches evidence accounts.owner",
    Boolean(config) && String(config.owner) === String(evidence.accounts?.owner),
    config ? `owner ${config.owner}` : "no config",
  );
  check(
    "contract token is the native XLM SAC",
    Boolean(config) && String(config.token) === og.NATIVE_SAC_TESTNET,
    config ? `token ${config.token}` : "no config",
  );
  check("paused state matches snapshot", Boolean(config) && config.paused === snapshot.paused, `paused=${config?.paused}`);

  // 2. Stats
  const statsSim = await simulate("get_stats");
  const stats = statsSim.ok ? statsSim.native : null;
  check("get_stats succeeds", statsSim.ok && Boolean(stats), statsSim.ok ? "" : statsSim.error);
  if (stats) {
    for (const field of ["approved_count", "denied_count", "total_spent", "total_deposited", "total_withdrawn"]) {
      check(`stats.${field} matches snapshot`, String(stats[field]) === String(snapshot.stats[field]), `on-chain ${stats[field]}`);
    }
  }

  // 3. Vault balance
  const vaultSim = await simulate("vault_balance");
  check("get vault_balance succeeds", vaultSim.ok, vaultSim.ok ? "" : vaultSim.error);
  check(
    "vault_balance matches snapshot",
    vaultSim.ok && String(vaultSim.native) === String(snapshot.vault_balance),
    vaultSim.ok ? `${og.formatUnits(vaultSim.native)} XLM` : "",
  );

  // 4. Agents & policies
  const agentsSim = await simulate("get_agents");
  const onChainAgents = agentsSim.ok ? Array.from(agentsSim.native || []).map(String) : [];
  check("get_agents succeeds", agentsSim.ok, agentsSim.ok ? "" : agentsSim.error);
  check("registered agent count matches snapshot", onChainAgents.length === snapshot.agents.length, `on-chain ${onChainAgents.length}, snapshot ${snapshot.agents.length}`);
  for (const agent of snapshot.agents) {
    check(`agent ${agent.id} is registered on-chain`, onChainAgents.includes(agent.address), agent.address);
    const policySim = await simulate("get_policy", [og.scv.address(agent.address)]);
    const policy = policySim.ok && policySim.native ? og.policyFromNative(policySim.native) : null;
    const expectedMerchants = (agent.policy.allowed_merchants || [])
      .map((m) => evidence.accounts?.[m.replace(/-/g, "_")] || m)
      .sort();
    const onChainMerchants = policy ? [...policy.allowed_merchants].map(String).sort() : [];
    const merchantsMatch =
      Boolean(policy) &&
      onChainMerchants.length === expectedMerchants.length &&
      onChainMerchants.every((addr, idx) => addr === expectedMerchants[idx]);
    check(
      `agent ${agent.id} policy matches snapshot (limits, active, expiry, merchants)`,
      Boolean(policy) &&
        policy.active === agent.policy.active &&
        policy.per_tx_limit === agent.policy.per_tx_limit &&
        policy.daily_limit === agent.policy.daily_limit &&
        Number(policy.expires_at) === Number(agent.policy.expires_at) &&
        merchantsMatch,
      policy ? `per-tx ${og.formatUnits(policy.per_tx_limit)} XLM, daily ${og.formatUnits(policy.daily_limit)} XLM, ${policy.allowed_merchants.length} merchant(s)` : "no policy",
    );
    const dailySim = await simulate("get_daily_spend", [og.scv.address(agent.address)]);
    if (dailySim.ok && dailySim.native) {
      const day = Number(dailySim.native.day);
      const sameDay = day === Number(snapshot.day);
      const ok = sameDay
        ? String(dailySim.native.spent) === String(agent.spent_today)
        : day > Number(snapshot.day) && String(dailySim.native.spent) === "0";
      check(
        `agent ${agent.id} daily spend matches snapshot`,
        ok,
        sameDay
          ? `on-chain ${og.formatUnits(dailySim.native.spent)} XLM`
          : `rolled over to UTC day ${day} (0 XLM; snapshot day ${snapshot.day} was ${og.formatUnits(agent.spent_today)} XLM)`,
      );
    } else {
      check(`agent ${agent.id} daily spend matches snapshot`, false, dailySim.error || "no response");
    }
  }

  // 5. Transactions on-chain
  let txFound = 0;
  let spendMatched = 0;
  let spendTotal = 0;
  let history = args.horizon ? horizonBatch() : null;
  for (const tx of evidence.transactions || []) {
    const res = history ? null : await og.retryRpc(() => rpc.getTransaction(tx.hash), { label: tx.hash.slice(0, 8) });
    if (!history && res?.status === "NOT_FOUND" && tx.ledger < res.oldestLedger) {
      console.log("Reading Stellar Testnet Horizon history (RPC retention).");
      history = horizonBatch();
    }
    if (history) {
      if (!verifyEnvelope(evidence, tx, history[tx.hash])) throw new Error("Horizon invocation mismatch at " + tx.seq);
      txFound += 1;
      txCounter += 1;
      if (tx.kind === "spend") { spendTotal += 1; spendMatched += 1; }
      continue;
    }
    const ok = res?.status === "SUCCESS" && res.ledger === tx.ledger &&
      verifyEnvelope(evidence, tx, res.envelopeXdr.toXDR("base64"));
    if (!ok) console.error(`Transaction ${tx.seq}: expected SUCCESS at ledger ${tx.ledger}, got ${res?.status} at ${res?.ledger}`);
    if (ok) txFound += 1;
    if (tx.kind === "spend") {
      spendTotal += 1;
      if (ok && res.returnValue !== undefined) {
        const receipt = og.spendReceiptFromNative(StellarSdk.scValToNative(res.returnValue));
        const matched =
          receipt.approved === tx.approved &&
          receipt.reason === String(tx.reason) &&
          receipt.spent_today === String(tx.spent_today) &&
          receipt.daily_remaining === String(tx.daily_remaining) &&
          Number(receipt.day) === Number(tx.day);
        if (matched) spendMatched += 1;
      }
    }
    txCounter += 1;
  }
  check(
    "every recorded transaction is SUCCESS at the recorded ledger",
    txFound === (evidence.transactions || []).length && txCounter > 0,
    `${txFound}/${txCounter} transactions`,
  );
  check("every recorded spend receipt matches its on-chain return value", spendMatched === spendTotal && spendTotal > 0, `${spendMatched}/${spendTotal} spend receipts`);

  // 6. Parity vectors through the deployed WASM
  if (args.parity) {
    const labelToAddress = {
      owner: evidence.accounts?.owner,
      agent: evidence.accounts?.agent_research,
      merchant_a: evidence.accounts?.merchant_data_api,
      merchant_b: evidence.accounts?.merchant_compute,
      unknown: evidence.accounts?.merchant_unlisted,
    };
    const parity = await og.runParityOnChain({ rpc, sourcePublicKey, contractId, labelToAddress });
    check(
      "shared parity vectors pass through the deployed contract",
      parity.total === 26 && parity.passed === parity.total && parity.failed.length === 0 &&
        new Set(parity.results.map(r => r.id)).size === 26,
      `${parity.passed}/${parity.total} vectors`,
    );
    if (parity.failed.length) console.log(JSON.stringify(parity.failed, null, 2));
  }

  const failed = checks.filter((c) => !c.ok);
  const verdict = failed.length ? "FAILED" : args.parity ? "VERIFIED" : "PARTIAL (parity skipped)";
  console.log(`\nResult: ${checks.length - failed.length}/${checks.length} checks passed — ${verdict}`);
  process.exit(failed.length === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("\nVERIFY FAILED:", err?.message ?? err);
  process.exit(1);
});
