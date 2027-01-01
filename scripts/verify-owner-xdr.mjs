#!/usr/bin/env node
/**
 * Read back the two recorded owner actions on Stellar Testnet by default.
 * With --deploy-testnet, rehearse the console HTTP flow using an ephemeral
 * Node.js signer. This does not exercise a browser wallet or physical device.
 *   1. generates an ephemeral owner keypair IN MEMORY ONLY (never written, logged
 *      or persisted; discarded when the process exits),
 *   2. deploys a fresh OrbitGuardPolicy vault with it (Friendbot testnet XLM only),
 *   3. starts the console backend locally and calls POST /api/owner/prepare for
 *      set_paused(true) and set_paused(false),
 *   4. checks the returned transaction XDR is unsigned, signs it with the owner
 *      Ed25519 key, and submits it through POST /api/owner/submit,
 *   5. reads the contract back over Soroban RPC and asserts the paused flag changed
 *      (false -> true -> false) with both transactions SUCCESS.
 *
 */
import fs from "node:fs";
import path from "node:path";
import net from "node:net";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as StellarSdk from "@stellar/stellar-sdk";
import * as og from "./lib/orbitguard.mjs";

const { BASE_FEE, Keypair, Operation, TransactionBuilder } = StellarSdk;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_WASM = path.join(ROOT, "target/wasm32v1-none/release/orbitguard_policy.wasm");
const DEFAULT_EVIDENCE = path.join(ROOT, "deploy/owner-xdr-rehearsal.json");
const OWNER_BUFFER_STROOPS = 500n * og.ONE_XLM;
const HEALTH_TIMEOUT_MS = 30_000;
const HTTP_TIMEOUT_MS = 120_000;
const SECRET_PATTERN = /(?<![A-Za-z0-9])S[A-Z2-7]{55}(?![A-Za-z0-9])/;

const timestamp = () => new Date().toISOString();
const log = (...parts) => console.log(`[${new Date().toISOString().slice(11, 19)}]`, ...parts);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") out.help = true;
    else if (arg === "--deploy-testnet" && !out.deploy) out.deploy = true;
    else if (arg === "--wasm" || arg === "--evidence") {
      const value = argv[++i];
      if (!value?.trim() || value.startsWith("-") || out[arg.slice(2)]) {
        throw new Error(`Expected one path for ${arg}`);
      }
      out[arg.slice(2)] = value;
    }
    else throw new Error(`unknown argument: ${arg}`);
  }
  return out;
}

function checkPauseCall(tx, owner, contractId, paused) {
  const op = tx.operations[0];
  const call = op?.func?.invokeContract;
  if (tx.source !== owner || tx.operations.length !== 1 || (op.source && op.source !== owner) ||
      op.type !== "invokeHostFunction" || !call ||
      StellarSdk.Address.fromScAddress(call.contractAddress).toString() !== contractId ||
      call.functionName.toString() !== "set_paused" || call.args.length !== 1 ||
      call.args[0].type !== "scvBool" || call.args[0].b !== paused) {
    throw new Error(`Expected one owner set_paused(${paused}) call on the recorded vault`);
  }
}

async function readTestnet(path) {
  const response = await fetch("https://horizon-testnet.stellar.org" + path, {
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw new Error("Horizon request failed with HTTP " + response.status);
  return response.json();
}

async function verifyRecorded(file) {
  const doc = JSON.parse(fs.readFileSync(file, "utf8"));
  if (doc.schema !== "orbitguard.owner-xdr-rehearsal.v1" || doc.network !== "testnet" ||
      doc.network_passphrase !== og.TESTNET.networkPassphrase || doc.status !== "VERIFIED" ||
      doc.verification?.ok !== true || !Array.isArray(doc.actions) || doc.actions.length !== 2) {
    throw new Error("Expected two verified Testnet owner rehearsal actions");
  }
  if ((await readTestnet("/")).network_passphrase !== og.TESTNET.networkPassphrase) {
    throw new Error("Expected Stellar Testnet");
  }
  let previousSequence;
  for (const [i, action] of doc.actions.entries()) {
    const target = i === 0;
    if (action.seq !== i + 1 || action.signer !== doc.owner || action.action !== "set_paused" ||
        action.method !== "set_paused" || action.network !== "stellar:testnet" ||
        action.params?.paused !== target || action.paused_after !== target || action.paused_before !== !target ||
        action.unsigned_xdr_signatures !== 0 || action.status !== "SUCCESS" ||
        !/^[0-9a-f]{64}$/.test(action.tx_hash) || !Number.isSafeInteger(action.ledger) ||
        (i && action.ledger < doc.actions[0].ledger)) {
      throw new Error(`Inconsistent owner rehearsal action ${i + 1}`);
    }
    const result = await readTestnet("/transactions/" + action.tx_hash);
    if (result.hash !== action.tx_hash || result.successful !== true ||
        result.ledger !== action.ledger || !result.envelope_xdr) {
      throw new Error(`Transaction status, ledger or envelope mismatch for action ${i + 1}`);
    }
    const tx = TransactionBuilder.fromXDR(result.envelope_xdr, og.TESTNET.networkPassphrase);
    checkPauseCall(tx, doc.owner, doc.contract_id, target);
    if (Buffer.from(tx.hash()).toString("hex") !== action.tx_hash || tx.signatures.length !== 1 ||
        (i && BigInt(tx.sequence) <= previousSequence)) {
      throw new Error(`Unexpected transaction hash, signature count or sequence for action ${i + 1}`);
    }
    previousSequence = BigInt(tx.sequence);
    // The rehearsal digests the base64 text of the unsigned envelope.
    tx.signatures.length = 0;
    if (og.sha256Hex(Buffer.from(tx.toXDR())) !== action.unsigned_xdr_sha256) {
      throw new Error(`Unsigned XDR digest mismatch for action ${i + 1}`);
    }
    log(`Matched set_paused(${target}) at ledger ${action.ledger}`);
  }
  console.log("2/2 recorded Testnet calls matched.");
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function startConsole(port) {
  const child = spawn(
    process.platform === "win32" ? "python" : "python3",
    ["-m", "uvicorn", "console.app:app", "--host", "127.0.0.1", "--port", String(port)],
    { cwd: ROOT, windowsHide: true, env: { ...process.env, PYTHONUNBUFFERED: "1", ORBITGUARD_DB_PATH: ":memory:", ORBITGUARD_RPC_URL: og.TESTNET.rpcUrl }, stdio: ["ignore", "pipe", "pipe"] },
  );
  let logs = "";
  child.once("error", (err) => { logs += err.message; });
  child.stdout.on("data", (chunk) => {
    logs += chunk.toString();
  });
  child.stderr.on("data", (chunk) => {
    logs += chunk.toString();
  });
  return { child, logs: () => logs };
}

async function stopConsole(proc) {
  if (!proc?.child.pid || proc.child.exitCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (proc.child.exitCode === null) proc.child.kill("SIGKILL");
      resolve();
    }, 3000);
    proc.child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    proc.child.kill("SIGTERM");
  });
}

async function waitForHealth(baseUrl, proc) {
  const deadline = Date.now() + HEALTH_TIMEOUT_MS;
  let lastError;
  while (Date.now() < deadline) {
    if (!proc.child.pid || proc.child.exitCode !== null) {
      throw new Error(`console backend exited early (code ${proc.child.exitCode}): ${proc.logs().slice(-600)}`);
    }
    try {
      const res = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(3000) });
      if (res.ok) return await res.json();
      lastError = new Error(`health HTTP ${res.status}`);
    } catch (err) {
      lastError = err;
    }
    await sleep(500);
  }
  throw new Error(`console backend did not become healthy: ${lastError?.message ?? lastError}`);
}

async function postJson(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });
  let json = null;
  const text = await res.text();
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text.slice(0, 500) };
  }
  return { status: res.status, body: json };
}

async function simulateFeeStroops(rpc, sourcePublicKey, operation) {
  const account = await rpc.getAccount(sourcePublicKey);
  const tx = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: og.TESTNET.networkPassphrase })
    .addOperation(operation)
    .setTimeout(60)
    .build();
  const sim = await rpc.simulateTransaction(tx);
  if (StellarSdk.rpc.Api.isSimulationError(sim)) {
    throw new Error(`fee estimate simulation failed: ${sim.error}`);
  }
  return BigInt(sim.minResourceFee);
}

async function readPaused(rpc, contractId, sourcePublicKey) {
  const sim = await og.simulateCall({
    rpc,
    sourcePublicKey,
    contractId,
    method: "get_config",
    args: [],
  });
  if (!sim.ok) throw new Error(`get_config simulation failed: ${sim.error}`);
  if (typeof sim.native?.paused !== "boolean") throw new Error("Missing paused flag in get_config");
  return {
    paused: sim.native.paused,
    owner: String(sim.native.owner),
    token: String(sim.native.token),
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(`Read recorded Testnet actions without signing or writing:
  node scripts/verify-owner-xdr.mjs [--evidence <input>]

Deploy a new Testnet vault, sign with a temporary key and submit pause/resume:
  node scripts/verify-owner-xdr.mjs --deploy-testnet [--wasm <path>] [--evidence <new file>]
Default output is a fresh directory under output/. Existing files are never replaced.`);
    return;
  }
  if (!args.deploy) {
    if (args.wasm) throw new Error("--wasm requires --deploy-testnet");
    return verifyRecorded(args.evidence ?? DEFAULT_EVIDENCE);
  }
  const wasmPath = args.wasm ? path.resolve(args.wasm) : DEFAULT_WASM;
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`WASM not found at ${wasmPath}. Build it first: stellar contract build`);
  }
  const evidencePath = args.evidence ? path.resolve(args.evidence)
    : path.join(og.proofRunDirectory(ROOT, ["--deploy-testnet"]), path.basename(DEFAULT_EVIDENCE));
  if (fs.existsSync(evidencePath)) throw new Error("Choose a new evidence file. Existing files are never replaced.");
  const wasm = fs.readFileSync(wasmPath);
  const wasmHashHex = og.sha256Hex(wasm);
  log(`WASM: ${path.relative(ROOT, wasmPath)} (${wasm.length} bytes, sha256 ${wasmHashHex.slice(0, 16)}…)`);

  const rpc = og.createRpcServer();
  const latest = await rpc.getLatestLedger();
  log(`connected to Stellar testnet RPC (latest ledger ${latest.sequence}, protocol ${latest.protocolVersion})`);

  // Ephemeral keys live in memory only and are never logged or written.
  const owner = Keypair.random();
  const nonOwner = Keypair.random();
  const ownerPub = owner.publicKey();
  log(`ephemeral owner key generated in memory: ${ownerPub}`);

  // 1. Fund the owner from Friendbot (testnet XLM only — no real funds).
  await og.fundWithFriendbot(ownerPub);
  await og.waitForAccount(rpc, ownerPub);
  log("owner funded from Friendbot");

  // 2. Estimate the resource fees and collect enough testnet XLM for deployment.
  const salt = crypto.randomBytes(32);
  const constructorArgs = [og.scv.address(ownerPub), og.scv.address(og.NATIVE_SAC_TESTNET)];
  const uploadFee = await simulateFeeStroops(rpc, ownerPub, Operation.uploadContractWasm({ wasm }));
  const createFee = await simulateFeeStroops(
    rpc,
    ownerPub,
    Operation.createCustomContract({
      address: StellarSdk.Address.fromString(ownerPub),
      wasmHash: Uint8Array.from(Buffer.from(wasmHashHex, "hex")),
      salt,
      constructorArgs,
    }),
  );
  log(`estimated testnet resource fees: upload ${og.formatUnits(uploadFee)} XLM, create ${og.formatUnits(createFee)} XLM`);
  const requiredOwnerBalance = uploadFee + createFee + OWNER_BUFFER_STROOPS;
  const balanceBefore = await og.xlmBalanceOf(ownerPub);
  if (balanceBefore < requiredOwnerBalance) {
    log(`owner holds ${og.formatUnits(balanceBefore)} XLM, needs ~${og.formatUnits(requiredOwnerBalance)} XLM — collecting from testnet faucet accounts…`);
    const collected = await og.collectTestnetXlm({ rpc, recipient: ownerPub, targetBalanceStroops: requiredOwnerBalance, log });
    log(`owner balance after top-up: ${og.formatUnits(collected.balance)} XLM (${collected.faucetAccounts.length} faucet account(s), keys discarded)`);
  } else {
    log(`owner holds ${og.formatUnits(balanceBefore)} XLM (enough for ~${og.formatUnits(requiredOwnerBalance)} XLM needed)`);
  }

  // 3. Upload the WASM and deploy OrbitGuardPolicy(owner, native XLM SAC).
  log("uploading WASM and deploying OrbitGuardPolicy…");
  const deploy = await og.deployContract({ rpc, ownerKeypair: owner, wasm, constructorArgs, salt });
  const contractId = deploy.contractId;
  log(`contract id: ${contractId}`);
  log(`explorer:    ${og.TESTNET.explorerBase}/contract/${contractId}`);

  const initial = await readPaused(rpc, contractId, ownerPub);
  if (initial.paused !== false) throw new Error("fresh vault is unexpectedly paused");
  if (initial.owner !== ownerPub) throw new Error("fresh vault owner mismatch");
  log("initial on-chain state: paused=false, owner matches ephemeral key");

  // 4. Start the console backend on a free local port and exercise the real HTTP API.
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const proc = startConsole(port);
  const actions = [];
  let nonOwnerResult;
  const checks = [];
  try {
    const health = await waitForHealth(baseUrl, proc);
    log(`console backend healthy on ${baseUrl} (mode=${health.mode})`);
    checks.push({ name: "console backend /api/health ok", ok: health.status === "ok", detail: `mode=${health.mode}` });

    // 4a. A non-owner address must be refused before any transaction is built.
    const refused = await postJson(`${baseUrl}/api/owner/prepare`, {
      contract_id: contractId,
      owner: nonOwner.publicKey(),
      action: "set_paused",
      params: { paused: true },
    });
    const refusedCode = refused.body?.detail?.code ?? null;
    const nonOwnerOk = refused.status === 403 && refusedCode === "not_vault_owner";
    checks.push({
      name: "non-owner prepare rejected with 403 not_vault_owner",
      ok: nonOwnerOk,
      detail: `HTTP ${refused.status} ${refusedCode ?? ""}`.trim(),
    });
    nonOwnerResult = { address: nonOwner.publicKey(), http_status: refused.status, code: refusedCode };
    log(`non-owner prepare: HTTP ${refused.status} ${refusedCode ?? ""} (expected 403 not_vault_owner)`);

    // 4b. set_paused(true) then set_paused(false): prepare -> sign -> submit -> read back.
    for (const [index, targetPaused] of [true, false].entries()) {
      const before = await readPaused(rpc, contractId, ownerPub);
      log(`action ${index + 1}/2 set_paused(${targetPaused}): preparing unsigned XDR…`);
      const prepared = await postJson(`${baseUrl}/api/owner/prepare`, {
        contract_id: contractId,
        owner: ownerPub,
        action: "set_paused",
        params: { paused: targetPaused },
      });
      if (prepared.status !== 200 || !prepared.body?.xdr) {
        throw new Error(`/api/owner/prepare failed: HTTP ${prepared.status} ${JSON.stringify(prepared.body).slice(0, 400)}`);
      }
      const prep = prepared.body;
      if (prep.method !== "set_paused" || prep.summary?.paused !== targetPaused) {
        throw new Error(`unexpected prepare payload: method=${prep.method} summary=${JSON.stringify(prep.summary)}`);
      }

      // The console must return an unsigned transaction: the browser wallet signs it.
      const unsignedTx = TransactionBuilder.fromXDR(prep.xdr, og.TESTNET.networkPassphrase);
      if ((unsignedTx.signatures ?? []).length !== 0) {
        throw new Error("prepared transaction already carries a signature");
      }
      checkPauseCall(unsignedTx, ownerPub, contractId, targetPaused);
      const unsignedXdrSha256 = og.sha256Hex(Buffer.from(prep.xdr));

      // Ed25519 sign with the ephemeral owner key (what Freighter does in the browser).
      unsignedTx.sign(owner);
      const signedXdr = unsignedTx.toXDR();

      log("submitting signed XDR through /api/owner/submit…");
      const submitted = await postJson(`${baseUrl}/api/owner/submit`, { signed_xdr: signedXdr });
      if (submitted.status !== 200 || !submitted.body?.ok || submitted.body?.status !== "SUCCESS") {
        throw new Error(`/api/owner/submit failed: HTTP ${submitted.status} ${JSON.stringify(submitted.body).slice(0, 500)}`);
      }
      const { hash, ledger, explorer_url: explorerUrl } = submitted.body;
      if (!/^[0-9a-f]{64}$/.test(String(hash ?? ""))) throw new Error(`invalid transaction hash: ${hash}`);

      // Independent RPC read: transaction SUCCESS and paused flag flipped.
      const txOnChain = await og.retryRpc(() => rpc.getTransaction(hash), { label: "getTransaction" });
      if (hash !== Buffer.from(unsignedTx.hash()).toString("hex") || txOnChain.ledger !== ledger) {
        throw new Error("Submitted transaction hash or ledger mismatch");
      }
      const txStatus = String(txOnChain?.status ?? "").toUpperCase();
      const after = await readPaused(rpc, contractId, ownerPub);
      const stateChanged = before.paused !== after.paused && after.paused === targetPaused;
      log(`  tx ${hash.slice(0, 12)}… ledger ${ledger} → paused ${before.paused} → ${after.paused}`);
      if (txStatus !== "SUCCESS") throw new Error(`on-chain transaction status is ${txStatus}, expected SUCCESS`);
      if (!stateChanged) throw new Error(`paused flag did not change: before=${before.paused} after=${after.paused} target=${targetPaused}`);

      actions.push({
        seq: index + 1,
        action: "set_paused",
        params: { paused: targetPaused },
        method: prep.method,
        network: prep.network,
        unsigned_xdr_sha256: unsignedXdrSha256,
        unsigned_xdr_signatures: 0,
        signer: ownerPub,
        tx_hash: hash,
        ledger,
        status: "SUCCESS",
        explorer_url: explorerUrl ?? `${og.TESTNET.explorerBase}/tx/${hash}`,
        paused_before: before.paused,
        paused_after: after.paused,
      });
      checks.push({
        name: `set_paused(${targetPaused}) signed + submitted + on-chain state changed`,
        ok: txStatus === "SUCCESS" && stateChanged,
        detail: `tx ${hash} ledger ${ledger}: paused ${before.paused} -> ${after.paused}`,
      });
    }
  } finally {
    await stopConsole(proc);
  }

  // 5. Assemble evidence (public data only) and prove it contains no secrets.
  const evidence = {
    schema: "orbitguard.owner-xdr-rehearsal.v1",
    kind: "owner-xdr-rehearsal",
    status: "VERIFIED",
    network: "testnet",
    network_passphrase: og.TESTNET.networkPassphrase,
    rpc_url: og.TESTNET.rpcUrl,
    explorer_base: og.TESTNET.explorerBase,
    generated_at: timestamp(),
    notes:
      "REHEARSAL ONLY — a fresh OrbitGuardPolicy vault deployed with an ephemeral owner key generated in process memory and discarded at exit. Proves the console /api/owner/prepare -> Ed25519 sign -> /api/owner/submit round trip for set_paused(true) then set_paused(false). Not the submission deployment.",
    contract_id: contractId,
    owner: ownerPub,
    wasm: {
      file: path.basename(wasmPath),
      hash: wasmHashHex,
      size: wasm.length,
    },
    deployment: {
      upload: {
        hash: deploy.uploadHash,
        ledger: deploy.uploadLedger,
        explorer: `${og.TESTNET.explorerBase}/tx/${deploy.uploadHash}`,
      },
      create: {
        hash: deploy.createHash,
        ledger: deploy.createLedger,
        explorer: `${og.TESTNET.explorerBase}/tx/${deploy.createHash}`,
      },
    },
    console_api: {
      prepare: "/api/owner/prepare",
      submit: "/api/owner/submit",
    },
    non_owner_check: nonOwnerResult,
    actions,
    checks,
    verification: {
      ok: checks.length > 0 && checks.every((c) => c.ok) && actions.length === 2,
      verified_at: timestamp(),
      method:
        "self-check by scripts/verify-owner-xdr.mjs: console HTTP responses + Soroban RPC getTransaction status + get_config paused flag before/after each action",
    },
  };
  const secretHits = og.findSecretLikePaths(evidence);
  if (secretHits.length) throw new Error(`refusing to write evidence: secret-like values at ${secretHits.join(", ")}`);
  const text = JSON.stringify(evidence, null, 2) + "\n";
  if (SECRET_PATTERN.test(text)) throw new Error("refusing to write evidence: Stellar secret-seed shape found");
  if (!evidence.verification.ok) throw new Error("self-verification failed; evidence not written");

  fs.mkdirSync(path.dirname(evidencePath), { recursive: true });
  fs.writeFileSync(evidencePath, text, { flag: "wx" });
  log(`wrote evidence: ${path.relative(ROOT, evidencePath)}`);

  console.log("\n=== SoroFence owner-XDR rehearsal summary ===");
  console.log(`contract id:   ${contractId}`);
  console.log(`owner:         ${ownerPub}`);
  console.log(`actions:       ${actions.length}/2 signed + submitted (set_paused true -> false)`);
  console.log(`tx hashes:     ${actions.map((a) => a.tx_hash.slice(0, 16) + "…").join(", ")}`);
  console.log(`checks:        ${checks.filter((c) => c.ok).length}/${checks.length} passed`);
  console.log(`evidence:      ${path.relative(ROOT, evidencePath)}`);
  console.log("ephemeral owner key was in memory only and is discarded at process exit");
}

main().catch((err) => {
  console.error("\nOWNER-XDR VERIFICATION FAILED:", err?.message ?? err);
  process.exitCode = 1;
});
