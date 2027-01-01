#!/usr/bin/env node
/**
 * SoroFence x402 live session.
 *
 * Deploys a fresh OrbitGuardPolicy vault on Stellar testnet with ephemeral
 * in-memory keys (Friendbot testnet XLM only, keys discarded at exit), starts
 * the console, and runs the x402 merchant flow end to end against real chain
 * state:
 *
 *   GET /x402/<resource> -> 402 Payment Required (nonce, requirement)
 *   preview_spend simulation on the deployed contract
 *   signed spend(agent, merchant, amount) submitted by the agent key
 *   GET /x402/<resource> with PAYMENT-SIGNATURE -> merchant verifies the
 *   transaction and SpendApproved / SpendDenied event through Soroban RPC
 *   -> 200 OK + receipt, or 403 policy_denied
 *   replay attempts -> 402 nonce_already_used / tx_already_redeemed
 *
 * Writes output/testnet-<run>/x402-session-evidence.json (public keys, hashes and responses
 * only; no secret is ever written to disk or logged).
 *
 * Usage: node scripts/x402-live-session.mjs --deploy-testnet [--url http://127.0.0.1:8799] [--no-server]
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import * as StellarSdk from "@stellar/stellar-sdk";
import * as og from "./lib/orbitguard.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WASM_PATH = path.join(ROOT, "target/wasm32v1-none/release/orbitguard_policy.wasm");
const XLM = og.ONE_XLM;

const ROLE_IDS = [
  "owner",
  "agent_research",
  "agent_outreach",
  "agent_unknown",
  "merchant_data_api",
  "merchant_compute",
  "merchant_email_api",
  "merchant_unlisted",
];

const AGENTS = {
  "agent-research": {
    role: "agent_research",
    label: "Research Agent",
    label_ko: "리서치 에이전트",
    per_tx_limit: 5n * XLM,
    daily_limit: 10n * XLM,
    merchant_roles: ["merchant_data_api", "merchant_compute"],
  },
  "agent-outreach": {
    role: "agent_outreach",
    label: "Outreach Agent",
    label_ko: "아웃리치 에이전트",
    per_tx_limit: 2n * XLM,
    daily_limit: 4n * XLM,
    merchant_roles: ["merchant_email_api"],
  },
  "agent-unknown": {
    role: "agent_unknown",
    label: "Unregistered wallet",
    label_ko: "미등록 지갑",
    registered: false,
  },
};

const MERCHANTS = {
  "merchant-data-api": { role: "merchant_data_api", label: "Data API (x402 endpoint)", label_ko: "데이터 API (x402 엔드포인트)" },
  "merchant-compute": { role: "merchant_compute", label: "GPU Compute (x402 endpoint)", label_ko: "GPU 컴퓨트 (x402 엔드포인트)" },
  "merchant-email-api": { role: "merchant_email_api", label: "Email API (x402 endpoint)", label_ko: "이메일 API (x402 엔드포인트)" },
  "merchant-unlisted": { role: "merchant_unlisted", label: "Unlisted merchant", label_ko: "미등록 가맹점" },
};

// Order matters: research agent daily budget is filled exactly by items 1-4.
const SCENARIOS = [
  { id: "market-intel", resource: "market-intel", path: "/x402/market-intel", agent: "agent-research", merchant: "merchant-data-api", xlm: "1.5", approved: true, reason: "None", replay: true },
  { id: "threat-feed", resource: "threat-feed", path: "/x402/threat-feed", agent: "agent-research", merchant: "merchant-compute", xlm: "3", approved: true, reason: "None" },
  { id: "pulse-query", resource: "pulse-query", path: "/x402/pulse-query", agent: "agent-research", merchant: "merchant-data-api", xlm: "0.5", approved: true, reason: "None" },
  { id: "bulk-archive", resource: "bulk-archive", path: "/x402/bulk-archive", agent: "agent-research", merchant: "merchant-data-api", xlm: "5", approved: true, reason: "None" },
  { id: "partner-feed", resource: "partner-feed", path: "/x402/partner-feed", agent: "agent-research", merchant: "merchant-unlisted", xlm: "1", approved: false, reason: "MerchantNotAllowed" },
  { id: "premium-dataset", resource: "premium-dataset", path: "/x402/premium-dataset", agent: "agent-research", merchant: "merchant-compute", xlm: "6", approved: false, reason: "AmountExceedsPerTx" },
  { id: "outreach-draft", resource: "outreach-draft", path: "/x402/outreach-draft", agent: "agent-outreach", merchant: "merchant-email-api", xlm: "1.5", approved: true, reason: "None" },
  { id: "outreach-send", resource: "outreach-send", path: "/x402/outreach-send", agent: "agent-outreach", merchant: "merchant-email-api", xlm: "1", approved: false, reason: "AgentRevoked", after: "revoke-outreach" },
  { id: "daily-overflow", resource: "daily-overflow", path: "/x402/daily-overflow", agent: "agent-research", merchant: "merchant-data-api", xlm: "1", approved: false, reason: "AmountExceedsDailyLimit" },
  { id: "pause-probe", resource: "pause-probe", path: "/x402/pause-probe", agent: "agent-research", merchant: "merchant-data-api", xlm: "1", approved: false, reason: "VaultPaused", after: "pause" },
  { id: "wallet-probe", resource: "wallet-probe", path: "/x402/wallet-probe", agent: "agent-unknown", merchant: "merchant-data-api", xlm: "0.1", approved: false, reason: "AgentNotRegistered", after: "unpause" },
];

function parseArgs(argv) {
  const out = { url: "http://127.0.0.1:8799", server: true };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--url") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) throw new Error("Expected a server URL");
      out.url = value;
    } else if (argv[i] === "--no-server") out.server = false;
    else if (argv[i] === "--deploy-testnet" && !out.deploy) out.deploy = true;
    else if (argv[i] === "--help" || argv[i] === "-h") out.help = true;
    else throw new Error(`Unknown option: ${argv[i]}`);
  }
  return out;
}
let baseUrl;
const timestamp = () => new Date().toISOString();
const log = (...parts) => console.log(`[${new Date().toISOString().slice(11, 19)}]`, ...parts);
const b64json = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64");

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitForServer(contractId, child, timeoutMs = 45000) {
  const started = Date.now();
  let lastError = "";
  while (Date.now() - started < timeoutMs) {
    if (child && (!child.pid || child.exitCode !== null || child.signalCode)) {
      throw new Error("Session console stopped before it was ready");
    }
    try {
      const res = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(3000) });
      if (res.ok) {
        const health = await res.json();
        if (health?.x402?.contract_id === contractId) {
          return health;
        }
        lastError = `server is up but configured for ${JSON.stringify(health?.x402)}`;
      }
    } catch (err) {
      lastError = String(err?.message ?? err);
    }
    await sleep(700);
  }
  throw new Error(`console did not pick up the session contract in time: ${lastError}`);
}

async function httpGet(resourcePath, headers = {}) {
  const res = await fetch(`${baseUrl}${resourcePath}`, { headers, signal: AbortSignal.timeout(120000) });
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = { raw: text.slice(0, 500) };
  }
  return { status: res.status, headers: res.headers, body };
}

function decodeHeaderBase64(headerValue) {
  if (!headerValue) return null;
  try {
    return JSON.parse(Buffer.from(headerValue, "base64").toString("utf8"));
  } catch {
    return null;
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(`Usage: npm run x402:session -- --deploy-testnet [--url http://127.0.0.1:8799] [--no-server]
Deploys a new Testnet vault with temporary keys and submits transactions.
Saves a new report under output/testnet-<run>/. For a read-only check use python -m console.spend_events --x402.`);
    return;
  }
  if (!args.deploy) throw new Error("New transactions require --deploy-testnet. See --help for a read-only alternative.");
  const url = new URL(args.url);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash ||
      (args.server && (url.hostname !== "127.0.0.1" || url.protocol !== "http:" || url.pathname !== "/"))) {
    throw new Error("Use http://127.0.0.1:<port> for the local server or --no-server with an external URL");
  }
  baseUrl = url.href.replace(/\/$/, "");
  if (!fs.existsSync(WASM_PATH)) throw new Error(`WASM not found at ${WASM_PATH}`);
  const wasm = fs.readFileSync(WASM_PATH);
  const wasmHashHex = og.sha256Hex(wasm);
  const runDir = og.proofRunDirectory(ROOT, ["--deploy-testnet"]);
  const OUT_PATH = path.join(runDir, "x402-session-evidence.json");
  const configPath = path.join(runDir, "merchant-config.json");
  log(`Session configuration: ${path.relative(ROOT, configPath)}`);

  const rpc = og.createRpcServer();
  const latest = await rpc.getLatestLedger();
  log(`connected to Stellar testnet RPC (latest ledger ${latest.sequence}, protocol ${latest.protocolVersion})`);

  // Ephemeral keys stay in process memory; nothing secret is written anywhere.
  const keys = Object.fromEntries(ROLE_IDS.map((role) => [role, StellarSdk.Keypair.random()]));
  const pub = (role) => keys[role].publicKey();

  log("funding 8 ephemeral testnet accounts from Friendbot…");
  for (const role of ROLE_IDS) {
    const res = await og.fundWithFriendbot(pub(role));
    log(`  ${role.padEnd(18)} ${pub(role)} ${res.already ? "(already funded)" : "funded"}`);
  }
  for (const role of ROLE_IDS) await og.waitForAccount(rpc, pub(role));

  const transactions = [];
  const addTx = (tx, fields) => {
    const record = {
      seq: transactions.length + 1,
      hash: tx.hash,
      ledger: tx.ledger ?? null,
      status: "SUCCESS",
      explorer: `${og.TESTNET.explorerBase}/tx/${tx.hash}`,
      ...fields,
    };
    transactions.push(record);
    log(`  tx #${record.seq} ${String(record.kind).padEnd(7)} ${String(record.label).slice(0, 90)} → ${tx.hash.slice(0, 12)}…`);
    return record;
  };

  // Estimate + top up owner testnet XLM if needed (storage rent is dynamic).
  const salt = crypto.randomBytes(32);
  const constructorArgs = [og.scv.address(pub("owner")), og.scv.address(og.NATIVE_SAC_TESTNET)];
  async function simulateFeeStroops(operation) {
    const account = await rpc.getAccount(pub("owner"));
    const tx = new StellarSdk.TransactionBuilder(account, { fee: StellarSdk.BASE_FEE, networkPassphrase: og.TESTNET.networkPassphrase })
      .addOperation(operation)
      .setTimeout(60)
      .build();
    const sim = await rpc.simulateTransaction(tx);
    if (StellarSdk.rpc.Api.isSimulationError(sim)) throw new Error(`fee estimate simulation failed: ${sim.error}`);
    return BigInt(sim.minResourceFee);
  }
  const uploadFee = await simulateFeeStroops(StellarSdk.Operation.uploadContractWasm({ wasm }));
  const createFee = await simulateFeeStroops(
    StellarSdk.Operation.createCustomContract({
      address: StellarSdk.Address.fromString(pub("owner")),
      wasmHash: Uint8Array.from(Buffer.from(wasmHashHex, "hex")),
      salt,
      constructorArgs,
    }),
  );
  log(`estimated testnet resource fees: upload ${og.formatUnits(uploadFee)} XLM, create ${og.formatUnits(createFee)} XLM`);
  const depositUnits = 20n * XLM;
  const required = uploadFee + createFee + depositUnits + 300n * XLM;
  const balanceBefore = await og.xlmBalanceOf(pub("owner"));
  if (balanceBefore < required) {
    log(`owner holds ${og.formatUnits(balanceBefore)} testnet XLM, needs ~${og.formatUnits(required)} — topping up from Friendbot faucet accounts…`);
    const collected = await og.collectTestnetXlm({ rpc, recipient: pub("owner"), targetBalanceStroops: required, log });
    log(`owner topped up to ${og.formatUnits(collected.balance)} testnet XLM (${collected.faucetAccounts.length} faucet account(s), keys discarded)`);
  }

  // Deploy.
  const deploy = await og.deployContract({ rpc, ownerKeypair: keys.owner, wasm, constructorArgs, salt });
  const contractId = deploy.contractId;
  addTx({ hash: deploy.uploadHash, ledger: deploy.uploadLedger }, { kind: "deploy", label: `upload WASM (sha256 ${wasmHashHex.slice(0, 16)}…)` });
  addTx(
    { hash: deploy.createHash, ledger: deploy.createLedger },
    { kind: "deploy", label: `create contract OrbitGuardPolicy(__constructor: owner, native XLM SAC ${og.NATIVE_SAC_TESTNET})` },
  );
  log(`  contract id: ${contractId}`);

  function makeClient(role) {
    const signer = StellarSdk.contract.basicNodeSigner(keys[role], og.TESTNET.networkPassphrase);
    return StellarSdk.contract.Client.from({
      contractId,
      rpcUrl: og.TESTNET.rpcUrl,
      networkPassphrase: og.TESTNET.networkPassphrase,
      publicKey: pub(role),
      signTransaction: signer.signTransaction,
      signAuthEntry: signer.signAuthEntry,
    });
  }
  const clients = {};
  for (const role of ROLE_IDS) clients[role] = await makeClient(role);
  const readClient = clients.owner;

  function unwrap(value, what) {
    if (value && typeof value.isOk === "function") {
      if (!value.isOk()) throw new Error(`${what}: contract returned Err(${JSON.stringify(value.unwrapErr())})`);
      return value.unwrap();
    }
    return value;
  }
  async function write(client, method, fnArgs, label, kind) {
    const assembled = await og.retryRpc(() => client[method](fnArgs), { label });
    const sent = await og.retryRpc(() => assembled.signAndSend(), { label });
    const result = unwrap(sent.result, `${method} ${label}`);
    const hash = sent.sendTransactionResponse?.hash ?? sent.getTransactionResponse?.txHash;
    const ledger = sent.getTransactionResponse?.ledger;
    addTx({ hash, ledger }, { kind, label });
    return { hash, ledger, result };
  }
  async function read(method, fnArgs) {
    const assembled = await og.retryRpc(() => readClient[method](fnArgs), { label: `read ${method}` });
    return unwrap(assembled.result, `read ${method}`);
  }

  // Deposit + register policies.
  await write(clients.owner, "deposit", { amount: depositUnits }, "deposit 20 XLM (owner → vault)", "owner");
  for (const agentId of ["agent-research", "agent-outreach"]) {
    const agent = AGENTS[agentId];
    const policy = {
      active: true,
      per_tx_limit: agent.per_tx_limit,
      daily_limit: agent.daily_limit,
      allowed_merchants: agent.merchant_roles.map((role) => pub(role)),
      expires_at: 0n,
    };
    await write(
      clients.owner,
      "register_agent",
      { agent: pub(agent.role), policy },
      `register_agent ${agentId} (per-tx ${og.formatUnits(policy.per_tx_limit)} XLM, daily ${og.formatUnits(policy.daily_limit)} XLM, merchants [${agent.merchant_roles.join(", ")}])`,
      "owner",
    );
  }

  // Local mirrors used to build the pre-state of each preflight simulation.
  const state = { paused: false, revoked: new Set() };
  function policySnapshot(agentId) {
    const agent = AGENTS[agentId];
    if (!agent.registered && agent.registered !== undefined) return null;
    if (!agent.per_tx_limit) return null;
    return {
      active: !state.revoked.has(agentId),
      per_tx_limit: agent.per_tx_limit,
      daily_limit: agent.daily_limit,
      allowed_merchants: agent.merchant_roles.map((role) => pub(role)),
      expires_at: 0n,
    };
  }
  // JSON-safe Policy struct for the recorded pre-state (BigInt -> decimal string).
  function policyForScVal(p) {
    if (p === null) return null;
    return {
      active: p.active,
      per_tx_limit: String(p.per_tx_limit),
      daily_limit: String(p.daily_limit),
      allowed_merchants: p.allowed_merchants,
      expires_at: Number(p.expires_at),
    };
  }

  // Provisional evidence lets the console start with this contract's accounts.
  const accounts = Object.fromEntries(ROLE_IDS.map((role) => [role, pub(role)]));
  const baseEvidence = () => ({
    schema: "orbitguard.testnet-evidence.v1",
    kind: "x402-session",
    status: "DEPLOYED",
    network: "testnet",
    network_passphrase: og.TESTNET.networkPassphrase,
    rpc_url: og.TESTNET.rpcUrl,
    explorer_base: og.TESTNET.explorerBase,
    contract_id: contractId,
    generated_at: timestamp(),
    notes:
      "x402 live session — a fresh OrbitGuardPolicy vault deployed with ephemeral in-memory testnet keys (Friendbot XLM only, keys discarded at process exit). Used by the x402 merchant demo and the console's live RPC views; not the owner's submission deployment.",
    wasm: { file: path.relative(ROOT, WASM_PATH), hash: wasmHashHex, size: wasm.length, built_with: "stellar contract build (stellar-cli 30.1.0, soroban-sdk 30.1.0)" },
    accounts,
    contract: { owner: pub("owner"), token: og.NATIVE_SAC_TESTNET, token_symbol: "XLM", token_decimals: 7 },
    transactions: [],
  });
  fs.writeFileSync(configPath, JSON.stringify({ ...baseEvidence(), partial: true }), { flag: "wx" });

  let serverProc = null;
  try {
    if (args.server) {
      log(`starting console on ${baseUrl}…`);
      const python = process.platform === "win32" ? "python" : "python3";
      serverProc = spawn(python, ["-m", "uvicorn", "console.app:create_session_app", "--factory",
        "--host", "127.0.0.1", "--port", url.port || "80"], {
        cwd: ROOT,
        env: { ...process.env, ORBITGUARD_SESSION_CONFIG: configPath, ORBITGUARD_DB_PATH: ":memory:" },
        windowsHide: true,
        stdio: "ignore",
      });
      serverProc.once("error", (err) => log(`Console startup failed: ${err.message}`));
    }
    await waitForServer(contractId, serverProc);
    log("console is serving the session contract");

    const scenarioRecords = [];

    async function submitSpend(scenario) {
      const agent = AGENTS[scenario.agent];
      const merchant = MERCHANTS[scenario.merchant];
      const amount = og.baseUnitsFromXlm(scenario.xlm);
      const vaultBefore = await read("vault_balance", {});
      const latestLedger = await rpc.getLatestLedger();
      const assembled = await og.retryRpc(() => clients[agent.role].spend({ agent: pub(agent.role), merchant: pub(merchant.role), amount }), {
        label: `spend ${scenario.id}`,
      });
      const sent = await og.retryRpc(() => assembled.signAndSend(), { label: `spend ${scenario.id}` });
      const receipt = og.spendReceiptFromNative(unwrap(sent.result, `spend ${scenario.id}`));
      const hash = sent.sendTransactionResponse?.hash ?? sent.getTransactionResponse?.txHash;
      const ledger = sent.getTransactionResponse?.ledger;
      const ok = receipt.approved === scenario.approved && receipt.reason === scenario.reason;
      if (!ok) {
        throw new Error(`spend expectation failed for ${scenario.id}: expected ${scenario.approved}/${scenario.reason}, got ${JSON.stringify(receipt)}`);
      }
      const spentBefore = receipt.approved ? BigInt(receipt.spent_today) - amount : BigInt(receipt.spent_today);
      const preState = {
        paused: state.paused,
        spent_day: Number(receipt.day),
        spent_today: String(spentBefore >= 0n ? spentBefore : 0n),
        vault_balance: String(vaultBefore),
        now: Number(latestLedger.closeTime),
        policy: policyForScVal(policySnapshot(scenario.agent)),
      };
      const label = `${agent.label} → ${merchant.label}: ${scenario.xlm} XLM (${receipt.approved ? "approved" : "denied " + receipt.reason})`;
      addTx(
        { hash, ledger },
        {
          kind: "spend",
          label,
          label_ko: `${agent.label_ko} → ${merchant.label_ko}: ${scenario.xlm} XLM (${receipt.approved ? "승인" : "거절 " + receipt.reason})`,
          scenario_id: scenario.id,
          agent_id: scenario.agent,
          agent_label: agent.label,
          agent_label_ko: agent.label_ko,
          merchant_id: scenario.merchant,
          merchant_label: merchant.label,
          merchant_label_ko: merchant.label_ko,
          amount: String(amount),
          amount_xlm: scenario.xlm,
          approved: receipt.approved,
          reason: receipt.reason,
          spent_today: String(receipt.spent_today),
          daily_remaining: String(receipt.daily_remaining),
          day: Number(receipt.day),
          expectation_ok: true,
          pre_state: preState,
          note: `x402 settlement for /x402/${scenario.resource}`,
          note_ko: `/x402/${scenario.resource} x402 정산`,
        },
      );
      return { hash, ledger, receipt, preState };
    }

    for (const scenario of SCENARIOS) {
      if (scenario.after === "revoke-outreach") {
        await write(clients.owner, "revoke_agent", { agent: pub("agent_outreach") }, "revoke_agent agent-outreach", "owner");
        state.revoked.add("agent-outreach");
      } else if (scenario.after === "pause") {
        await write(clients.owner, "set_paused", { paused: true }, "set_paused(true) — global kill switch", "owner");
        state.paused = true;
      } else if (scenario.after === "unpause") {
        await write(clients.owner, "set_paused", { paused: false }, "set_paused(false) — resume vault", "owner");
        state.paused = false;
      }

      const agent = AGENTS[scenario.agent];
      const merchant = MERCHANTS[scenario.merchant];
      const amount = og.baseUnitsFromXlm(scenario.xlm);
      log(`x402 ${scenario.id}: GET ${scenario.path} (no payment)`);
      const challenge = await httpGet(scenario.path);
      if (challenge.status !== 402) throw new Error(`${scenario.id}: expected 402 challenge, got ${challenge.status} ${JSON.stringify(challenge.body).slice(0, 200)}`);
      const paymentRequired = decodeHeaderBase64(challenge.headers.get("payment-required")) ?? challenge.body;
      const requirement = paymentRequired.accepts[0];
      const extra = requirement.extra;

      // preview_spend against the deployed contract (before the payment).
      const sim = await og.simulateCall({
        rpc,
        sourcePublicKey: pub("owner"),
        contractId,
        method: "preview_spend",
        args: [og.scv.address(pub(agent.role)), og.scv.address(pub(merchant.role)), og.scv.i128(amount)],
      });
      const preview = sim.ok ? og.spendReceiptFromNative(sim.native) : { approved: false, reason: `simulation_error: ${sim.error}` };
      if (preview.approved !== scenario.approved || preview.reason !== scenario.reason) {
        throw new Error(`${scenario.id}: preview_spend mismatch: expected ${scenario.approved}/${scenario.reason}, got ${JSON.stringify(preview)}`);
      }

      // Paid request after the on-chain settlement.
      const spend = await submitSpend(scenario);
      const payload = {
        x402Version: 2,
        resource: paymentRequired.resource,
        accepted: requirement,
        payload: { txHash: spend.hash, agent: pub(agent.role), nonce: extra.nonce, settlement: "orbitguard-policy-vault" },
      };
      const paid = await httpGet(scenario.path, { "PAYMENT-SIGNATURE": b64json(payload) });
      const expectedHttp = scenario.approved ? 200 : 403;
      if (paid.status !== expectedHttp) {
        throw new Error(`${scenario.id}: expected ${expectedHttp}, got ${paid.status} ${JSON.stringify(paid.body).slice(0, 300)}`);
      }
      if (scenario.approved && paid.body?.receipt?.transaction !== spend.hash) {
        throw new Error(`${scenario.id}: receipt transaction mismatch`);
      }
      if (!scenario.approved && paid.body?.reason !== scenario.reason) {
        throw new Error(`${scenario.id}: deny reason mismatch: ${JSON.stringify(paid.body?.reason)} vs ${scenario.reason}`);
      }
      const settlement = decodeHeaderBase64(paid.headers.get("payment-response"));
      const record = {
        id: scenario.id,
        resource_id: scenario.resource,
        path: scenario.path,
        agent_id: scenario.agent,
        merchant_id: scenario.merchant,
        amount: String(amount),
        amount_xlm: scenario.xlm,
        nonce: extra.nonce,
        expires_at: extra.expires_at,
        tx_hash: spend.hash,
        ledger: spend.ledger,
        explorer_url: `${og.TESTNET.explorerBase}/tx/${spend.hash}`,
        http_status: paid.status,
        code: paid.status === 200 ? "settled" : String(paid.body?.error ?? "error"),
        reason: paid.status === 200 ? null : paid.body?.reason ?? null,
        preflight: { method: "preview_spend", receipt: preview },
        checks: paid.body?.checks ?? [],
        receipt: paid.body?.receipt ?? null,
        settlement,
        replay: [],
      };

      if (scenario.replay) {
        const sameAgain = await httpGet(scenario.path, { "PAYMENT-SIGNATURE": b64json(payload) });
        record.replay.push({
          case: "same-proof-again",
          http_status: sameAgain.status,
          error: sameAgain.body?.error ?? null,
          detail: sameAgain.body?.detail ?? null,
          ok: sameAgain.status === 402 && sameAgain.body?.error === "nonce_already_used",
        });
        const freshChallenge = await httpGet(scenario.path);
        const freshPr = decodeHeaderBase64(freshChallenge.headers.get("payment-required")) ?? freshChallenge.body;
        const freshReq = freshPr.accepts[0];
        const replayPayload = {
          x402Version: 2,
          resource: freshPr.resource,
          accepted: freshReq,
          payload: { txHash: spend.hash, agent: pub(agent.role), nonce: freshReq.extra.nonce, settlement: "orbitguard-policy-vault" },
        };
        const sameTx = await httpGet(scenario.path, { "PAYMENT-SIGNATURE": b64json(replayPayload) });
        record.replay.push({
          case: "fresh-nonce-same-tx",
          http_status: sameTx.status,
          error: sameTx.body?.error ?? null,
          detail: sameTx.body?.detail ?? null,
          ok: sameTx.status === 402 && sameTx.body?.error === "tx_already_redeemed",
        });
        if (!record.replay.every((r) => r.ok)) {
          throw new Error(`${scenario.id}: replay defence failed: ${JSON.stringify(record.replay)}`);
        }
      }

      scenarioRecords.push(record);
      log(`  → HTTP ${paid.status} ${record.code}${record.reason ? " (" + record.reason + ")" : ""} · tx ${spend.hash.slice(0, 12)}…`);
    }

    // Final snapshot (same shape the console uses for recorded evidence).
    log("reading final on-chain state…");
    const config = await read("get_config", {});
    const stats = await read("get_stats", {});
    const vaultBalance = await read("vault_balance", {});
    const now = Math.floor(Date.now() / 1000);
    const today = Math.floor(now / 86400);
    const merchantIdByAddress = Object.fromEntries(Object.entries(MERCHANTS).map(([id, m]) => [pub(m.role), id]));
    const agentSnapshots = [];
    for (const agentId of ["agent-research", "agent-outreach"]) {
      const agent = AGENTS[agentId];
      const rawPolicy = await read("get_policy", { agent: pub(agent.role) });
      const rawDaily = await read("get_daily_spend", { agent: pub(agent.role) });
      const policy = {
        active: Boolean(rawPolicy.active),
        per_tx_limit: String(rawPolicy.per_tx_limit),
        daily_limit: String(rawPolicy.daily_limit),
        allowed_merchants: Array.from(rawPolicy.allowed_merchants || []).map((addr) => merchantIdByAddress[String(addr)] ?? String(addr)),
        expires_at: Number(rawPolicy.expires_at),
      };
      const spentToday = Number(rawDaily.day) === today ? String(rawDaily.spent) : "0";
      const remaining = BigInt(policy.daily_limit) - BigInt(spentToday) > 0n ? String(BigInt(policy.daily_limit) - BigInt(spentToday)) : "0";
      agentSnapshots.push({
        id: agentId,
        label: agent.label,
        label_ko: agent.label_ko,
        address: pub(agent.role),
        policy,
        merchant_labels: agent.merchant_roles.map((role) => {
          const entry = Object.entries(MERCHANTS).find(([, m]) => m.role === role);
          return { id: entry[0], label: entry[1].label, label_ko: entry[1].label_ko };
        }),
        spent_today: spentToday,
        daily_remaining: remaining,
        day: today,
        status: og.agentStatus(policy, now),
      });
    }
    const snapshot = {
      title: "SoroFence x402 session deployment",
      title_ko: "SoroFence x402 세션 배포",
      token: { symbol: "XLM", decimals: 7, name: "Stellar native asset (via its Stellar Asset Contract)", name_ko: "스텔라 네이티브 자산 (Stellar Asset Contract 경유)" },
      owner: { id: "owner", label: "Owner (human)", label_ko: "소유자(사람)" },
      paused: Boolean(config.paused),
      now,
      day: today,
      vault_balance: String(vaultBalance),
      stats: {
        approved_count: String(stats.approved_count),
        denied_count: String(stats.denied_count),
        total_spent: String(stats.total_spent),
        total_deposited: String(stats.total_deposited),
        total_withdrawn: String(stats.total_withdrawn),
      },
      agents: agentSnapshots,
      merchants: Object.entries(MERCHANTS).map(([id, m]) => ({ id, label: m.label, label_ko: m.label_ko })),
    };

    const spendTxs = transactions.filter((t) => t.kind === "spend");
    const checks = [
      { name: "all transactions SUCCESS", ok: transactions.every((t) => t.status === "SUCCESS"), detail: `${transactions.length} transactions` },
      { name: "spend receipts matched expectations", ok: spendTxs.every((t) => t.expectation_ok === true), detail: `${spendTxs.length} spend attempts (${spendTxs.filter((t) => t.approved).length} approved, ${spendTxs.filter((t) => !t.approved).length} denied)` },
      { name: "x402 scenarios returned the expected HTTP status", ok: scenarioRecords.every((s) => s.http_status === (s.code === "settled" ? 200 : 403)), detail: `${scenarioRecords.length} scenarios` },
      { name: "x402 receipts verified on-chain by the merchant", ok: scenarioRecords.filter((s) => s.http_status === 200).every((s) => s.receipt?.approved === true && s.checks.every((c) => c.ok)), detail: `${scenarioRecords.filter((s) => s.http_status === 200).length} settled payments` },
      { name: "on-chain policy denials surfaced as 403", ok: scenarioRecords.filter((s) => s.http_status === 403).every((s) => s.checks.some((c) => c.id === "outcome" && !c.ok)), detail: `${scenarioRecords.filter((s) => s.http_status === 403).length} denials` },
      { name: "replay attempts blocked", ok: scenarioRecords.flatMap((s) => s.replay).every((r) => r.ok), detail: `${scenarioRecords.flatMap((s) => s.replay).length} replay attempts` },
      { name: "vault balance matches deposit minus approved spends", ok: snapshot.vault_balance === String(depositUnits - spendTxs.filter((t) => t.approved).reduce((sum, t) => sum + BigInt(t.amount), 0n)), detail: `vault_balance=${snapshot.vault_balance}` },
    ];
    const verification = { ok: checks.every((c) => c.ok), verified_at: timestamp(), method: "self-check by scripts/x402-live-session.mjs", checks };
    for (const c of checks) log(`  check ${c.ok ? "PASS" : "FAIL"} ${c.name} — ${c.detail}`);
    if (!verification.ok) throw new Error("self-verification failed; evidence not written");

    const evidence = {
      ...baseEvidence(),
      generated_at: timestamp(),
      transactions,
      snapshot,
      x402: { scenarios: scenarioRecords, registry_after: { redeemed: scenarioRecords.filter((s) => s.http_status === 200).length } },
      verification,
    };
    const secretHits = og.findSecretLikePaths(evidence);
    if (secretHits.length) throw new Error(`refusing to write evidence: secret-like values at ${secretHits.join(", ")}`);
    fs.writeFileSync(OUT_PATH, JSON.stringify(evidence, null, 2) + "\n", { flag: "wx" });
    log(`wrote ${path.relative(ROOT, OUT_PATH)}`);
    console.log("\n=== SoroFence x402 live session summary ===");
    console.log(`contract id:  ${contractId}`);
    console.log(`explorer:     ${og.TESTNET.explorerBase}/contract/${contractId}`);
    console.log(`transactions: ${transactions.length} (all SUCCESS)`);
    console.log(`x402:         ${scenarioRecords.filter((s) => s.http_status === 200).length} settled (200) / ${scenarioRecords.filter((s) => s.http_status === 403).length} policy-denied (403) / ${scenarioRecords.flatMap((s) => s.replay).length} replays blocked`);
    console.log(`vault:        ${og.formatUnits(BigInt(snapshot.vault_balance))} XLM`);
    console.log("ephemeral keys were held in memory only and are discarded on exit");
  } finally {
    if (serverProc?.pid && serverProc.exitCode === null && !serverProc.signalCode) {
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try {
            serverProc.kill("SIGKILL");
          } catch {
            /* ignore */
          }
          resolve();
        }, 3000);
        serverProc.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
        serverProc.kill("SIGTERM");
      });
    }
    fs.rmSync(configPath, { force: true });
  }
}

main().catch((err) => {
  console.error("\nx402 SESSION FAILED:", err?.message ?? err);
  process.exitCode = 1;
});
