#!/usr/bin/env node
/**
 * SoroFence Testnet owner deployment or in-memory rehearsal.
 * Use --help for explicit deployment options. The read-only command for the
 * submitted vault is node scripts/verify-testnet.mjs.
 *
 * Flow: fund accounts → upload WASM → deploy OrbitGuardPolicy(owner, native XLM SAC)
 * → deposit 100 XLM → register 2 agents with policies → run 13 spend attempts
 * (5 approved and 8 denied) → revoke → pause/unpause → withdraw → read final
 * state by simulation → run the shared parity vectors through the deployed WASM
 * (evaluate_hypothetical) → write evidence JSON.
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import * as StellarSdk from "@stellar/stellar-sdk";
import * as og from "./lib/orbitguard.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_WASM = path.join(ROOT, "target/wasm32v1-none/release/orbitguard_policy.wasm");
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

const AGENTS = [
  {
    role: "agent_research",
    id: "agent-research",
    label: "Research Agent",
    label_ko: "리서치 에이전트",
    policy: {
      active: true,
      per_tx_limit: String(5n * XLM),
      daily_limit: String(10n * XLM),
      merchant_roles: ["merchant_data_api", "merchant_compute"],
      expires_at: 0,
    },
  },
  {
    role: "agent_outreach",
    id: "agent-outreach",
    label: "Outreach Agent",
    label_ko: "아웃리치 에이전트",
    policy: {
      active: true,
      per_tx_limit: String(2n * XLM),
      daily_limit: String(4n * XLM),
      merchant_roles: ["merchant_email_api"],
      expires_at: 0,
    },
  },
];

const MERCHANTS = [
  { role: "merchant_data_api", id: "merchant-data-api", label: "Data API (x402 endpoint)", label_ko: "데이터 API (x402 엔드포인트)" },
  { role: "merchant_compute", id: "merchant-compute", label: "GPU Compute (x402 endpoint)", label_ko: "GPU 컴퓨트 (x402 엔드포인트)" },
  { role: "merchant_email_api", id: "merchant-email-api", label: "Email API (x402 endpoint)", label_ko: "이메일 API (x402 엔드포인트)" },
  { role: "merchant_unlisted", id: "merchant-unlisted", label: "Unlisted merchant", label_ko: "미등록 가맹점" },
];

// ---------------------------------------------------------------------------
// CLI arguments
// ---------------------------------------------------------------------------

const usage = `Read existing evidence without signing:
  node scripts/verify-testnet.mjs

Create a fresh Testnet vault and submit transactions:
  node scripts/deploy-testnet.mjs --deploy-testnet --rehearsal
  node scripts/deploy-testnet.mjs --deploy-testnet --keys-file <existing Testnet wallet file>
  node scripts/deploy-testnet.mjs --deploy-testnet --from-env

Choose one mode. Rehearsal keys live in memory only. Owner mode requires
all eight roles in the selected file or ORBITGUARD_<ROLE>_SECRET variables.
Roles: ${ROLE_IDS.join(", ")}. Use uppercase role names in environment variables.
Optional --wasm <path> selects a built contract. Optional --evidence <new file>
selects the output instead of a new directory under output/. No files are replaced.`;

function parseArgs(argv) {
  const flags = new Set(["--deploy-testnet", "--rehearsal", "--from-env"]);
  const paths = new Set(["--evidence", "--wasm", "--keys-file"]);
  const options = new Map();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (options.has(arg)) throw new Error("Each deployment option may appear only once");
    if (flags.has(arg)) options.set(arg, true);
    else if (paths.has(arg)) {
      const value = argv[++i];
      if (!value?.trim() || value.startsWith("-")) throw new Error(`Expected a path for ${arg}`);
      options.set(arg, path.resolve(value));
    } else throw new Error("Unknown deployment option. See --help.");
  }
  if (!options.has("--deploy-testnet")) {
    throw new Error("New transactions require --deploy-testnet. For a read-only check run node scripts/verify-testnet.mjs");
  }
  if (["--rehearsal", "--keys-file", "--from-env"].filter(key => options.has(key)).length !== 1) {
    throw new Error("Choose exactly one of --rehearsal, --keys-file or --from-env");
  }
  return {
    rehearsal: options.has("--rehearsal"),
    keysFile: options.get("--keys-file"),
    wasmPath: options.get("--wasm") ?? DEFAULT_WASM,
    output: options.get("--evidence"),
  };
}

const timestamp = () => new Date().toISOString();
const log = (...parts) => console.log(`[${new Date().toISOString().slice(11, 19)}]`, ...parts);

// ---------------------------------------------------------------------------
// Keys (never logged, never put in evidence)
// ---------------------------------------------------------------------------

function loadKeys(rehearsal, keysFile) {
  if (rehearsal) {
    return Object.fromEntries(ROLE_IDS.map(role => [role, StellarSdk.Keypair.random()]));
  }
  let raw;
  if (keysFile) {
    try {
      raw = JSON.parse(fs.readFileSync(keysFile, "utf8"));
    } catch {
      throw new Error("Cannot read the requested Testnet wallet file as JSON");
    }
  }
  return Object.fromEntries(ROLE_IDS.map(role => {
    const value = keysFile ? raw?.[role] : process.env[`ORBITGUARD_${role.toUpperCase()}_SECRET`];
    if (!value) throw new Error(`Missing Testnet wallet role: ${role}`);
    try {
      return [role, StellarSdk.Keypair.fromSecret(value)];
    } catch {
      throw new Error(`Invalid Testnet wallet role: ${role}`);
    }
  }));
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes("--help") || argv.includes("-h")) {
    console.log(usage);
    return;
  }
  const { rehearsal, keysFile, wasmPath, output } = parseArgs(argv);
  if (output && fs.existsSync(output)) throw new Error("Choose a new evidence file. Existing files are never replaced.");
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`WASM not found. Run stellar contract build first.`);
  }
  const wasm = fs.readFileSync(wasmPath);
  const wasmHashHex = og.sha256Hex(wasm);
  log(`WASM: ${path.basename(wasmPath)} (${wasm.length} bytes, sha256 ${wasmHashHex.slice(0, 16)}…)`);

  const keys = loadKeys(rehearsal, keysFile);
  const evidencePath = output ?? path.join(og.proofRunDirectory(ROOT, ["--deploy-testnet"]),
    rehearsal ? "rehearsal-evidence.json" : "testnet-evidence.json");
  fs.mkdirSync(path.dirname(evidencePath), { recursive: true });
  const rpc = og.createRpcServer();
  const latest = await rpc.getLatestLedger();
  log(`connected to Stellar testnet RPC (latest ledger ${latest.sequence}, protocol ${latest.protocolVersion})`);

  const pub = (role) => keys[role].publicKey();
  const signerFor = (role) => StellarSdk.contract.basicNodeSigner(keys[role], og.TESTNET.networkPassphrase);

  // 1. Fund every account from Friendbot (testnet XLM only — no real funds).
  log("funding 8 testnet accounts from Friendbot…");
  for (const role of ROLE_IDS) {
    const res = await og.fundWithFriendbot(pub(role));
    log(`  ${role.padEnd(18)} ${pub(role)} ${res.already ? "(already funded)" : "funded"}`);
  }
  for (const role of ROLE_IDS) {
    await og.waitForAccount(rpc, pub(role));
  }
  log("all 8 accounts exist on testnet");

  const transactions = [];
  const addTx = (tx, fields) => {
    if (!/^[0-9a-f]{64}$/.test(tx.hash) || transactions.some(t => t.hash === tx.hash) ||
        !Number.isSafeInteger(tx.ledger) || tx.ledger < 1) {
      throw new Error("Missing or duplicate transaction hash or invalid ledger");
    }
    const seq = transactions.length + 1;
    const record = {
      seq,
      hash: tx.hash,
      ledger: tx.ledger ?? null,
      status: "SUCCESS",
      explorer: `${og.TESTNET.explorerBase}/tx/${tx.hash}`,
      ...fields,
    };
    transactions.push(record);
    log(`  tx #${seq} ${record.kind.padEnd(7)} ${record.label} → ${tx.hash.slice(0, 12)}… (ledger ${tx.ledger ?? "?"})`);
    return record;
  };

  // 2. Estimate the resource fees (no transaction is sent for estimation) and make
  // sure the owner holds enough testnet XLM. Testnet storage rent is dynamic: the
  // 120-day TTL bump in the constructor cost ~268–290 testnet XLM in recent runs.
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
  const estimatedUploadFee = await simulateFeeStroops(StellarSdk.Operation.uploadContractWasm({ wasm }));
  const estimatedCreateFee = await simulateFeeStroops(
    StellarSdk.Operation.createCustomContract({
      address: StellarSdk.Address.fromString(pub("owner")),
      wasmHash: Uint8Array.from(Buffer.from(wasmHashHex, "hex")),
      salt,
      constructorArgs,
    }),
  );
  log(`estimated testnet resource fees: upload ${og.formatUnits(estimatedUploadFee)} XLM, create contract ${og.formatUnits(estimatedCreateFee)} XLM`);
  const requiredOwnerBalance = estimatedUploadFee + estimatedCreateFee + 100n * XLM + 500n * XLM; // fees + 100 deposit + buffer
  const ownerBalanceBefore = await og.xlmBalanceOf(pub("owner"));
  if (ownerBalanceBefore < requiredOwnerBalance) {
    log(`owner holds ${og.formatUnits(ownerBalanceBefore)} testnet XLM, needs ~${og.formatUnits(requiredOwnerBalance)} XLM — collecting testnet XLM from Friendbot faucet accounts…`);
    const collected = await og.collectTestnetXlm({ rpc, recipient: pub("owner"), targetBalanceStroops: requiredOwnerBalance, log });
    log(`owner balance after top-up: ${og.formatUnits(collected.balance)} testnet XLM (${collected.faucetAccounts.length} faucet account(s), keys discarded)`);
  } else {
    log(`owner holds ${og.formatUnits(ownerBalanceBefore)} testnet XLM (enough for ~${og.formatUnits(requiredOwnerBalance)} XLM needed)`);
  }

  // 3. Upload WASM and deploy OrbitGuardPolicy(owner, native XLM SAC).
  log("uploading WASM and deploying OrbitGuardPolicy…");
  const deploy = await og.deployContract({
    rpc,
    ownerKeypair: keys.owner,
    wasm,
    constructorArgs,
    salt,
  });
  const contractId = deploy.contractId;
  addTx({ hash: deploy.uploadHash, ledger: deploy.uploadLedger }, { kind: "deploy", label: `upload WASM (sha256 ${wasmHashHex.slice(0, 16)}…)` });
  addTx(
    { hash: deploy.createHash, ledger: deploy.createLedger },
    { kind: "deploy", label: `create contract OrbitGuardPolicy(__constructor: owner, native XLM SAC ${og.NATIVE_SAC_TESTNET})` },
  );
  log(`  contract id: ${contractId}`);
  log(`  explorer:    ${og.TESTNET.explorerBase}/contract/${contractId}`);

  // Build typed clients (contract.Client loads the spec from the deployed contract).
  function makeClient(role) {
    const signer = signerFor(role);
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
  for (const role of ROLE_IDS) {
    clients[role] = await makeClient(role);
  }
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
    if (sent.getTransactionResponse?.status !== "SUCCESS") throw new Error("Missing successful transaction result");
    const hash = sent.sendTransactionResponse?.hash ?? sent.getTransactionResponse?.txHash;
    const ledger = sent.getTransactionResponse.ledger;
    addTx({ hash, ledger }, { kind, label });
    return { hash, ledger, result };
  }

  async function read(method, fnArgs) {
    const assembled = await og.retryRpc(() => readClient[method](fnArgs), { label: `read ${method}` });
    return unwrap(assembled.result, `read ${method}`);
  }

  const maxXlm = (units) => og.formatUnits(units);

  // 4. Deposit 100 XLM from the owner into the vault.
  log("owner deposits 100 XLM into the vault…");
  const deposit = await write(clients.owner, "deposit", { amount: 100n * XLM }, "deposit 100 XLM (owner → vault)", "owner");
  log(`  vault balance: ${maxXlm(deposit.result)} XLM`);

  // 5. Register two agents with distinct policies.
  log("registering agent policies…");
  for (const agent of AGENTS) {
    const policy = {
      active: agent.policy.active,
      per_tx_limit: BigInt(agent.policy.per_tx_limit),
      daily_limit: BigInt(agent.policy.daily_limit),
      allowed_merchants: agent.policy.merchant_roles.map((role) => pub(role)),
      expires_at: BigInt(agent.policy.expires_at),
    };
    await write(
      clients.owner,
      "register_agent",
      { agent: pub(agent.role), policy },
      `register_agent ${agent.id} (per-tx ${og.formatUnits(policy.per_tx_limit)} XLM, daily ${og.formatUnits(policy.daily_limit)} XLM, merchants [${agent.policy.merchant_roles.join(", ")}])`,
      "owner",
    );
  }

  // 6. Spend attempts: every scenario branch, expectations enforced.
  const merchantById = Object.fromEntries(MERCHANTS.map((m) => [m.id, m]));
  const agentById = Object.fromEntries(AGENTS.map((a) => [a.id, a]));

  async function spendAttempt({ agentRole, agentId, agentLabel, agentLabelKo, merchantId, xlm, expect, note, noteKo }) {
    const merchant = merchantById[merchantId];
    const amount = og.baseUnitsFromXlm(xlm);
    const assembled = await og.retryRpc(
      () => clients[agentRole].spend({ agent: pub(agentRole), merchant: pub(merchant.role), amount }),
      { label: `spend ${agentId}->${merchantId}` },
    );
    const sent = await og.retryRpc(() => assembled.signAndSend(), { label: `spend ${agentId}->${merchantId}` });
    // Client decodes the receipt through the contract spec (reason as a number,
    // amounts as bigint, day as string); normalise to the shared JSON shape.
    const receipt = og.spendReceiptFromNative(unwrap(sent.result, `spend ${xlm} XLM`));
    if (sent.getTransactionResponse?.status !== "SUCCESS") throw new Error("Missing successful transaction result");
    const hash = sent.sendTransactionResponse?.hash ?? sent.getTransactionResponse?.txHash;
    const ledger = sent.getTransactionResponse.ledger;
    const ok = receipt.approved === expect.approved && receipt.reason === expect.reason;
    addTx(
      { hash, ledger },
      {
        kind: "spend",
        label: `${agentLabel} → ${merchant.label}: ${xlm} XLM (${receipt.approved ? "approved" : "denied " + receipt.reason})`,
        label_ko: `${agentLabelKo} → ${merchant.label_ko}: ${xlm} XLM (${receipt.approved ? "승인" : "거절 " + receipt.reason})`,
        agent_id: agentId,
        agent_label: agentLabel,
        agent_label_ko: agentLabelKo,
        merchant_id: merchantId,
        merchant_label: merchant.label,
        merchant_label_ko: merchant.label_ko,
        amount: String(amount),
        amount_xlm: xlm,
        approved: receipt.approved,
        reason: receipt.reason,
        spent_today: String(receipt.spent_today),
        daily_remaining: String(receipt.daily_remaining),
        day: Number(receipt.day),
        expectation_ok: ok,
        note,
        note_ko: noteKo,
      },
    );
    if (!ok) {
      throw new Error(
        `spend expectation failed for ${agentId} → ${merchantId} ${xlm} XLM: expected ${JSON.stringify(expect)}, got ${JSON.stringify(receipt)}`,
      );
    }
    return receipt;
  }

  const research = agentById["agent-research"];
  const outreach = agentById["agent-outreach"];
  const base = { agentRole: "agent_research", agentId: "agent-research", agentLabel: research.label, agentLabelKo: research.label_ko };
  const outBase = { agentRole: "agent_outreach", agentId: "agent-outreach", agentLabel: outreach.label, agentLabelKo: outreach.label_ko };
  const unknownBase = { agentRole: "agent_unknown", agentId: "agent-unknown", agentLabel: "Unregistered wallet", agentLabelKo: "미등록 지갑" };
  const APPROVED = { approved: true, reason: "None" };

  log("running 13 base-policy spend attempts…");
  await spendAttempt({ ...base, merchantId: "merchant-data-api", xlm: "1.5", expect: APPROVED, note: "Fetch market data feed (x402)", noteKo: "시장 데이터 피드 결제 (x402)" });
  await spendAttempt({ ...base, merchantId: "merchant-compute", xlm: "3", expect: APPROVED, note: "Summarise dataset on GPU", noteKo: "GPU로 데이터셋 요약" });
  await spendAttempt({ ...base, merchantId: "merchant-unlisted", xlm: "1", expect: { approved: false, reason: "MerchantNotAllowed" }, note: "Prompt-injected agent tries an unlisted merchant", noteKo: "프롬프트 인젝션에 걸린 에이전트가 미등록 가맹점에 결제 시도" });
  await spendAttempt({ ...base, merchantId: "merchant-compute", xlm: "6", expect: { approved: false, reason: "AmountExceedsPerTx" }, note: "One GPU job above the per-transaction limit", noteKo: "1회 한도를 넘는 GPU 작업" });
  await spendAttempt({ ...base, merchantId: "merchant-data-api", xlm: "5", expect: APPROVED, note: "Monthly data bundle, exactly the per-tx limit", noteKo: "월 데이터 번들 결제(정확히 1회 한도)" });
  await spendAttempt({ ...base, merchantId: "merchant-data-api", xlm: "1", expect: { approved: false, reason: "AmountExceedsDailyLimit" }, note: "Would exceed today's 10 XLM daily budget", noteKo: "오늘 일일 한도 10 XLM을 넘김" });
  await spendAttempt({ ...outBase, merchantId: "merchant-email-api", xlm: "1.5", expect: APPROVED, note: "Send campaign emails", noteKo: "캠페인 이메일 발송" });
  await spendAttempt({ ...outBase, merchantId: "merchant-data-api", xlm: "0.5", expect: { approved: false, reason: "MerchantNotAllowed" }, note: "Outreach agent has no business paying the data API", noteKo: "아웃리치 에이전트는 데이터 API 결제 권한 없음" });
  await spendAttempt({ ...unknownBase, merchantId: "merchant-data-api", xlm: "0.1", expect: { approved: false, reason: "AgentNotRegistered" }, note: "A wallet that was never registered as an agent", noteKo: "에이전트로 등록된 적 없는 지갑" });

  // 7. Owner controls: revoke, pause, unpause, withdraw.
  await write(clients.owner, "revoke_agent", { agent: pub("agent_outreach") }, "revoke_agent agent-outreach", "owner");
  await spendAttempt({ ...outBase, merchantId: "merchant-email-api", xlm: "1", expect: { approved: false, reason: "AgentRevoked" }, note: "Revoked agent tries to spend again", noteKo: "철회된 에이전트가 다시 결제 시도" });

  await write(clients.owner, "set_paused", { paused: true }, "set_paused(true) — global kill switch", "owner");
  await spendAttempt({ ...base, merchantId: "merchant-data-api", xlm: "1", expect: { approved: false, reason: "VaultPaused" }, note: "Spending is frozen while the vault is paused", noteKo: "보관소 정지 중에는 지출이 차단됨" });
  await write(clients.owner, "set_paused", { paused: false }, "set_paused(false) — resume vault", "owner");

  // Research agent has 0.5 XLM left today (9.5 spent of 10): fill the budget exactly, then one more is denied.
  await spendAttempt({ ...base, merchantId: "merchant-data-api", xlm: "0.5", expect: APPROVED, note: "Fills today's daily budget exactly (10 XLM spent)", noteKo: "오늘 일일 한도를 정확히 채움(10 XLM 사용)" });
  await spendAttempt({ ...base, merchantId: "merchant-data-api", xlm: "0.1", expect: { approved: false, reason: "AmountExceedsDailyLimit" }, note: "One more attempt after the daily budget is exhausted", noteKo: "일일 한도 소진 후 추가 결제 시도" });

  await write(clients.owner, "withdraw", { to: pub("owner"), amount: 10n * XLM }, "withdraw 10 XLM (vault → owner)", "owner");

  // 8. Read the final on-chain state by simulation.
  log("reading final on-chain state…");
  const config = await read("get_config", {});
  const stats = await read("get_stats", {});
  const agentAddresses = Array.from(await read("get_agents", {}), String);
  if (agentAddresses.length !== AGENTS.length || !AGENTS.every(a => agentAddresses.includes(pub(a.role)))) {
    throw new Error("Registered agents differ from the deployment plan");
  }
  const vaultBalance = await read("vault_balance", {});
  const now = Number((await og.retryRpc(() => rpc.getLatestLedger())).closeTime);
  if (!Number.isSafeInteger(now) || now <= 0) throw new Error("Missing ledger close time");
  const today = Math.floor(now / 86400);
  const merchantIdByAddress = Object.fromEntries(MERCHANTS.map((m) => [pub(m.role), m.id]));

  const agentSnapshots = [];
  for (const agent of AGENTS) {
    const rawPolicy = await read("get_policy", { agent: pub(agent.role) });
    const rawDaily = await read("get_daily_spend", { agent: pub(agent.role) });
    if (!rawPolicy) throw new Error(`policy for ${agent.id} not found on-chain`);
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
      id: agent.id,
      label: agent.label,
      label_ko: agent.label_ko,
      address: pub(agent.role),
      policy,
      merchant_labels: agent.policy.merchant_roles.map((role) => {
        const m = MERCHANTS.find((x) => x.role === role);
        return { id: m.id, label: m.label, label_ko: m.label_ko };
      }),
      spent_today: spentToday,
      daily_remaining: remaining,
      day: today,
      status: og.agentStatus(policy, now),
    });
  }

  const snapshot = {
    title: "SoroFence testnet deployment",
    title_ko: "SoroFence 테스트넷 배포",
    token: {
      symbol: "XLM",
      decimals: 7,
      name: "Stellar native asset (via its Stellar Asset Contract)",
      name_ko: "스텔라 네이티브 자산 (Stellar Asset Contract 경유)",
    },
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
    merchants: MERCHANTS.map((m) => ({ id: m.id, label: m.label, label_ko: m.label_ko })),
  };

  // 9. Run the shared parity vectors through the *deployed WASM* (pure view, simulation only).
  log("running shared parity vectors through the deployed contract (evaluate_hypothetical simulations)…");
  const labelToAddress = {
    owner: pub("owner"),
    agent: pub("agent_research"),
    merchant_a: pub("merchant_data_api"),
    merchant_b: pub("merchant_compute"),
    unknown: pub("merchant_unlisted"),
  };
  const parity = await og.runParityOnChain({
    rpc,
    sourcePublicKey: pub("owner"),
    contractId,
    labelToAddress,
    onResult: (id, passed) => log(`  parity ${passed ? "PASS" : "FAIL"} ${id}`),
  });
  log(`parity: ${parity.passed}/${parity.total} vectors matched on-chain`);

  // 10. Self-verification summary.
  const spendTxs = transactions.filter((t) => t.kind === "spend");
  const approvedSpendTxs = spendTxs.filter((t) => t.approved);
  const deniedSpendTxs = spendTxs.filter((t) => !t.approved);
  const expectedVault = String((785n * XLM) / 10n); // 78.5 XLM = 100 deposited − 11.5 spent − 10 withdrawn
  const checks = [
    { name: "all transactions SUCCESS", ok: transactions.length === 22 && transactions.every((t) => t.status === "SUCCESS"), detail: `${transactions.length} transactions` },
    { name: "spend receipts matched expectations", ok: approvedSpendTxs.length === 5 && deniedSpendTxs.length === 8 && spendTxs.every((t) => t.expectation_ok === true), detail: `${spendTxs.length} spend attempts (${approvedSpendTxs.length} approved, ${deniedSpendTxs.length} denied)` },
    { name: "approved spends counted on-chain", ok: Number(snapshot.stats.approved_count) === approvedSpendTxs.length, detail: `stats.approved_count=${snapshot.stats.approved_count}` },
    { name: "denied spends counted on-chain", ok: Number(snapshot.stats.denied_count) === deniedSpendTxs.length, detail: `stats.denied_count=${snapshot.stats.denied_count}` },
    { name: "total spent matches approved spends", ok: snapshot.stats.total_spent === "115000000", detail: `stats.total_spent=${snapshot.stats.total_spent} (11.5 XLM)` },
    { name: "vault balance matches expected", ok: snapshot.vault_balance === expectedVault, detail: `vault_balance=${snapshot.vault_balance} (78.5 XLM)` },
    { name: "submission-independent parity vectors pass on-chain", ok: parity.total === 26 && parity.passed === parity.total && parity.failed.length === 0, detail: `${parity.passed}/${parity.total}` },
  ];
  const verification = {
    ok: checks.every((c) => c.ok),
    verified_at: timestamp(),
    method: "self-check by scripts/deploy-testnet.mjs (transaction receipts + state reads + on-chain parity simulations); re-verify independently with scripts/verify-testnet.mjs",
    checks,
  };
  for (const check of checks) log(`  check ${check.ok ? "PASS" : "FAIL"} ${check.name} — ${check.detail}`);
  if (!verification.ok) throw new Error("self-verification failed; evidence not written");

  // 11. Assemble evidence (public data only) and prove it contains no secrets.
  const evidence = {
    schema: "orbitguard.testnet-evidence.v1",
    kind: rehearsal ? "rehearsal" : "submission",
    status: "DEPLOYED",
    network: "testnet",
    network_passphrase: og.TESTNET.networkPassphrase,
    rpc_url: og.TESTNET.rpcUrl,
    explorer_base: og.TESTNET.explorerBase,
    contract_id: contractId,
    generated_at: timestamp(),
    notes: rehearsal
      ? "Rehearsal with in-memory Testnet accounts discarded when the process exits."
      : "Separate Testnet deployment using operator-supplied accounts.",
    wasm: {
      file: path.basename(wasmPath),
      hash: wasmHashHex,
      size: wasm.length,
    },
    accounts: Object.fromEntries(ROLE_IDS.map((role) => [role, pub(role)])),
    contract: {
      owner: pub("owner"),
      token: og.NATIVE_SAC_TESTNET,
      token_symbol: "XLM",
      token_decimals: 7,
    },
    transactions,
    snapshot,
    parity,
    verification,
  };
  const secretHits = og.findSecretLikePaths(evidence);
  if (secretHits.length) throw new Error(`refusing to write evidence: secret-like values found at ${secretHits.join(", ")}`);

  fs.writeFileSync(evidencePath, JSON.stringify(evidence, null, 2) + "\n", { flag: "wx" });
  log(`wrote evidence: ${path.relative(ROOT, evidencePath)}`);

  if (rehearsal) {
    log("rehearsal keys were in memory only and are discarded when this process exits; nothing secret was written");
  }

  console.log("\n=== SoroFence testnet deployment summary ===");
  console.log(`mode:          ${rehearsal ? "REHEARSAL (ephemeral keys)" : "SUBMISSION (owner's wallet)"}`);
  console.log(`contract id:   ${contractId}`);
  console.log(`contract page: ${og.TESTNET.explorerBase}/contract/${contractId}`);
  console.log(`transactions:  ${transactions.length} (all SUCCESS)`);
  console.log(`spends:        ${approvedSpendTxs.length} approved / ${deniedSpendTxs.length} denied`);
  console.log(`parity:        ${parity.passed}/${parity.total} vectors matched on-chain`);
  console.log(`evidence:      ${path.relative(ROOT, evidencePath)}`);
  console.log(`verify with:   node scripts/verify-testnet.mjs --evidence "${path.relative(process.cwd(), evidencePath)}"`);
}

main().catch((err) => {
  console.error("\nDEPLOY FAILED:", err?.message ?? err);
  process.exitCode = 1;
});
