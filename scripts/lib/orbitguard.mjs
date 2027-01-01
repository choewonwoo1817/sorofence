/**
 * Shared helpers for deploying and verifying SoroFence on Stellar Testnet.
 *
 * Pure helpers (ScVal conversion, amount formatting, evidence safety checks) are
 * unit-tested in tests/js/orbitguard.test.mjs. Network helpers talk to Stellar
 * testnet RPC only; nothing here ever touches mainnet or real funds.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as StellarSdk from "@stellar/stellar-sdk";

const { Address, BASE_FEE, Contract, Keypair, Networks, Operation, SorobanDataBuilder, Transaction, TransactionBuilder, nativeToScVal, scValToNative, xdr } = StellarSdk;

// Historical proof generators submit new transactions. Keep each run separate.
export function proofRunDirectory(root, args, { allowWasm = false } = {}) {
  const [flag, wasm] = args;
  if (flag !== "--deploy-testnet" || args.length > (allowWasm ? 2 : 1) ||
      (wasm !== undefined && (!wasm.trim() || wasm.startsWith("-")))) {
    throw new Error(
      "This command deploys contracts and sends Testnet transactions. " +
      "Pass --deploy-testnet to start a new run. " +
      "To read existing receipts, use python scripts/verify-submission.py --live."
    );
  }
  const output = path.join(root, "output");
  fs.mkdirSync(output, { recursive: true });
  return fs.mkdtempSync(path.join(output, "testnet-"));
}

export const DECIMALS = 7;
export const ONE_XLM = 10_000_000n;

export const TESTNET = Object.freeze({
  name: "testnet",
  rpcUrl: "https://soroban-testnet.stellar.org",
  horizonUrl: "https://horizon-testnet.stellar.org",
  friendbotUrl: "https://friendbot.stellar.org",
  networkPassphrase: Networks.TESTNET,
  explorerBase: "https://stellar.expert/explorer/testnet",
});

/** DenyReason enum order — must match contracts/orbitguard-policy/src/types.rs. */
export const DENY_REASONS = Object.freeze([
  "None",
  "VaultPaused",
  "AgentNotRegistered",
  "AgentRevoked",
  "PolicyExpired",
  "MerchantNotAllowed",
  "AmountExceedsPerTx",
  "AmountExceedsDailyLimit",
  "VaultInsufficient",
  "CapabilityNotFound",
  "CapabilityRevoked",
  "CapabilityExpired",
  "CapabilityReplayed",
  "IntentMismatch",
  "CapabilityAgentMismatch",
  "CapabilityMerchantMismatch",
  "CapabilityTokenMismatch",
  "CapabilityAmountExceeds",
  "AgentQuarantined",
  "CapabilityParentRevoked",
  "CanaryTriggered",
  "MerkleProofInvalid",
  "CosignerRequired",
  "CosignerExpired",
  "CosignerReplayed",
  "ImmuneBlocked",
]);

/** Error enum order — must match contracts/orbitguard-policy/src/types.rs. */
export const ERROR_CODES = Object.freeze({
  1: "InvalidAmount",
  2: "InvalidPolicy",
  3: "AgentAlreadyRegistered",
  4: "AgentNotFound",
  5: "TooManyAgents",
  6: "TooManyMerchants",
  7: "InsufficientVaultBalance",
  8: "Overflow",
  9: "NotInitialized",
  10: "InvalidCapability",
  11: "CapabilityAlreadyExists",
  12: "CapabilityNotFound",
  13: "DelegationNotAllowed",
  14: "DelegationDepthExceeded",
  15: "DelegationExceedsParent",
  16: "SelfDelegationNotAllowed",
  17: "CanaryDelegationForbidden",
  18: "GuardianNotAuthorized",
  19: "UpgradeTimelockActive",
  20: "NoPendingUpgrade",
  21: "UpgradeTimelockNotElapsed",
  22: "InvalidTimelockDelay",
});

export const NATIVE_SAC_TESTNET = StellarSdk.Asset.native().contractId(Networks.TESTNET);

export const PARITY_VECTORS_PATH = fileURLToPath(new URL("../../shared/parity_vectors.json", import.meta.url));

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/** Convert a decimal XLM string (e.g. "1.5") to integer base units (15000000n). Exact. */
export function baseUnitsFromXlm(value, decimals = DECIMALS) {
  const text = String(value).trim();
  if (!/^-?\d+(\.\d+)?$/.test(text)) {
    throw new Error(`invalid decimal amount: ${JSON.stringify(value)}`);
  }
  const negative = text.startsWith("-");
  const unsigned = negative ? text.slice(1) : text;
  const [whole, frac = ""] = unsigned.split(".");
  if (frac.length > decimals) {
    throw new Error(`amount has more than ${decimals} decimal places: ${text}`);
  }
  const factor = 10n ** BigInt(decimals);
  const units = BigInt(whole) * factor + (frac ? BigInt(frac.padEnd(decimals, "0")) : 0n);
  return negative ? -units : units;
}

/** Format integer base units as a decimal string without trailing zeros. */
export function formatUnits(value, decimals = DECIMALS) {
  let v = BigInt(value);
  const negative = v < 0n;
  if (negative) v = -v;
  const factor = 10n ** BigInt(decimals);
  const whole = v / factor;
  const frac = v % factor;
  const fracStr = frac.toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${negative ? "-" : ""}${whole.toString()}${fracStr ? "." + fracStr : ""}`;
}

export function sha256Hex(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

/**
 * Encode a Policy struct as a Soroban ScMap with keys in canonical sorted order:
 * active, allowed_merchants, daily_limit, expires_at, per_tx_limit.
 */
export function policyToScVal(policy) {
  const merchants = (policy.allowed_merchants || []).map((m) => Address.fromString(String(m)).toScVal());
  const entries = [
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("active"), val: nativeToScVal(Boolean(policy.active)) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("allowed_merchants"), val: xdr.ScVal.scvVec(merchants) }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("daily_limit"),
      val: nativeToScVal(BigInt(policy.daily_limit), { type: "i128" }),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("expires_at"),
      val: nativeToScVal(BigInt(policy.expires_at ?? 0), { type: "u64" }),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("per_tx_limit"),
      val: nativeToScVal(BigInt(policy.per_tx_limit), { type: "i128" }),
    }),
  ];
  return xdr.ScVal.scvMap(entries);
}

/** Convert a decoded Policy (scValToNative output) to the JSON shape used by the console. */
export function policyFromNative(native) {
  if (!native || typeof native !== "object") return null;
  return {
    active: Boolean(native.active),
    per_tx_limit: String(native.per_tx_limit),
    daily_limit: String(native.daily_limit),
    allowed_merchants: Array.from(native.allowed_merchants || []).map(String),
    expires_at: Number(native.expires_at ?? 0),
  };
}

// Only the first RPC error line describes the observed authorization result.
export function authorizationObservation(error, expectedCode) {
  const firstLine = typeof error === "string" ? error.split(/\r?\n/, 1)[0].trim() : "";
  const match = /^(?:HostError:\s*)?Error\((Auth, InvalidAction|Contract, #\d+)\)$/.exec(firstLine);
  const observed = match?.[1];
  if (!observed || (observed !== "Auth, InvalidAction" && observed !== "Contract, #" + expectedCode)) {
    throw new Error("Unexpected authorization simulation error");
  }
  return { error: firstLine, expected_code_observed: observed !== "Auth, InvalidAction" };
}

// Preserve diagnostics for later inspection without treating a nested error as
// the top-level authorization result or claiming that a simulation was submitted.
export function authorizationSimulationObservation(sim, expectedCode) {
  const observation = authorizationObservation(sim?.error, expectedCode);
  if (!Number.isSafeInteger(sim.latestLedger) || sim.latestLedger <= 0 || !Array.isArray(sim.events)) {
    throw new Error("Missing authorization simulation diagnostics metadata");
  }
  const events = sim.events.map((event) => {
    if (!(event instanceof xdr.DiagnosticEvent)) throw new Error("Invalid authorization diagnostic event");
    return event.toXDR("base64");
  });
  return {
    ...observation,
    latest_ledger: sim.latestLedger,
    diagnostic_error: sim.error,
    diagnostic_events_xdr: events,
  };
}

// A successful transaction can still contain a denial. Validate the returned
// contract value before giving the policy step a business outcome.
export function policyObservation(method, args, { returnValue, ledger }) {
  if (!returnValue) throw new Error("Missing contract result for " + method);
  const decoded = scValToNative(returnValue);
  const arg = (index) => scValToNative(args[index]);
  const bytesMatch = (bytes, index) => bytes instanceof Uint8Array && Buffer.from(bytes).equals(arg(index));
  if (method === "spend_with_capability" || method === "spend_guarded") {
    const receipt = spendReceiptFromNative(decoded);
    return { decoded: receipt, outcome: receipt.approved ? "APPROVED" : "DENIED:" + receipt.reason };
  }
  const voidResults = new Map([
    ["set_guardian", "GUARDIAN_SET"], ["guardian_pause", "GUARDIAN_PAUSED"],
    ["cancel_upgrade", "UPGRADE_CANCELLED"], ["set_merchant_merkle_root", "MERKLE_ROOT_SET"],
  ]);
  if (voidResults.has(method) && decoded === null) return { decoded, outcome: voidResults.get(method) };
  if (method === "register_capability" || method === "register_canary_capability") {
    if (decoded?.active === true && decoded.agent === arg(1) && decoded.merchant === arg(2) &&
        decoded.token === arg(3) && decoded.max_amount === arg(4) && decoded.expiry_ledger === arg(5) &&
        bytesMatch(decoded.intent_hash, 6)) {
      return { decoded, outcome: method === "register_capability" ? "REGISTERED" : "CANARY_ARMED" };
    }
  }
  if (method === "clear_quarantine" && decoded?.quarantined === false) {
    return { decoded, outcome: "QUARANTINE_CLEARED" };
  }
  if (method === "guardian_quarantine" && decoded?.quarantined === true) {
    return { decoded, outcome: "GUARDIAN_QUARANTINED" };
  }
  if (method === "configure_upgrade_timelock" && decoded === 100 && decoded === arg(0)) {
    return { decoded, outcome: "TIMELOCK_100_LEDGERS" };
  }
  if (method === "schedule_upgrade" && decoded?.scheduled_at_ledger === ledger &&
      decoded.execute_after_ledger === ledger + 100 && bytesMatch(decoded.wasm_hash, 0)) {
    return { decoded, outcome: "UPGRADE_SCHEDULED" };
  }
  if (method === "configure_cosigner" && decoded?.enabled === true && decoded.enabled === arg(3) &&
      decoded.fast_lane_limit === arg(2) && bytesMatch(decoded.pubkey, 1)) {
    return { decoded, outcome: "COSIGNER_ARMED" };
  }
  throw new Error("Unexpected contract result for " + method);
}

/** Convert a decoded SpendReceipt to the JSON shape used across evidence/console. */
export function spendReceiptFromNative(native) {
  const amount = (value) => typeof value === "bigint" && value >= 0n && value < (1n << 127n);
  if (!native || typeof native.approved !== "boolean" ||
      !Number.isInteger(native.reason) || native.reason < 0 || native.reason >= DENY_REASONS.length ||
      native.approved !== (native.reason === 0) ||
      !amount(native.spent_today) || !amount(native.daily_remaining) ||
      typeof native.day !== "bigint" || native.day < 0n || native.day > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("Invalid SpendReceipt fields or inconsistent decision");
  }
  return {
    approved: native.approved,
    reason: DENY_REASONS[native.reason],
    spent_today: String(native.spent_today),
    daily_remaining: String(native.daily_remaining),
    day: Number(native.day),
  };
}

/** Map a Soroban HostError string such as "HostError: Error(Contract, #1)" to an Error name. */
export function parseContractError(text) {
  if (!text) return null;
  const match = /Error\(Contract,\s*#(\d+)\)/.exec(String(text));
  if (!match) return null;
  const code = Number(match[1]);
  return ERROR_CODES[code] ?? `ContractError#${code}`;
}

/** Compare a decoded SpendReceipt against a parity vector's expectation. */
export function receiptMatches(receipt, expect) {
  return (
    typeof receipt.approved === "boolean" && receipt.approved === expect.approved &&
    receipt.reason === expect.reason &&
    receipt.spent_today === expect.spent_today &&
    receipt.daily_remaining === expect.daily_remaining &&
    receipt.day === expect.day
  );
}

export function loadParityVectors(path = PARITY_VECTORS_PATH) {
  return JSON.parse(fs.readFileSync(path, "utf8"));
}

/**
 * Run every shared parity vector through the deployed contract's pure
 * `evaluate_hypothetical` view by simulation (read-only, no signatures).
 * The vector's symbolic merchant labels are mapped to real testnet addresses.
 */
export async function runParityOnChain({ rpc, sourcePublicKey, contractId, labelToAddress, onResult }) {
  const doc = loadParityVectors();
  const mapLabel = (label) => labelToAddress[label] ?? labelToAddress.unknown;
  const failed = [];
  const results = [];
  for (const vector of doc.vectors) {
    const policyArg =
      vector.registered && vector.policy
        ? policyToScVal({ ...vector.policy, allowed_merchants: vector.policy.allowed_merchants.map(mapLabel) })
        : scv.option(null);
    const sim = await simulateCall({
      rpc,
      sourcePublicKey,
      contractId,
      method: "evaluate_hypothetical",
      args: [
        scv.bool(vector.paused),
        policyArg,
        scv.u64(vector.spent_day),
        scv.i128(vector.spent_today),
        scv.i128(vector.vault_balance),
        scv.u64(vector.now),
        scv.address(mapLabel(vector.request.merchant)),
        scv.i128(vector.request.amount),
      ],
    });
    let ok = false;
    let actual;
    if (vector.expect.error) {
      const errName = sim.ok ? null : parseContractError(sim.error);
      actual = { error: errName, raw: sim.ok ? "simulation succeeded" : sim.error };
      ok = !sim.ok && errName === vector.expect.error;
    } else if (sim.ok) {
      const receipt = spendReceiptFromNative(sim.native);
      actual = receipt;
      ok = receiptMatches(receipt, vector.expect);
    } else {
      actual = { error: sim.error };
    }
    if (ok) results.push({ id: vector.id, passed: true });
    else {
      failed.push({ id: vector.id, expected: vector.expect, actual });
      results.push({ id: vector.id, passed: false, actual });
    }
    if (typeof onResult === "function") onResult(vector.id, ok, actual);
  }
  return { total: doc.vectors.length, passed: doc.vectors.length - failed.length, failed, results };
}

export function agentStatus(policy, now) {
  if (!policy) return "unregistered";
  if (!policy.active) return "revoked";
  if (Number(policy.expires_at) !== 0 && now > Number(policy.expires_at)) return "expired";
  return "active";
}

/**
 * Scan an evidence object for anything that looks like a secret before it is
 * written to disk. Secrets must never reach evidence files, logs or git.
 * Returns a list of JSON paths that look unsafe (empty array = clean).
 */
export function findSecretLikePaths(value, path = "$") {
  const hits = [];
  if (value === null || value === undefined) return hits;
  if (typeof value === "string") {
    if (/(?<![A-Za-z0-9])S[A-Z2-7]{55}(?![A-Za-z0-9])/.test(value)) hits.push(`${path} (Stellar secret seed shape)`);
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(value)) hits.push(`${path} (PEM private key)`);
    return hits;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => hits.push(...findSecretLikePaths(item, `${path}[${i}]`)));
    return hits;
  }
  if (typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      if (/secret|seed|mnemonic/i.test(key)) {
        hits.push(`${path}.${key} (secret-like key name)`);
        continue;
      }
      hits.push(...findSecretLikePaths(item, `${path}.${key}`));
    }
  }
  return hits;
}

// ---------------------------------------------------------------------------
// Network helpers (Stellar testnet RPC)
// ---------------------------------------------------------------------------

export function createRpcServer(rpcUrl = TESTNET.rpcUrl) {
  return new StellarSdk.rpc.Server(rpcUrl);
}

export async function ledgerTime(rpc) {
  const now = Number((await retryRpc(() => rpc.getLatestLedger())).closeTime);
  if (!Number.isSafeInteger(now) || now <= 0) throw new Error("Missing ledger close time");
  return now;
}

export async function fundWithFriendbot(address, { friendbotUrl = TESTNET.friendbotUrl, fetchImpl = fetch } = {}) {
  const url = `${friendbotUrl}?addr=${encodeURIComponent(address)}`;
  const res = await fetchImpl(url, { signal: AbortSignal.timeout(30000) });
  const text = await res.text();
  if (res.ok) return { address, funded: true, already: false };
  if (/already exist|op_already_exists|account already funded|createAccount/i.test(text)) {
    return { address, funded: true, already: true };
  }
  throw new Error(`friendbot failed for ${address}: HTTP ${res.status} ${text.slice(0, 300)}`);
}

export async function waitForAccount(rpc, publicKey, { attempts = 24, delayMs = 2000 } = {}) {
  let lastError;
  for (let i = 0; i < attempts; i += 1) {
    try {
      return await rpc.getAccount(publicKey);
    } catch (err) {
      lastError = err;
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  throw new Error(`account ${publicKey} did not appear on testnet: ${lastError?.message ?? lastError}`);
}

/**
 * Retry a testnet RPC call on transient errors (the public testnet RPC frequently
 * answers "preflight queue full; retry later" or rate-limits under load).
 */
export async function retryRpc(fn, { attempts = 8, baseDelayMs = 1200, label = "rpc" } = {}) {
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      const message = String(err?.message ?? err);
      const transient = /queue full|retry later|try_again_later|rate limit|too many requests|\b429\b|timeout|timed out|ECONNRESET|socket hang up|temporarily unavailable|502|503|504/i.test(
        message,
      );
      if (!transient) throw err;
      const delay = Math.min(15000, baseDelayMs * 1.7 ** attempt) + Math.floor(Math.random() * 300);
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }
  throw new Error(`[${label}] RPC kept failing after ${attempts} attempts: ${lastError?.message ?? lastError}`);
}

/** Native XLM balance of a classic account via Horizon (0 if the account does not exist). */
export async function xlmBalanceOf(publicKey, { horizonUrl = TESTNET.horizonUrl, fetchImpl = fetch } = {}) {
  const res = await fetchImpl(`${horizonUrl}/accounts/${publicKey}`, { signal: AbortSignal.timeout(15000) });
  if (res.status === 404) return 0n;
  if (!res.ok) throw new Error(`horizon account lookup failed for ${publicKey}: HTTP ${res.status}`);
  const data = await res.json();
  const native = (data.balances || []).find((b) => b.asset_type === "native");
  return native ? baseUnitsFromXlm(native.balance) : 0n;
}

/**
 * Testnet storage rent is dynamic: creating a contract instance with a
 * 120-day TTL cost ~268–290 testnet XLM in recent runs (see README). Friendbot funds each account
 * with 10,000 testnet XLM only once, so when the owner needs more we fund throwaway
 * faucet accounts from Friendbot and forward 9,990 XLM each to the owner with a
 * classic payment. Faucet secrets live in memory only and are discarded.
 */
export async function collectTestnetXlm({
  rpc,
  recipient,
  targetBalanceStroops,
  horizonUrl = TESTNET.horizonUrl,
  maxFaucetAccounts = 12,
  fetchImpl = fetch,
  log = () => {},
}) {
  const horizon = new StellarSdk.Horizon.Server(horizonUrl);
  let balance = await xlmBalanceOf(recipient, { horizonUrl, fetchImpl });
  const faucetAccounts = [];
  while (balance < targetBalanceStroops && faucetAccounts.length < maxFaucetAccounts) {
    const faucet = Keypair.random();
    await fundWithFriendbot(faucet.publicKey(), { fetchImpl });
    await waitForAccount(rpc, faucet.publicKey());
    const account = await horizon.loadAccount(faucet.publicKey());
    const tx = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: TESTNET.networkPassphrase })
      .addOperation(Operation.payment({ destination: recipient, asset: StellarSdk.Asset.native(), amount: formatUnits(9990n * ONE_XLM) }))
      .setTimeout(60)
      .build();
    tx.sign(faucet);
    const submitted = await horizon.submitTransaction(tx);
    faucetAccounts.push({ faucet: faucet.publicKey(), hash: submitted.hash });
    log(`  faucet ${faucet.publicKey().slice(0, 10)}… forwarded 9,990 testnet XLM to the owner (tx ${submitted.hash.slice(0, 12)}…)`);
    balance = await xlmBalanceOf(recipient, { horizonUrl, fetchImpl });
  }
  if (balance < targetBalanceStroops) {
    throw new Error(`could not collect enough testnet XLM: have ${formatUnits(balance)} XLM, need ${formatUnits(targetBalanceStroops)} XLM`);
  }
  return { balance, faucetAccounts };
}

/** Decode a contract address from a transaction return value (ScVal). */
export function decodeContractId(scVal) {
  if (scVal === undefined || scVal === null) return null;
  try {
    return Address.fromScVal(scVal).toString();
  } catch {
    // fall through to native decoding
  }
  try {
    const native = scValToNative(scVal);
    if (typeof native === "string" && native.startsWith("C")) return native;
  } catch {
    // ignore
  }
  return null;
}

// Retry only an explicit deferral of the same envelope. A lost HTTP response
// may mean the transaction settled, so follow the locally computed ID.
export async function sendSigned(rpc, tx, label) {
  const hash = Buffer.from(tx.hash()).toString("hex");
  for (let i = 0; i < 6; i++) {
    let sent;
    try {
      sent = await rpc.sendTransaction(tx);
    } catch {
      break;
    }
    if (sent.hash !== hash || ["PENDING", "DUPLICATE"].includes(sent.status)) break;
    if (sent.status !== "TRY_AGAIN_LATER" || i === 5) {
      throw new Error(`[${label}] transaction ${hash}: ${sent.status}`);
    }
    await new Promise(resolve => setTimeout(resolve, 2000 + i * 1000));
  }
  let final;
  try {
    final = await retryRpc(() => rpc.pollTransaction(hash, { attempts: 45 }), { label, attempts: 3 });
  } catch {
    throw new Error(`[${label}] unconfirmed transaction ${hash}`);
  }
  if (final?.txHash !== hash || !Number.isSafeInteger(final.ledger) || final.ledger <= 0) {
    throw new Error(`[${label}] unconfirmed transaction ${hash}`);
  }
  if (final.status !== "SUCCESS") throw new Error(`[${label}] transaction ${hash}: ${final.status}`);
  return final;
}

export async function submitCall(rpc, assembled, label) {
  await assembled.sign();
  const final = await sendSigned(rpc, assembled.signed, label);
  if (!final.returnValue) throw new Error(`[${label}] missing return value for ${final.txHash}`);
  return { hash: final.txHash, ledger: final.ledger, result: assembled.options.parseResultXdr(final.returnValue) };
}

/** Build, simulate/prepare, sign, submit and poll a transaction with the given operations. */
export async function submitOps({
  rpc,
  sourceKeypair,
  operations,
  networkPassphrase = TESTNET.networkPassphrase,
  timeoutSeconds = 60,
  label = "transaction",
}) {
  const account = await retryRpc(() => rpc.getAccount(sourceKeypair.publicKey()), { label });
  let builder = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase }).setTimeout(timeoutSeconds);
  for (const op of operations) builder = builder.addOperation(op);
  const tx = builder.build();

  let preparedTx;
  try {
    preparedTx = await retryRpc(() => rpc.prepareTransaction(tx), { label });
    preparedTx.sign(sourceKeypair);
  } catch (err) {
    const message = String(err?.message ?? err);
    if (!/exceeds the maximum uint32 value/.test(message)) {
      throw new Error(`[${label}] simulation/prepare failed: ${message}`);
    }
    // Large resource fee (for example a WASM upload on testnet costs ~2,000 XLM in
    // rent): the classic transaction fee field is uint32, so — exactly like the
    // stellar CLI — we wrap the transaction in a fee-bump transaction whose outer
    // fee is int64 and covers the resource fee.
    preparedTx = await buildFeeBumpFallback({ rpc, tx, sourceKeypair, networkPassphrase, label });
  }

  const final = await sendSigned(rpc, preparedTx, label);
  return {
    hash: final.txHash,
    ledger: final.ledger,
    returnValue: final.returnValue,
    resultXdr: final.resultXdr,
    metrics: transactionMetrics(final),
  };
}

// SDK 17 exposes decoded XDR fields as properties. Instruction values are budgets.
function metric(value) {
  if (typeof value !== "number" && typeof value !== "bigint") return null;
  const n = Number(value);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

export function resourceBudgets(resources) {
  return {
    cpu_insns: metric(resources?.instructions),
    read_bytes: metric(resources?.diskReadBytes),
    write_bytes: metric(resources?.writeBytes),
  };
}

export function transactionMetrics({ resultXdr, envelopeXdr }) {
  const inner = envelopeXdr?.v1 ?? envelopeXdr?.feeBump?.tx?.innerTx?.v1;
  return {
    fee_charged_stroops: metric(resultXdr?.feeCharged),
    ...resourceBudgets(inner?.tx?.ext?.sorobanData?.resources),
  };
}

/** Fee-bump wrapper for Soroban transactions whose resource fee exceeds the uint32 fee cap. */
async function buildFeeBumpFallback({ rpc, tx, sourceKeypair, networkPassphrase, label }) {
  const sim = await retryRpc(() => rpc.simulateTransaction(tx), { label });
  if (StellarSdk.rpc.Api.isSimulationError(sim)) {
    throw new Error(`[${label}] simulation failed: ${sim.error}`);
  }
  // Merges simulation auth entries and attaches SorobanTransactionData (with resourceFee).
  const assembledBuilder = StellarSdk.rpc.assembleTransaction(tx, sim);
  const realData = assembledBuilder.sorobanData;
  const zeroFeeData = new SorobanDataBuilder(realData).setResourceFee(0).build();
  // Build the inner transaction with the resource fee zeroed: its fee field stays
  // at the classic inclusion fee, which fits uint32.
  assembledBuilder.sorobanData = zeroFeeData;
  const inner = assembledBuilder.build();
  const envelope = inner.toEnvelope();
  envelope.value.tx.ext = xdr.TransactionExt.sorobanData(realData);
  const patchedInner = new Transaction(envelope, networkPassphrase);
  patchedInner.sign(sourceKeypair);
  const feeBump = TransactionBuilder.buildFeeBumpTransaction(sourceKeypair, BASE_FEE, patchedInner, networkPassphrase);
  feeBump.sign(sourceKeypair);
  return feeBump;
}


/** Invoke a contract function and wait for the transaction to succeed. */
export async function invokeContract({ rpc, sourceKeypair, contractId, method, args = [], label, networkPassphrase }) {
  const contract = new Contract(contractId);
  return submitOps({
    rpc,
    sourceKeypair,
    operations: [contract.call(method, ...args)],
    label: label ?? `${method}`,
    networkPassphrase,
  });
}

/** Simulate a read-only contract call (no signature, no state change). */
export async function simulateCall({ rpc, sourcePublicKey, contractId, method, args = [], networkPassphrase = TESTNET.networkPassphrase }) {
  const account = await retryRpc(() => rpc.getAccount(sourcePublicKey), { label: `simulate ${method}` });
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await retryRpc(() => rpc.simulateTransaction(tx), { label: `simulate ${method}` });
  if (StellarSdk.rpc.Api.isSimulationError(sim)) {
    return { ok: false, error: sim.error, raw: sim };
  }
  const retval = sim.result?.retval;
  return { ok: true, native: retval === undefined ? undefined : scValToNative(retval), retval };
}

/** Estimate each operation immediately before it runs. A first-time WASM
 * upload must already exist on the ledger to simulate its constructor. */
export async function deployContract({
  rpc, ownerKeypair, wasm, constructorArgs = [], networkPassphrase = TESTNET.networkPassphrase,
  salt = crypto.randomBytes(32), reserve = null, log = () => {},
}) {
  const wasmHash = Uint8Array.from(crypto.createHash("sha256").update(wasm).digest());
  const recipient = ownerKeypair.publicKey();
  async function execute(operation, label) {
    if (reserve !== null) {
      const source = await retryRpc(() => rpc.getAccount(recipient), { label });
      const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase })
        .addOperation(operation).setTimeout(60).build();
      const sim = await retryRpc(() => rpc.simulateTransaction(tx), { label });
      if (StellarSdk.rpc.Api.isSimulationError(sim)) throw new Error(`[${label}] fee estimate failed: ${sim.error}`);
      const fee = BigInt(sim.minResourceFee);
      log(`${label} estimated resource fee: ${formatUnits(fee)} test XLM`);
      await collectTestnetXlm({ rpc, recipient, targetBalanceStroops: fee + reserve, log });
    }
    return submitOps({ rpc, sourceKeypair: ownerKeypair, operations: [operation], networkPassphrase, label });
  }
  const upload = await execute(Operation.uploadContractWasm({ wasm }), "upload WASM");
  const create = await execute(Operation.createCustomContract({
    address: Address.fromString(recipient), wasmHash, salt, constructorArgs,
  }), "create contract");
  const contractId = decodeContractId(create.returnValue);
  if (!contractId) {
    throw new Error("contract was created but its address could not be decoded from the return value");
  }
  return {
    contractId,
    wasmHashHex: Buffer.from(wasmHash).toString("hex"),
    uploadHash: upload.hash,
    uploadLedger: upload.ledger,
    createHash: create.hash,
    createLedger: create.ledger,
  };
}

// ---------------------------------------------------------------------------
// Contract argument builders
// ---------------------------------------------------------------------------

export const scv = {
  address: (address) => Address.fromString(String(address)).toScVal(),
  i128: (value) => nativeToScVal(BigInt(value), { type: "i128" }),
  u64: (value) => nativeToScVal(BigInt(value), { type: "u64" }),
  u32: (value) => nativeToScVal(Number(value), { type: "u32" }),
  bool: (value) => nativeToScVal(Boolean(value)),
  option: (value) => (value === null || value === undefined ? xdr.ScVal.scvVoid() : value),
  policy: (policy) => policyToScVal(policy),
};
