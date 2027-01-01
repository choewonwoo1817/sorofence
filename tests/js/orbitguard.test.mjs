import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as StellarSdk from "@stellar/stellar-sdk";
import * as og from "../../scripts/lib/orbitguard.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

test("current rehearsal source digests reject line endings that Git would change", async (t) => {
  const { currentSourceDigests } = await import("../../scripts/verify-registry-immune-onchain.mjs");
  const expected = currentSourceDigests(ROOT);
  assert.deepEqual(expected, JSON.parse(fs.readFileSync(path.join(ROOT, "deploy/release.json"))).source_inputs_sha256);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sorofence-eol-"));
  t.after(() => {
    assert.equal(path.dirname(path.resolve(dir)), path.resolve(os.tmpdir()));
    assert.ok(path.basename(dir).startsWith("sorofence-eol-"));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  for (const name of Object.keys(expected)) {
    const dest = path.join(dir, name);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(ROOT, name), dest);
  }
  assert.deepEqual(currentSourceDigests(dir), expected);
  const changed = path.join(dir, "contracts/orbitguard-policy/src/lib.rs");
  fs.writeFileSync(changed, fs.readFileSync(changed, "utf8").replaceAll("\n", "\r\n"));
  assert.throws(() => currentSourceDigests(dir), /Normalize .* to LF and rebuild/);
});

test("baseUnitsFromXlm and formatUnits round-trip exactly", () => {
  assert.equal(og.baseUnitsFromXlm("1"), 10_000_000n);
  assert.equal(og.baseUnitsFromXlm("1.5"), 15_000_000n);
  assert.equal(og.baseUnitsFromXlm("0.0000001"), 1n);
  assert.equal(og.baseUnitsFromXlm("100"), 1_000_000_000n);
  assert.equal(og.baseUnitsFromXlm("-2.25"), -22_500_000n);
  assert.equal(og.baseUnitsFromXlm("12.3456789"), 123_456_789n);

  assert.equal(og.formatUnits(15_000_000n), "1.5");
  assert.equal(og.formatUnits(1n), "0.0000001");
  assert.equal(og.formatUnits(0n), "0");
  assert.equal(og.formatUnits(100_000_000n), "10");
  assert.equal(og.formatUnits(-22_500_000n), "-2.25");
  assert.equal(og.formatUnits(og.baseUnitsFromXlm("78.5")), "78.5");

  assert.throws(() => og.baseUnitsFromXlm("1.12345678"), /more than 7 decimal places/);
  assert.throws(() => og.baseUnitsFromXlm("abc"), /invalid decimal amount/);
});

test("DENY_REASONS and ERROR_CODES match the Rust contract enums exactly", () => {
  const source = fs.readFileSync(path.join(ROOT, "contracts/orbitguard-policy/src/types.rs"), "utf8");

  const denyBlock = /pub enum DenyReason \{([\s\S]*?)\}/.exec(source);
  assert.ok(denyBlock, "DenyReason enum not found in types.rs");
  const denyVariants = [...denyBlock[1].matchAll(/^\s*([A-Za-z0-9_]+)\s*=\s*(\d+),/gm)].map((m) => ({ name: m[1], code: Number(m[2]) }));
  assert.deepEqual(denyVariants.map((v) => v.name), [...og.DENY_REASONS]);
  denyVariants.forEach((v, index) => assert.equal(v.code, index));

  const errorBlock = /pub enum Error \{([\s\S]*?)\}/.exec(source);
  assert.ok(errorBlock, "Error enum not found in types.rs");
  const errorVariants = [...errorBlock[1].matchAll(/^\s*([A-Za-z0-9_]+)\s*=\s*(\d+),/gm)].map((m) => ({ name: m[1], code: Number(m[2]) }));
  for (const variant of errorVariants) {
    assert.equal(og.ERROR_CODES[variant.code], variant.name);
  }
  assert.equal(Object.keys(og.ERROR_CODES).length, errorVariants.length);
});

test("policyToScVal encodes the Policy struct in canonical key order and decodes back", () => {
  const merchant = StellarSdk.Keypair.random().publicKey();
  const policy = {
    active: true,
    per_tx_limit: "50000000",
    daily_limit: "100000000",
    allowed_merchants: [merchant],
    expires_at: 1797200000,
  };
  const scVal = og.policyToScVal(policy);
  const keys = scVal.value.map((entry) => entry.key.value.toString());
  assert.deepEqual(keys, ["active", "allowed_merchants", "daily_limit", "expires_at", "per_tx_limit"]);
  // Sorted order is what the host requires for ScMap keys.
  assert.deepEqual(keys, [...keys].sort());

  const native = StellarSdk.scValToNative(scVal);
  assert.equal(native.active, true);
  assert.equal(native.per_tx_limit, 50000000n);
  assert.equal(native.daily_limit, 100000000n);
  assert.equal(native.expires_at, 1797200000n);
  assert.deepEqual(native.allowed_merchants, [merchant]);

  const decoded = og.policyFromNative(native);
  assert.deepEqual(decoded, policy);
});

test("policyToScVal handles an empty merchant allowlist", () => {
  const scVal = og.policyToScVal({ active: false, per_tx_limit: "1", daily_limit: "2", allowed_merchants: [], expires_at: 0 });
  const native = StellarSdk.scValToNative(scVal);
  assert.deepEqual(native.allowed_merchants, []);
  assert.equal(native.active, false);
});

test("spendReceiptFromNative preserves SDK integers and checks the receipt fields", () => {
  const { scValToNative } = StellarSdk;
  const max = (1n << 127n) - 1n;
  const native = {
    approved: scValToNative(og.scv.bool(true)),
    reason: scValToNative(og.scv.u32(0)),
    spent_today: scValToNative(og.scv.i128(max)),
    daily_remaining: scValToNative(og.scv.i128(0n)),
    day: scValToNative(og.scv.u64(20800)),
  };
  const actual = og.spendReceiptFromNative(native);
  assert.equal(actual.spent_today, String(max));
  for (const patch of [
    { approved: "false" }, { approved: false }, { reason: 5 }, { reason: null },
    { reason: 26, approved: false }, { spent_today: 0.5 }, { spent_today: max + 1n },
    { daily_remaining: -1n }, { day: undefined }, { day: 1n << 53n },
  ]) {
    assert.throws(() => og.spendReceiptFromNative({ ...native, ...patch }), /SpendReceipt/);
  }
  assert.equal(og.receiptMatches(actual, { ...actual, approved: "true" }), false);
  assert.equal(og.receiptMatches(actual, { ...actual, day: "20800" }), false);
});

test("spendReceiptFromNative round-trips all recorded owner receipts through SDK values", () => {
  const evidence = JSON.parse(fs.readFileSync(path.join(ROOT, "deploy/testnet-evidence.json"), "utf8"));
  const rows = evidence.transactions.filter(tx => tx.kind === "spend");
  assert.equal(rows.length, 13);
  const { scValToNative } = StellarSdk;
  for (const tx of rows) {
    const receipt = og.spendReceiptFromNative({
      approved: scValToNative(og.scv.bool(tx.approved)),
      reason: scValToNative(og.scv.u32(og.DENY_REASONS.indexOf(tx.reason))),
      day: scValToNative(og.scv.u64(tx.day)),
      spent_today: scValToNative(og.scv.i128(tx.spent_today)),
      daily_remaining: scValToNative(og.scv.i128(tx.daily_remaining)),
    });
    assert.ok(og.receiptMatches(receipt, tx), tx.label);
  }
});

test("rehearsalOutcome labels only observed capability decisions and contract results", async () => {
  const { rehearsalOutcome: outcome } = await import("../../scripts/verify-capability-onchain.mjs");
  const denied = { approved: false, reason: 5, spent_today: 0n, daily_remaining: 100n, day: 1n };
  assert.equal(outcome("spend", denied, "MerchantNotAllowed"), "DENIED:MerchantNotAllowed");
  assert.throws(() => outcome("spend", denied, "AgentQuarantined"), /Expected/);
  assert.throws(() => outcome("spend", null, "None"), /SpendReceipt/);
  const approved = { ...denied, approved: true, reason: 0 };
  assert.equal(outcome("spend_with_capability", approved, "None"), "APPROVED");
  assert.throws(() => outcome("spend", approved, "MerchantNotAllowed"), /Expected/);
  const cap = { active: true, max_amount: 2n * og.ONE_XLM };
  assert.equal(outcome("delegate_capability", cap, undefined, cap.max_amount), "DELEGATED (2 XLM)");
  assert.throws(() => outcome("register_capability", cap, undefined, og.ONE_XLM), /Unexpected/);
  assert.equal(outcome("enable_delegation", { max_depth: 2 }), "ENABLED (depth<=2)");
  assert.equal(outcome("revoke_capability", StellarSdk.scValToNative(StellarSdk.xdr.ScVal.scvVoid())), "ROOT REVOKED");
  const state = { max_consecutive_denials: 2, consecutive_denials: 0, quarantined: false };
  assert.equal(outcome("configure_circuit_breaker", state), "ARMED (max=2)");
  assert.equal(outcome("clear_quarantine", state), "QUARANTINE CLEARED");
  assert.throws(() => outcome("clear_quarantine", { ...state, quarantined: true }), /Unexpected/);
});

test("spendReceiptFromNative maps reason codes to names", () => {
  const native = { approved: false, reason: 5, spent_today: 45000000n, daily_remaining: 55000000n, day: 20800n };
  const receipt = og.spendReceiptFromNative(native);
  assert.deepEqual(receipt, {
    approved: false,
    reason: "MerchantNotAllowed",
    spent_today: "45000000",
    daily_remaining: "55000000",
    day: 20800,
  });
  const approved = og.spendReceiptFromNative({ approved: true, reason: 0, spent_today: 1n, daily_remaining: 2n, day: 1n });
  assert.equal(approved.reason, "None");
  assert.throws(() => og.spendReceiptFromNative(null), /SpendReceipt/);
});

test("parseContractError extracts typed errors from HostError strings", () => {
  assert.equal(og.parseContractError("HostError: Error(Contract, #1)"), "InvalidAmount");
  assert.equal(og.parseContractError("HostError: Error(Contract, #4)\nEvent log..."), "AgentNotFound");
  assert.equal(og.parseContractError("HostError: Error(Contract, #2)"), "InvalidPolicy");
  assert.equal(og.parseContractError("HostError: Error(Contract, #99)"), "ContractError#99");
  assert.equal(og.parseContractError("some other error"), null);
  assert.equal(og.parseContractError(null), null);
});

test("receiptMatches compares every field of a parity vector expectation", () => {
  const doc = og.loadParityVectors();
  assert.ok(doc.vectors.length >= 26);
  const vector = doc.vectors.find((v) => v.id === "approved_within_limits");
  assert.ok(vector);
  const receipt = {
    approved: vector.expect.approved,
    reason: vector.expect.reason,
    spent_today: vector.expect.spent_today,
    daily_remaining: vector.expect.daily_remaining,
    day: vector.expect.day,
  };
  assert.equal(og.receiptMatches(receipt, vector.expect), true);
  assert.equal(og.receiptMatches({ ...receipt, reason: "MerchantNotAllowed" }, vector.expect), false);
  assert.equal(og.receiptMatches({ ...receipt, daily_remaining: "1" }, vector.expect), false);
  assert.equal(og.receiptMatches({ ...receipt, day: 1 }, vector.expect), false);
});

test("agentStatus mirrors the contract's active/revoked/expired semantics", () => {
  const now = 1000;
  assert.equal(og.agentStatus(null, now), "unregistered");
  assert.equal(og.agentStatus({ active: true, expires_at: 0 }, now), "active");
  assert.equal(og.agentStatus({ active: false, expires_at: 0 }, now), "revoked");
  assert.equal(og.agentStatus({ active: true, expires_at: 1000 }, now), "active");
  assert.equal(og.agentStatus({ active: true, expires_at: 999 }, now), "expired");
});

test("findSecretLikePaths flags seeds, PEM keys and secret-named fields but not public data", () => {
  const publicEvidence = {
    contract_id: "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
    accounts: { owner: StellarSdk.Keypair.random().publicKey() },
    transactions: [{ hash: "a".repeat(64) }],
  };
  assert.deepEqual(og.findSecretLikePaths(publicEvidence), []);

  const fakeSeed = "S" + "A".repeat(55);
  const hits = og.findSecretLikePaths({
    accounts: { owner: fakeSeed },
    nested: [{ pem: "-----BEGIN PRIVATE KEY-----" }],
    wallet_secret: "whatever",
  });
  assert.equal(hits.length, 3);
  assert.ok(hits.some((h) => h.includes("owner")));
  assert.ok(hits.some((h) => h.includes("pem")));
  assert.ok(hits.some((h) => h.includes("wallet_secret")));
});

test("testnet constants are the documented Stellar testnet values", () => {
  assert.equal(og.TESTNET.networkPassphrase, "Test SDF Network ; September 2015");
  assert.equal(og.TESTNET.rpcUrl, "https://soroban-testnet.stellar.org");
  assert.equal(og.NATIVE_SAC_TESTNET, "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC");
  assert.equal(og.DECIMALS, 7);
});

test("committed submission evidence meets PENDING_USER_DEPLOY or DEPLOYED invariants", (t) => {
  const evidence = JSON.parse(fs.readFileSync(path.join(ROOT, "deploy/testnet-evidence.json"), "utf8"));
  assert.ok(["PENDING_USER_DEPLOY", "DEPLOYED"].includes(evidence.status), evidence.status);
  if (evidence.status === "PENDING_USER_DEPLOY") {
    assert.equal(evidence.contract_id, null);
    assert.deepEqual(evidence.transactions, []);
  } else {
    assert.match(evidence.contract_id, /^C[A-Z2-7]{55}$/);
    assert.ok(Array.isArray(evidence.transactions) && evidence.transactions.length > 0);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sorofence-evidence-"));
    const file = path.join(dir, "sample.json");
    t.after(() => {
      fs.rmSync(file, { force: true });
      fs.rmdirSync(dir);
    });
    for (const [change, expected] of [
      [d => { delete d.transactions[0].ledger; }, /Invalid or duplicate transaction/],
      [d => { d.transactions[1].hash = d.transactions[0].hash; }, /Invalid or duplicate transaction/],
      [d => { d.transactions.find(tx => tx.kind === "spend").approved = "false"; }, /Invalid spend/],
      [d => { d.snapshot.stats.total_spent = "0"; }, /Spend totals differ/],
      [d => { d.contract.token = ""; }, /native XLM token/],
    ]) {
      const sample = structuredClone(evidence);
      change(sample);
      fs.writeFileSync(file, JSON.stringify(sample));
      const result = spawnSync(process.execPath, [
        path.join(ROOT, "scripts/verify-testnet.mjs"), "--evidence", file, "--rpc", "http://127.0.0.1:1",
      ], { encoding: "utf8", timeout: 30000 });
      assert.ifError(result.error);
      assert.equal(result.status, 2, result.stderr);
      assert.match(result.stderr, expected);
    }
  }
  assert.deepEqual(og.findSecretLikePaths(evidence), []);
});

test("rehearsal evidence (if present) is secret-free and labelled as rehearsal", () => {
  const rehearsalPath = path.join(ROOT, "deploy/rehearsal-evidence.json");
  if (!fs.existsSync(rehearsalPath)) return;
  const evidence = JSON.parse(fs.readFileSync(rehearsalPath, "utf8"));
  assert.equal(evidence.kind, "rehearsal");
  assert.equal(evidence.status, "DEPLOYED");
  assert.deepEqual(og.findSecretLikePaths(evidence), []);
  assert.match(evidence.notes, /ephemeral/i);
  assert.ok(evidence.contract_id.startsWith("C"));
  assert.ok(evidence.transactions.length > 0);
  assert.equal(evidence.parity.passed, evidence.parity.total);
  assert.equal(evidence.verification.ok, true);
});

test("owner-XDR rehearsal evidence (if present) is secret-free and proves paused round trip", () => {
  const evidencePath = path.join(ROOT, "deploy/owner-xdr-rehearsal.json");
  if (!fs.existsSync(evidencePath)) return;
  const evidence = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
  assert.equal(evidence.kind, "owner-xdr-rehearsal");
  assert.equal(evidence.status, "VERIFIED");
  assert.equal(evidence.schema, "orbitguard.owner-xdr-rehearsal.v1");
  assert.deepEqual(og.findSecretLikePaths(evidence), []);
  assert.match(evidence.contract_id, /^C[A-Z2-7]{55}$/);
  assert.match(evidence.owner, /^G[A-Z2-7]{55}$/);
  assert.doesNotThrow(() => StellarSdk.Address.fromString(evidence.contract_id));
  assert.doesNotThrow(() => StellarSdk.Address.fromString(evidence.owner));
  assert.equal(evidence.verification.ok, true);
  assert.ok(evidence.checks.every((c) => c.ok === true));
  assert.equal(evidence.non_owner_check.http_status, 403);
  assert.equal(evidence.non_owner_check.code, "not_vault_owner");

  assert.equal(evidence.actions.length, 2);
  const [pause, resume] = evidence.actions;
  assert.deepEqual(pause.params, { paused: true });
  assert.equal(pause.paused_before, false);
  assert.equal(pause.paused_after, true);
  assert.deepEqual(resume.params, { paused: false });
  assert.equal(resume.paused_before, true);
  assert.equal(resume.paused_after, false);
  for (const action of evidence.actions) {
    assert.equal(action.status, "SUCCESS");
    assert.equal(action.method, "set_paused");
    assert.equal(action.unsigned_xdr_signatures, 0);
    assert.match(action.tx_hash, /^[0-9a-f]{64}$/);
    assert.match(action.unsigned_xdr_sha256, /^[0-9a-f]{64}$/);
    assert.equal(action.signer, evidence.owner);
  }
});

test("proof generators require explicit deployment and isolate each run", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sorofence-proof-"));
  try {
    for (const args of [[], ["--live"], ["--help"], ["--deploy-testnet", "extra"]]) {
      assert.throws(() => og.proofRunDirectory(root, args), /--deploy-testnet/);
    }
    assert.throws(() => og.proofRunDirectory(root, ["--deploy-testnet", "--help"], { allowWasm: true }));
    assert.deepEqual(fs.readdirSync(root), []);
    const first = og.proofRunDirectory(root, ["--deploy-testnet"]);
    const second = og.proofRunDirectory(root, ["--deploy-testnet", "policy.wasm"], { allowWasm: true });
    assert.notEqual(first, second);
    for (const dir of [first, second]) {
      assert.equal(path.dirname(dir), path.join(root, "output"));
      assert.deepEqual(fs.readdirSync(dir), []);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("every versioned Testnet generator stops before deployment by default", () => {
  const scripts = path.join(ROOT, "scripts");
  const names = fs.readdirSync(scripts).filter(name => /^verify-.+-onchain[.]mjs$/.test(name));
  assert.equal(names.length, 6);
  for (const name of names) {
    const result = spawnSync(process.execPath, [path.join(scripts, name)], {
      encoding: "utf8", timeout: 15000,
    });
    assert.equal(result.status, 1, name);
    assert.match(result.stderr, /Pass --deploy-testnet/, name);
    assert.equal(result.stdout, "", name);
  }
});

test("owner rehearsal defaults to reading and never replaces a previous report", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sorofence-owner-"));
  try {
    const script = path.join(ROOT, "scripts/verify-owner-xdr.mjs");
    const run = (...args) => spawnSync(process.execPath, [script, ...args], { encoding: "utf8", timeout: 15000 });
    const file = path.join(dir, "report.json");
    fs.writeFileSync(file, "{}");
    const read = run("--evidence", file);
    assert.equal(read.status, 1);
    assert.match(read.stderr, /Expected two verified Testnet owner rehearsal actions/);
    const write = run("--deploy-testnet", "--wasm", file, "--evidence", file);
    assert.equal(write.status, 1);
    assert.match(write.stderr, /Existing files are never replaced/);
    assert.equal(fs.readFileSync(file, "utf8"), "{}");
    const missing = run("--wasm", file);
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /--wasm requires --deploy-testnet/);
    assert.deepEqual(fs.readdirSync(dir), ["report.json"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("x402 session help and missing deployment consent leave the submitted receipts intact", () => {
  const script = path.join(ROOT, "scripts/x402-live-session.mjs");
  const receipt = path.join(ROOT, "deploy/x402-session-evidence.json");
  const before = fs.readFileSync(receipt);
  for (const args of [[], ["--help"], ["--no-server"]]) {
    const result = spawnSync(process.execPath, [script, ...args], { encoding: "utf8", timeout: 15000 });
    assert.equal(result.status, args.includes("--help") ? 0 : 1);
    assert.match(result.stdout + result.stderr, /--deploy-testnet/);
    assert.deepEqual(fs.readFileSync(receipt), before);
  }
});

test("deployment requires one explicit mode and preserves existing reports", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sorofence-deploy-"));
  try {
    const script = path.join(ROOT, "scripts/deploy-testnet.mjs");
    const existing = path.join(dir, "receipt.json");
    fs.writeFileSync(existing, "{}");
    const missing = path.join(dir, "missing.json");
    const deploy = "--deploy-testnet";
    const cases = [
      [[], /require --deploy-testnet/],
      [[deploy], /exactly one/],
      [[deploy, "--rehearsal", "--from-env"], /exactly one/],
      [[deploy, "--keys-file", "--rehearsal"], /Expected a path/],
      [[deploy, "--rehearsal", "--evidence", existing], /never replaced/],
      [[deploy, "--keys-file", missing, "--wasm", existing], /Cannot read the requested/],
    ];
    for (const [args, message] of cases) {
      const result = spawnSync(process.execPath, [script, ...args], { cwd: dir, encoding: "utf8", timeout: 15000 });
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, message);
      assert.ok(!result.stderr.includes(dir));
    }
    assert.equal(fs.readFileSync(existing, "utf8"), "{}");
    assert.deepEqual(fs.readdirSync(dir), ["receipt.json"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Registry separates authorization observations from the submitted transactions", async () => {
  const authorizationObservation = (error) => og.authorizationObservation(error, 23);
  const trial = JSON.parse(fs.readFileSync(path.join(ROOT, "deploy/registry-immune-onchain-proof.json"), "utf8"));
  const recorded = trial.cross_contract_assertions.org_c_smart_account_rejected;
  assert.equal(trial.steps.length, 5);
  assert.ok(trial.steps.every((step) => step.id !== recorded.id));
  assert.deepEqual(authorizationObservation(recorded.error), {
    error: "HostError: Error(Auth, InvalidAction)", expected_code_observed: false,
  });
  assert.equal(authorizationObservation(recorded.error + "\ntrace: Error(Contract, #23)").expected_code_observed, false);
  assert.equal(authorizationObservation("Error(Contract, #23)").expected_code_observed, true);
  for (const error of [null, "", "RPC unavailable", "Error(Contract, #2)", "Error(Budget, ExceededLimit)"]) {
    assert.throws(() => authorizationObservation(error), /Unexpected authorization/);
  }
});

test("authorization simulations preserve SDK diagnostics without inferring the rejection reason", () => {
  const { xdr } = StellarSdk;
  const event = new xdr.DiagnosticEvent({
    inSuccessfulContractCall: false,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: null,
      type: xdr.ContractEventType.diagnostic,
      body: xdr.ContractEventBody.v0(new xdr.ContractEventV0({
        topics: [],
        data: StellarSdk.nativeToScVal("nested Error(Contract, #23)"),
      })),
    }),
  });
  const sim = {
    error: "HostError: Error(Auth, InvalidAction)\ntrace: Error(Contract, #23)",
    latestLedger: 123,
    events: [event],
  };
  const saved = og.authorizationSimulationObservation(sim, 23);
  assert.equal(saved.expected_code_observed, false);
  assert.equal(saved.error, "HostError: Error(Auth, InvalidAction)");
  assert.equal(saved.diagnostic_error, sim.error);
  assert.equal(saved.latest_ledger, 123);
  assert.equal(saved.diagnostic_events_xdr.length, 1);
  assert.equal(xdr.DiagnosticEvent.fromXDR(saved.diagnostic_events_xdr[0], "base64").toXDR("base64"), event.toXDR("base64"));
  assert.deepEqual(og.authorizationSimulationObservation({ ...sim, events: [] }, 23).diagnostic_events_xdr, []);
  for (const invalid of [{ ...sim, latestLedger: 0 }, { ...sim, events: undefined }, { ...sim, events: [{}] }]) {
    assert.throws(() => og.authorizationSimulationObservation(invalid, 23), /diagnostic/);
  }
});

test("Registry requires a decoded negative Org B receipt with the registry reason", async () => {
  const { assertOrgBDenial } = await import("../../scripts/verify-registry-immune-onchain.mjs");
  const encoded = StellarSdk.nativeToScVal({ approved: false, reason: 10 }, {
    type: { approved: ["symbol", "bool"], reason: ["symbol", "u32"] },
  });
  assertOrgBDenial(StellarSdk.scValToNative(encoded));
  assertOrgBDenial({ approved: false, reason: [10] });
  for (const receipt of [null, { reason: 10 }, { approved: true, reason: 10 },
    { approved: false, reason: 8 }, { approved: false, reason: [10, 8] }]) {
    assert.throws(() => assertOrgBDenial(receipt), /Expected Org B/);
  }
});

test("SDK resource budgets and charged fees remain distinct and preserve zero", async () => {
  const { extractSimMetrics } = await import("../../scripts/verify-capability-onchain.mjs");
  const transactionData = new StellarSdk.SorobanDataBuilder().setResources(3400247, 0, 2868);
  const budgets = { cpu_insns: 3400247, read_bytes: 0, write_bytes: 2868 };
  assert.deepEqual(extractSimMetrics({ transactionData, minResourceFee: "2313952" }), {
    ...budgets, min_resource_fee_stroops: 2313952,
  });
  const v1 = { tx: { ext: { sorobanData: transactionData.build() } } };
  for (const envelopeXdr of [{ v1 }, { feeBump: { tx: { innerTx: { v1 } } } }]) {
    assert.deepEqual(og.transactionMetrics({ envelopeXdr, resultXdr: { feeCharged: 2010247n } }), {
      ...budgets, fee_charged_stroops: 2010247,
    });
  }
  assert.deepEqual(og.transactionMetrics({ resultXdr: { feeCharged: 2n ** 60n } }), {
    cpu_insns: null, read_bytes: null, write_bytes: null, fee_charged_stroops: null,
  });
});

test("Canary and passkey authorization simulations keep unconfirmed reasons separate", () => {
  for (const [file, account, codes] of [
    ["canary", "smart_account", [13, 9]], ["passkey", "smart_account_v2", [22, 9]],
  ]) {
    const data = JSON.parse(fs.readFileSync(path.join(ROOT, "deploy", file + "-onchain-proof.json"), "utf8"));
    const simulations = data[account].rejected_simulations;
    assert.equal(simulations.length, codes.length);
    for (const [i, sim] of simulations.entries()) {
      assert.ok(sim.expected.includes("(#" + codes[i] + ")"));
      assert.equal(og.authorizationObservation(sim.error, codes[i]).expected_code_observed, false);
      assert.equal(og.authorizationObservation("Error(Contract, #" + codes[i] + ")", codes[i]).expected_code_observed, true);
      assert.throws(() => og.authorizationObservation("Error(Contract, #2)", codes[i]));
    }
  }
});

test("Canary and passkey step labels require the corresponding policy return value", () => {
  const { nativeToScVal, xdr } = StellarSdk;
  const observe = (method, returnValue, args = []) => og.policyObservation(method, args, { returnValue, ledger: 10 });
  const state = (quarantined) => nativeToScVal({ quarantined }, { type: { quarantined: ["symbol", "bool"] } });
  assert.equal(observe("clear_quarantine", state(false)).outcome, "QUARANTINE_CLEARED");
  assert.equal(observe("guardian_quarantine", state(true)).outcome, "GUARDIAN_QUARANTINED");
  assert.throws(() => observe("clear_quarantine", state(true)));
  assert.throws(() => observe("guardian_quarantine", state(false)));
  assert.equal(observe("cancel_upgrade", xdr.ScVal.scvVoid()).outcome, "UPGRADE_CANCELLED");
  assert.throws(() => observe("cancel_upgrade", undefined));
  assert.throws(() => observe("set_guardian", nativeToScVal(false)));
  const delay = nativeToScVal(100, { type: "u32" });
  assert.equal(observe("configure_upgrade_timelock", delay, [delay]).outcome, "TIMELOCK_100_LEDGERS");
  assert.throws(() => observe("configure_upgrade_timelock", nativeToScVal(99), [delay]));
  for (const method of ["configure_cosigner", "schedule_upgrade", "register_capability",
    "register_canary_capability", "spend_guarded", "spend_with_capability"]) {
    assert.throws(() => observe(method, xdr.ScVal.scvVoid()));
  }
});

test("Private budget requires exact payment, cumulative spend and final vault totals", async () => {
  const { summarizeReceipt, checkFinalState } = await import("../../scripts/verify-private-budget-onchain.mjs");
  const data = JSON.parse(fs.readFileSync(path.join(ROOT, "deploy/private-budget-onchain-proof.json"), "utf8"));
  const receipts = data.steps.filter((s) => s.receipt).map((s) => s.receipt);
  assert.equal(receipts.length, 5);
  const unit = 1_000_000n;
  let spent = 0;
  for (const [index, receipt] of receipts.entries()) {
    const units = [40, 50, 0, 10, 0][index];
    spent += units;
    const amount = BigInt(units) * unit;
    const raw = { ...receipt, reason: receipt.reason_code, amount_stroops: BigInt(receipt.amount_stroops) };
    assert.deepEqual(summarizeReceipt(raw, amount, spent), receipt);
    assert.throws(() => summarizeReceipt({ ...raw, approved: String(raw.approved) }, amount, spent));
    assert.throws(() => summarizeReceipt({ ...raw, reason: 99 }, amount, spent));
    assert.throws(() => summarizeReceipt(raw, amount, spent + 1));
    assert.throws(() => summarizeReceipt(raw, amount + 1n, spent));
  }
  const hex = data.demo_scenario.limit_commitment_hex;
  const policy = { active: true, limit_commitment: Buffer.from(hex, "hex"), unit_stroops: unit };
  const stats = { approved: 3n, denied: 2n, zk_proofs_verified: 3n, total_spent_stroops: 100n * unit };
  const balance = BigInt(data.final_state.vault_balance_stroops);
  checkFinalState(policy, stats, balance, hex, unit);
  assert.throws(() => checkFinalState(policy, stats, balance - 1n, hex, unit));
  assert.throws(() => checkFinalState(policy, { ...stats, denied: 1n }, balance, hex, unit));
  assert.throws(() => checkFinalState({ ...policy, daily_limit: 100 }, stats, balance, hex, unit));
});

test("proof generation follows the signed hash after an interrupted submission", async () => {
  const hash = "12".repeat(32);
  const tx = { hash: () => Buffer.from(hash, "hex") };
  let sends = 0;
  let signs = 0;
  const result = { status: "SUCCESS", txHash: hash, ledger: 123, returnValue: og.scv.bool(true) };
  const rpc = {
    async sendTransaction() { sends++; throw Error("timeout"); },
    async pollTransaction(id) { assert.equal(id, hash); return result; },
  };
  const assembled = {
    async sign() { signs++; this.signed = tx; },
    options: { parseResultXdr: StellarSdk.scValToNative },
  };
  assert.deepEqual(await og.submitCall(rpc, assembled, "test"), { hash, ledger: 123, result: true });
  assert.equal(sends, 1);
  assert.equal(signs, 1);
  for (const patch of [{ ledger: 0 }, { txHash: "34".repeat(32) }, { status: "FAILED" }]) {
    rpc.pollTransaction = async () => ({ ...result, ...patch });
    await assert.rejects(og.sendSigned(rpc, tx, "test"), new RegExp(hash));
  }
});
