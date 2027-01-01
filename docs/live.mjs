// Fresh, isolated Testnet vault. There is no wallet adapter or user-supplied destination.
import {accountWasm, accountSigners, authorize, edSigner} from "./passkey.mjs";
export const wasm = "dd1091f800085e20302d8c9b750323af02167170c27d4998224435cd40fa72d3";
const token = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const rpcUrl = "https://soroban-testnet.stellar.org";
const amount = 15000000n;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function temporary(error) {
  const status = error?.response?.status ?? error?.status ?? error?.statusCode;
  if (status != null) return [408, 429, 500, 502, 503, 504].includes(Number(status));
  return error?.name === "TimeoutError" || error?.name === "AbortError" ||
    /fetch failed|failed to fetch|network\s?error|\bload failed\b|timeout|timed out|\b(429|502|503|504)\b/i.test(error?.message);
}

export async function retryRead(read, wait = sleep, attempts = 3) {
  for (let i = 0; ; i++) {
    try { return await read(); }
    catch (error) {
      if (i + 1 >= attempts || !temporary(error)) throw error;
      await wait(1000 * 2 ** i);
    }
  }
}

export async function fund(address, request = fetch, wait = sleep) {
  return retryRead(async () => {
    const res = await request("https://friendbot.stellar.org/?addr=" + address,
      {credentials:"omit", redirect:"error", signal:AbortSignal.timeout(60000)});
    if (!res.ok) throw Object.assign(Error("Friendbot unavailable"), {status:res.status});
  }, wait);
}

export class SubmissionRejected extends Error {}
export class TransactionFailed extends Error {}

export async function settle(rpc, ready, key, wait = sleep) {
  // Only a definitive TRY_AGAIN_LATER permits resubmission of the identical signed bytes.
  for (let i = 0; i < 3; i++) {
    let sent;
    try {
      sent = await rpc.sendTransaction(ready);
    } catch (error) {
      // A lost acknowledgement may follow acceptance. Look up the local hash without rebroadcasting.
      if (!temporary(error)) throw error;
      break;
    }
    if (sent.hash !== key) throw Error("Transaction ID did not match");
    if (["PENDING", "DUPLICATE"].includes(sent.status)) break;
    if (sent.status === "ERROR" || (sent.status === "TRY_AGAIN_LATER" && i === 2)) {
      throw new SubmissionRejected("Submission status " + sent.status);
    }
    if (sent.status !== "TRY_AGAIN_LATER") throw Error("Unknown submission status " + sent.status);
    await wait(1200 * 2 ** i);
  }
  let errors = 0;
  for (let i = 0; i < 42; i++) {
    await wait(1700 + errors * 800);
    let result;
    try { result = await rpc.getTransaction(key); }
    catch (error) {
      if (!temporary(error) || ++errors > 3) throw error;
      continue;
    }
    errors = 0;
    if (result.status === "NOT_FOUND") continue;
    if (result.txHash != null && result.txHash !== key) throw Error("Transaction ID did not match");
    if (!Number.isSafeInteger(result.ledger) || result.ledger <= 0) throw Error("Missing settlement ledger");
    if (result.status === "FAILED") throw new TransactionFailed("Transaction failed");
    if (result.status !== "SUCCESS") throw Error("Unknown transaction outcome");
    return {value:result.returnValue, key, ledger:result.ledger};
  }
  throw Error("Check settlement before retrying");
}

export function restoreTransaction(S, account, preamble) {
  const resourceFee = BigInt(preamble.minResourceFee);
  if (resourceFee <= 0n || resourceFee > 0xffffffffn - 10000n) throw Error("Invalid restore fee");
  // This SDK adds the resource fee to the inclusion fee when building the transaction.
  const data = preamble.transactionData.setResourceFee(resourceFee).build();
  return new S.TransactionBuilder(account, {fee:"10000", networkPassphrase:S.Networks.TESTNET})
    .addOperation(S.Operation.restoreFootprint({})).setSorobanData(data).setTimeout(120).build();
}

export async function prepare(S, rpc, build, restore, authorizeTx, wait = sleep) {
  const simulate = tx => retryRead(() => rpc.simulateTransaction(tx), wait);
  for (let pass = 0; pass < 2; pass++) {
    // A successful restore consumes a sequence number. Rebuild from a fresh account.
    let tx = await build();
    let sim = await simulate(tx);
    if (S.rpc.Api.isSimulationRestore(sim)) {
      if (pass) throw Error("Footprint still archived after restoration");
      await restore(sim.restorePreamble);
      continue;
    }
    if (sim.error) throw Error(sim.error);
    if (authorizeTx) {
      tx = await authorizeTx(tx, sim);
      sim = await simulate(tx);
      if (sim.error) throw Error(sim.error);
      if (S.rpc.Api.isSimulationRestore(sim)) throw Error("Footprint changed after approval");
    }
    return S.rpc.assembleTransaction(tx, sim).build();
  }
}

export function order(item, merchant, task) {
  if (!["market-intel", "archive"].includes(item)) throw Error("Unknown report");
  return JSON.stringify({action:"GET", currency:token, max_unit_price:Number(amount),
    merchant, qty:1, resource:item, task_id:task});
}

export function orderCommitment(S, item, seller, task) {
  const json = order(item, seller, task);
  const digest = S.hash(new TextEncoder().encode(json));
  const hex = Array.from(digest, b => b.toString(16).padStart(2, "0")).join("");
  return {json, digest, hex};
}

export function decision(result, index) {
  if (![0, 1, 2].includes(index) || result.reason !== [13, 0, 12][index] ||
      result.approved !== (index === 1) || result.spent_today !== (index === 0 ? 0n : amount)) {
    throw Error("Unexpected contract decision");
  }
  return ["Wrong report refused", "Approved · 1.5 XLM", "Retry refused"][index];
}

const lookup = 100000n; // 0.01 test XLM
const daily = lookup * 2n;

export function routePurchase({seller, approvedSeller, price, spent, expires, now, paused, blocked}) {
  if (blocked || paused || typeof price !== "bigint" || price <= 0n ||
      typeof spent !== "bigint" || spent < 0n || !seller || !approvedSeller ||
      !Number.isSafeInteger(now) || !Number.isSafeInteger(expires)) return "stop";
  if (seller !== approvedSeller || price > lookup || spent + price > daily || now >= expires) return "approval";
  return "session";
}

export async function launch(S, item, report, device = null, showOrders = () => {}, withSession = false) {
  if (withSession && !device) throw Error("A device must authorize the session");
  const {Keypair, Address, Contract, Operation, TransactionBuilder, xdr, nativeToScVal: val} = S;
  const rpc = new S.rpc.Server(rpcUrl, {timeout: 30000});
  const owner = Keypair.random(), agent = Keypair.random(), seller = Keypair.random().publicKey();
  const other = item === "archive" ? "market-intel" : "archive";
  const task = crypto.randomUUID();
  const chosen = orderCommitment(S, item, seller, task);
  const alternate = orderCommitment(S, other, seller, task);
  const addr = key => Address.fromString(key).toScVal();
  const bytes = data => val(data, {type:"bytes"});
  const money = value => val(value, {type:"i128"});
  const cap = bytes(S.hash(new TextEncoder().encode(task)));
  const intent = bytes(chosen.digest);
  showOrders(chosen, alternate);
  report("Funding disposable accounts");
  await fund(owner.publicKey());
  let principal = owner.publicKey();
  const signers = device && accountSigners(S, Keypair.random(), device);
  async function submit(label, signer, operations, {classic = false, auth, nested} = {}) {
    report(label);
    async function source() {
      // Account creation can be visible in the ledger before the account lookup catches up.
      for (let i = 0; ; i++) {
        try { return await retryRead(() => rpc.getAccount(signer.publicKey())); }
        catch (error) {
          if (i >= 9 || !/not found|not exist/i.test(error.message)) throw error;
          await sleep(1500);
        }
      }
    }
    async function build() {
      const builder = new TransactionBuilder(await source(), {fee:"10000", networkPassphrase:S.Networks.TESTNET});
      for (const op of operations) builder.addOperation(op);
      return builder.setTimeout(!auth ? 120 : auth === signers.approve ? 600 : 300).build();
    }
    async function restore(preamble) {
      const tx = restoreTransaction(S, await source(), preamble);
      const result = await send("Restore archived entries", signer, tx);
      report("Restored archived entries", result.key, result.ledger);
      report(label);
    }
    const signAuth = auth ? (tx, sim) => authorize(S, sim, tx, principal, auth, nested) : null;
    const ready = classic ? await build() : await prepare(S, rpc, build, restore, signAuth);
    return send(label, signer, ready);
  }
  async function send(label, signer, ready) {
    ready.sign(signer);
    const key = Array.from(ready.hash(), b => b.toString(16).padStart(2, "0")).join("");
    report(label + " · submitted", key);
    return settle(rpc, ready, key);
  }

  const setup = await submit("Create buyer and seller", owner, [agent.publicKey(),seller].map(destination =>
    Operation.createAccount({destination, startingBalance:"10"})), {classic:true});
  report("Buyer and seller", setup.key, setup.ledger);
  const deploy = (label, hash, constructorArgs) => submit(label, owner, [Operation.createCustomContract({
    address:Address.fromString(owner.publicKey()), wasmHash:Uint8Array.from(hash.match(/../g), n => parseInt(n, 16)),
    salt:crypto.getRandomValues(new Uint8Array(32)), constructorArgs,
  })]);
  const native = new Contract(token);
  if (device) {
    const created = await deploy("Deploy smart account", accountWasm, [bytes(signers.publicKey)]);
    principal = Address.fromScVal(created.value).toString();
    report("Smart account", created.key, created.ledger);
    const account = new Contract(principal);
    for (const [method,arg,label] of [
      ["set_owner_passkey",bytes(device.publicKey),"Register device public key"],
      ["set_webauthn_policy",signers.policy,"Bind this site"],
    ]) {
      const result = await submit(label, owner, [account.call(method,arg)], {auth:signers.setup});
      report(label, result.key, result.ledger);
    }
    const funding = await submit("Fund smart account", owner, [
      native.call("transfer", addr(owner.publicKey()), addr(principal), money(200000000n + (withSession ? daily : 0n))),
    ]);
    report("Fund smart account", funding.key, funding.ledger);
    if (withSession) {
      const session = Keypair.random();
      const sign = edSigner(S, session);
      const expires = Math.floor(Date.now() / 1000) + 900;
      const terms = [
        ["active",val(true)], ["allowed_merchants",xdr.ScVal.scvVec([addr(seller)])],
        ["allowed_token",addr(token)], ["daily_limit",money(daily)],
        ["expires_at",val(BigInt(expires),{type:"u64"})], ["per_tx_limit",money(lookup)],
      ];
      const limit = xdr.ScVal.scvMap(terms.map(([k,v]) => new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(k),val:v})));
      const grant = await submit("Authorize two lookups", owner, [
        account.call("add_session_key", bytes(session.rawPublicKey()), limit),
      ], {auth:signers.approve});
      report("Session approved", grant.key, grant.ledger);
      let spent = 0n;
      for (const price of [lookup, lookup, amount]) {
        const route = routePurchase({seller, approvedSeller:seller, price, spent, expires,
          now:Math.floor(Date.now() / 1000), paused:false, blocked:false});
        if (route === "approval" && price === amount) break;
        if (route !== "session" || price !== lookup) throw Error("Session unavailable");
        const paid = await submit("Pay lookup", agent, [
          native.call("transfer", addr(principal), addr(seller), money(price)),
        ], {auth:sign});
        spent += price;
        report("Lookup paid · 0.01 XLM", paid.key, paid.ledger);
      }
      report("Report exceeds session limit · separate approval required");
    }
  }
  const created = await deploy("Deploy isolated vault",wasm,[addr(principal),addr(token)]);
  const vault = Address.fromScVal(created.value).toString();
  report("New vault", created.key, created.ledger, vault);
  const contract = new Contract(vault);
  async function invoke(name, signer, args, label) {
    const auth = device && signer === owner ?
      (name === "register_capability" ? signers.approve : signers.setup) : null;
    const nested = auth && name === "deposit" ?
      native.call("transfer", addr(principal), addr(vault), args[0]).body.invokeHostFunctionOp.hostFunction.invokeContract : null;
    const result = await submit(label, signer, [contract.call(name, ...args)], {auth,nested});
    if (name !== "spend_with_capability") report(label, result.key, result.ledger);
    return result;
  }
  await invoke("deposit",owner,[money(200000000n)],"Deposit 20 test XLM");
  const fields = [
    ["active",val(true)], ["allowed_merchants",xdr.ScVal.scvVec([addr(seller)])],
    ["daily_limit",money(150000000n)], ["expires_at",val(0n,{type:"u64"})], ["per_tx_limit",money(amount)]
  ];
  const policy = xdr.ScVal.scvMap(fields.map(([key,v])=>new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(key),val:v})));
  const buyer = addr(agent.publicKey()), payee = addr(seller);
  await invoke("register_agent",owner,[buyer,policy],"Set seller and price");
  const expiry = val((await retryRead(() => rpc.getLatestLedger())).sequence + (device ? 160 : 100),{type:"u32"});
  await invoke("register_capability",owner,[cap,buyer,payee,addr(token),money(amount),expiry,intent],"Approve "+item);
  for (const [i, requested] of [alternate, chosen, chosen].entries()) {
    const result = await invoke("spend_with_capability",agent,
      [buyer,payee,money(amount),cap,bytes(requested.digest)], ["Check alternate report","Pay chosen order","Check retry"][i]);
    report(decision(S.scValToNative(result.value), i), result.key, result.ledger, undefined, i === 1);
  }
}
