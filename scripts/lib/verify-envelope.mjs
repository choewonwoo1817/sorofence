import { createHash } from "node:crypto";
import * as StellarSdk from "@stellar/stellar-sdk";
import * as og from "./orbitguard.mjs";

const { address, bool, i128, policy } = og.scv;
function matches(args, expected) {
  return args.length === expected.length &&
    args.every((arg, i) => arg.toXDR("base64") === expected[i].toXDR("base64"));
}

// The two recorded vault trials follow the same owner instructions.
function ownerCalls(a) {
  const registration = (agent, perTx, daily, merchants) => [
    address(agent), policy({ active: true, per_tx_limit: perTx, daily_limit: daily,
      expires_at: 0, allowed_merchants: merchants }),
  ];
  return {
    3: ["deposit 100 XLM (owner → vault)", [i128(1000000000)]],
    4: ["register_agent agent-research (per-tx 5 XLM, daily 10 XLM, merchants [merchant_data_api, merchant_compute])",
      registration(a.agent_research, 50000000, 100000000, [a.merchant_data_api, a.merchant_compute])],
    5: ["register_agent agent-outreach (per-tx 2 XLM, daily 4 XLM, merchants [merchant_email_api])",
      registration(a.agent_outreach, 20000000, 40000000, [a.merchant_email_api])],
    15: ["revoke_agent agent-outreach", [address(a.agent_outreach)]],
    17: ["set_paused(true) — global kill switch", [bool(true)]],
    19: ["set_paused(false) — resume vault", [bool(false)]],
    22: ["withdraw 10 XLM (vault → owner)", [address(a.owner), i128(100000000)]],
  };
}

export function verifyEnvelope(evidence, tx, raw) {
  const { accounts: a, contract_id: contractId, contract } = evidence;
  if (contract.owner !== a.owner || contract.token !== og.NATIVE_SAC_TESTNET) return false;
  const outer = StellarSdk.TransactionBuilder.fromXDR(raw, og.TESTNET.networkPassphrase);
  // Horizon indexes the fee payer's envelope. The inner transaction owns the invocation.
  if (Buffer.from(outer.hash()).toString("hex") !== tx.hash) return false;
  const envelope = outer instanceof StellarSdk.FeeBumpTransaction ? outer.innerTransaction : outer;
  if (envelope.operations.length !== 1 || !envelope.operations[0].func) return false;
  if (envelope.operations[0].source || (tx.kind !== "spend" && envelope.source !== a.owner)) return false;
  const fn = envelope.operations[0].func;
  if (tx.kind === "deploy") {
    if (tx.seq === 1) return !!fn.wasm && fn.wasm.length === evidence.wasm.size &&
      createHash("sha256").update(fn.wasm).digest("hex") === evidence.wasm.hash;
    if (tx.seq !== 2) return false;
    const create = fn.createContractV2;
    if (!create || !matches(create.constructorArgs, [address(a.owner), address(contract.token)]) || Buffer.from(create.executable.wasmHash.value).toString("hex") !== evidence.wasm.hash) return false;
    const network = createHash("sha256").update(og.TESTNET.networkPassphrase).digest();
    // ENVELOPE_TYPE_CONTRACT_ID, network hash and contract ID preimage.
    const id = createHash("sha256").update(Buffer.from([0, 0, 0, 8])).update(network)
      .update(create.contractIdPreimage.toXDR()).digest();
    return StellarSdk.StrKey.encodeContract(id) === contractId;
  }
  const call = fn.invokeContract;

  if (!call || StellarSdk.Address.fromScAddress(call.contractAddress).toString() !== contractId) return false;
  const method = call.functionName.toString();
  if (tx.kind === "spend") {
    const agent = a[tx.agent_id.replaceAll("-", "_")];
    const merchant = a[tx.merchant_id.replaceAll("-", "_")];
    return method === "spend" && envelope.source === agent && Boolean(merchant) &&
      og.baseUnitsFromXlm(tx.amount_xlm) === BigInt(tx.amount) &&
      matches(call.args, [address(agent), address(merchant), i128(tx.amount)]);
  }
  const expected = ownerCalls(a)[tx.seq];
  return tx.kind === "owner" && Boolean(expected) && tx.label === expected[0] &&
    method === tx.label.split(/[ (]/)[0] && matches(call.args, expected[1]);
}
