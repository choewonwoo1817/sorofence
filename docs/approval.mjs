// Same trusted test signer and order as scripts/receipts/approval.py.
const approver = "GAWBERL4GGGEFX7NNVTN2J5TU7WDVSHALO2I3X5PBWSEJ3CDP26XY67P";
const encode = text => new TextEncoder().encode(text);
const hex = bytes => Array.from(bytes, n => n.toString(16).padStart(2, "0")).join("");
export class ApprovalError extends Error {}

function canonical(value) {
  return JSON.stringify(value, (_, v) => v && typeof v === "object" && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v);
}

// The release digest pins checkout and grant. The approval is fetched separately.
export function verifyWeatherApproval(S, signed, checkout, grant) {
  if (!signed?.payload || Object.keys(signed).length !== 2 ||
      typeof signed.signature !== "string" || !/^[a-f0-9]{128}$/.test(signed.signature)) {
    throw new ApprovalError("Invalid approval document.");
  }
  const {issued, expires} = signed.payload;
  const at = Number(grant.createdAt);
  if (![issued, expires, at].every(Number.isSafeInteger) ||
      !(issued <= at && at < expires && expires <= issued + 3600)) {
    throw new ApprovalError("Approval was outside its validity window at grant creation.");
  }
  const {url, quote} = checkout.shop;
  const expected = canonical({scope:"sorofence.testnet.purchase", decision:"approved",
    order_id:"desk-weather-2601", method:"GET", url, quote, issued, expires});
  if (canonical(signed.payload) !== expected) {
    throw new ApprovalError("Approval terms differ from the recorded Seoul order.");
  }
  const key = S.Keypair.fromPublicKey(approver);
  const signature = Uint8Array.from(signed.signature.match(/../g), pair => parseInt(pair, 16));
  if (!key.verify(encode(expected), signature)) {
    throw new ApprovalError("Approval signature does not match the trusted test key.");
  }

  const tx = S.TransactionBuilder.fromXDR(grant.envelopeXdr, S.Networks.TESTNET);
  const op = tx.operations[0];
  const fn = op?.func?.invokeContract;
  if (tx.operations.length !== 1 || op.source || fn?.functionName.toString() !== "register_capability" ||
      S.Address.fromScAddress(fn.contractAddress).toString() !== checkout.vault || fn.args.length !== 7) {
    throw new ApprovalError("Expected one grant registration on the recorded vault.");
  }
  const [id, agent, payer, asset, amount, expiry, intent] = fn.args.map(arg => S.scValToNative(arg));
  const grantId = S.hash(Uint8Array.from([...key.rawPublicKey(), ...signature]));
  if (hex(id) !== hex(grantId)) throw new ApprovalError("Grant ID differs from the signed approval.");
  // The vault releases to a temporary payer. The intent names the final seller.
  const order = {action:signed.payload.method, currency:quote.asset, max_unit_price:Number(quote.amount),
    merchant:quote.payTo, qty:1, resource:url, task_id:signed.payload.order_id};
  const digest = hex(S.hash(encode(canonical(order))));
  if (hex(intent) !== digest || checkout.intent !== digest || checkout.shop.intent !== digest) {
    throw new ApprovalError("Grant order hash differs from the approved request.");
  }
  if (agent !== checkout.agent || payer !== checkout.payer || asset !== quote.asset ||
      amount !== BigInt(quote.amount) || !Number.isSafeInteger(expiry) || expiry < grant.ledger) {
    throw new ApprovalError("Grant terms differ from the recorded checkout.");
  }
  if (tx.source !== checkout.owner || tx.signatures.length !== 1 || hex(tx.hash()) !== grant.txHash ||
      !S.Keypair.fromPublicKey(checkout.owner).verify(tx.hash(), tx.signatures[0].signature.value)) {
    throw new ApprovalError("Could not verify the vault owner's signed grant.");
  }
  return at;
}
