import test from "node:test";
import assert from "node:assert/strict";
import { addressToScValXdr, computeThreatHash, createSoroFenceGuard, MerkleAllowlist, verifyMerkleProof } from "../dist/index.js";

const account = "GDOVIFILHOH43F2EWSGAUIW2WDSVW2OUXYVNNCFWF5CBINW3O72AURFW";
const contract = "CDSRYQ2FWO6UB74E5E2VMNP63DAP472T7AKAM62TVNNFOYD3VT7KKGZK";

test("Stellar account and contract ScVal encodings match the reference SDK", () => {
  assert.equal(addressToScValXdr(account).toString("hex"),
    "000000120000000000000000dd54150b3b8fcd9744b48c0a22dab0e55b69d4be2ad688b62f441436db77f40a");
  assert.equal(addressToScValXdr(contract).toString("hex"),
    "0000001200000001e51c4345b3bd40ff84e9355635fed8c0fe7f53f814067b53ab5a57607bacfea5");
  assert.throws(() => addressToScValXdr(account.slice(0, -1) + "A"), /checksum/);
});

test("merchant lookup keys are unique and odd lists retain the last entry", () => {
  assert.throws(() => new MerkleAllowlist([["id", account, "first"], ["id", contract, "second"]]), /duplicate/);
  const list = new MerkleAllowlist([["a", account, "a"], ["b", "local", "b"], ["c", contract, "c"]]);
  const proof = list.proofFor("c");
  assert.equal(proof.depth, 2);
  assert.equal(verifyMerkleProof({ ...proof, merchantBytes: addressToScValXdr(contract) }), true);
});

test("a lookup ID resolves to the registered Stellar address for every preflight step", async () => {
  const tree = new MerkleAllowlist([["data", account, "sample"], ["compute", contract, "other"]]);
  const seen = [];
  const guard = createSoroFenceGuard({
    contractId: contract, merkleAllowlist: tree, fastLaneLimitStroops: 2n,
    immuneChecker: address => { seen.push(address); return false; },
  });
  const quote = { merchantId: "data", amountStroops: 2n };
  const automatic = await guard.evaluateSpend(quote);
  assert.deepEqual(seen, [account]);
  assert.equal(automatic.allowed, true);
  assert.equal(automatic.targetHash, computeThreatHash(account).toString("hex"));
  assert.deepEqual(await guard.evaluateSpend({ ...quote, merchantAddress: addressToScValXdr(account) }), automatic);
  assert.equal((await guard.evaluateSpend({ ...quote, merchantAddress: contract })).reason, "MerkleProofInvalid");
  assert.equal((await guard.evaluateSpend({ ...quote, merchantId: "missing" })).reason, "MerkleProofInvalid");
  const above = { ...quote, amountStroops: 3n };
  assert.equal((await guard.evaluateSpend(above)).reason, "CosignerRequired");
  assert.equal((await guard.evaluateSpend({ ...above, hasCosign: true })).allowed, true);
});

test("registered merchant bytes are stable across callers", () => {
  assert.throws(() => new MerkleAllowlist([[" ", account, "sample"]]), /merchant ID/);
  const bytes = addressToScValXdr(account);
  const tree = new MerkleAllowlist([["data", bytes, "sample"]]);
  bytes.fill(0);
  tree.merchantFor("data").fill(1);
  assert.deepEqual(tree.merchantFor("data"), addressToScValXdr(account));
  assert.equal(tree.merchantFor("other"), undefined);
});

test("preflight requires an explicit boolean result from integrations", async () => {
  const quote = { merchantId: "data", amountStroops: 2n };
  const guard = createSoroFenceGuard({ contractId: contract, immuneChecker: () => undefined });
  await assert.rejects(guard.evaluateSpend(quote), /immuneChecker/);
  await assert.rejects(guard.evaluateSpend({ ...quote, hasCosign: "false" }), /hasCosign/);
});
