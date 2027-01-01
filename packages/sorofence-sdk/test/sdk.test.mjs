import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  DENY_REASONS,
  MerkleAllowlist,
  P256_HALF_ORDER,
  computeCosignDigest,
  computeThreatHash,
  createSoroFenceGuard,
  normalizeP256LowS,
  signWebAuthnAssertion,
  verifyMerkleProof,
} from "../dist/index.js";

test("MerkleAllowlist scales to 512 private merchants in 32 bytes and rejects tampering", () => {
  const entries = Array.from({ length: 512 }, (_, i) => [
    `vendor-${i}`,
    Buffer.from(`G_VENDOR_${i}`),
    `salt-${i}`,
  ]);
  const tree = new MerkleAllowlist(entries);
  assert.equal(tree.depth, 9);
  assert.equal(tree.rootHex.length, 64);

  const p = tree.proofFor("vendor-402");
  assert.equal(p.proof.length, 9);
  assert.equal(
    verifyMerkleProof({
      root: tree.rootHex,
      merchantBytes: Buffer.from("G_VENDOR_402"),
      leafSalt: p.leafSalt,
      proof: p.proof,
    }),
    true,
  );
  assert.equal(
    verifyMerkleProof({
      root: tree.rootHex,
      merchantBytes: Buffer.from("G_ROGUE"),
      leafSalt: p.leafSalt,
      proof: p.proof,
    }),
    false,
  );
});

test("computeCosignDigest & createSoroFenceGuard enforce Tier-2 threshold and field binding", () => {
  assert.equal(DENY_REASONS.length, 26);
  assert.equal(DENY_REASONS[25], "ImmuneBlocked");
  const d1 = computeCosignDigest({
    contractXdr: Buffer.from("C_CONTRACT"),
    agentXdr: Buffer.from("G_AGENT"),
    merchantXdr: Buffer.from("G_MERCHANT"),
    amount: 30_000_000n,
    intentHash: "a".repeat(64),
    expiryLedger: 6_500_000,
  });
  const d2 = computeCosignDigest({
    contractXdr: Buffer.from("C_CONTRACT"),
    agentXdr: Buffer.from("G_AGENT"),
    merchantXdr: Buffer.from("G_MERCHANT"),
    amount: 30_000_001n,
    intentHash: "a".repeat(64),
    expiryLedger: 6_500_000,
  });
  assert.equal(d1.length, 32);
  assert.notEqual(d1.toString("hex"), d2.toString("hex"));

  const guard = createSoroFenceGuard({
    contractId: "CBKOS7NL7KKKOFIISJDCRQRYWOB72YE5JNCTPE7JEL7WUS5MOUJ2PXQY",
    smartAccountId: "CCIAICHZ3P6YV7MOYJLAZXAHNQLMLGJ6ZRNAHBBBPRZURJOWRYNUTNXI",
    fastLaneLimitStroops: 10_000_000n,
  });
  assert.equal(guard.requiresCosigner(10_000_000n), false);
  assert.equal(guard.requiresCosigner(10_000_001n), true);
});

test("signWebAuthnAssertion produces low-S P-256 signature bound to signaturePayload", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const payload = crypto.randomBytes(32);
  const wa = signWebAuthnAssertion({ privateKey, signaturePayload: payload });

  assert.equal(wa.authenticatorData.length, 37);
  assert.equal(wa.authenticatorData[32] & 0x01, 1);
  assert.ok(wa.clientDataJson.toString("utf8").includes(payload.toString("base64url")));
  assert.equal(wa.signature.length, 64);

  const s = BigInt("0x" + wa.signature.subarray(32, 64).toString("hex"));
  assert.ok(s <= P256_HALF_ORDER, "P-256 signature must be low-S normalized");

  const clientHash = crypto.createHash("sha256").update(wa.clientDataJson).digest();
  const ok = crypto.verify(
    "sha256",
    Buffer.concat([wa.authenticatorData, clientHash]),
    { key: publicKey, dsaEncoding: "ieee-p1363" },
    wa.signature,
  );
  assert.equal(ok, true);
});

test("Collective Immunity guard short-circuits blocked attackers before Merkle & Co-Sign", async () => {
  const tree = new MerkleAllowlist([
    ["vendor-good", Buffer.from("G_GOOD"), "salt-1"],
    ["vendor-compromised", Buffer.from("G_ATTACKER"), "salt-2"],
  ]);
  const blockedSet = new Set(["G_ATTACKER"]);
  const guard = createSoroFenceGuard({
    contractId: "CAWPDFFBASRA2P7ACKSYWLTWZQQTLH3AVHZJ5LTXJL5ABC5YA2VFIDGW",
    immuneRegistryId: "CDSRYQ2FWO6UB74E5E2VMNP63DAP472T7AKAM62TVNNFOYD3VT7KKGZK",
    zkBudgetId: "CAABG4WBOM3A6EHOLWWDPOXX33IV4JKQWP6JVSCPAYIOQ65F6AL2HXI4",
    merkleAllowlist: tree,
    fastLaneLimitStroops: 10_000_000n,
    immuneChecker: async (addr) => blockedSet.has(addr),
  });

  // 1. Even though vendor-compromised is in the Merkle allowlist, Collective Immunity blocks first!
  const resBlocked = await guard.evaluateSpend({
    merchantId: "vendor-compromised",
    merchantAddress: "G_ATTACKER",
    amountStroops: 5_000_000n,
  });
  assert.equal(resBlocked.allowed, false);
  assert.equal(resBlocked.reason, "ImmuneBlocked");
  assert.equal(resBlocked.targetHash, computeThreatHash("G_ATTACKER").toString("hex"));

  // 2. Clean vendor within fast lane -> allowed with Merkle proof attached
  const resOk = await guard.evaluateSpend({
    merchantId: "vendor-good",
    merchantAddress: "G_GOOD",
    amountStroops: 5_000_000n,
  });
  assert.equal(resOk.allowed, true);
  assert.equal(resOk.reason, "None");
  assert.ok(resOk.merkleProof && resOk.merkleProof.root === tree.rootHex);

  // 3. Clean vendor above fast lane without co-sign -> CosignerRequired
  const resCosign = await guard.evaluateSpend({
    merchantId: "vendor-good",
    merchantAddress: "G_GOOD",
    amountStroops: 30_000_000n,
    hasCosign: false,
  });
  assert.equal(resCosign.allowed, false);
  assert.equal(resCosign.reason, "CosignerRequired");

  // 4. Non-positive amount rejected cleanly
  const resZero = await guard.evaluateSpend({
    merchantId: "vendor-good",
    merchantAddress: "G_GOOD",
    amountStroops: 0n,
  });
  assert.equal(resZero.allowed, false);
  assert.equal(resZero.reason, "InvalidAmount");
});

test("audit: addressToScValXdr matches Stellar G/C XDR and normalizeP256LowS validates scalar bounds", () => {
  const gAddr = "GCTPY5GHHAAACNJ6MRJZWMJIVXRK2QAHDFWFRJVPI7R67XKXNPWDXHMQ";
  const cAddr = "CDSRYQ2FWO6UB74E5E2VMNP63DAP472T7AKAM62TVNNFOYD3VT7KKGZK";
  const hG = computeThreatHash(gAddr);
  const hC = computeThreatHash(cAddr);
  assert.equal(hG.length, 32);
  assert.equal(hC.length, 32);
  // Must NOT equal naive UTF-8 string hash of the StrKey
  const naiveG = crypto.createHash("sha256").update(Buffer.concat([Buffer.from("SF_THREAT_V1"), Buffer.from(gAddr)])).digest();
  assert.equal(hG.equals(naiveG), false);
  assert.throws(() => normalizeP256LowS(Buffer.alloc(64, 0xff)), RangeError);
  assert.throws(() => createSoroFenceGuard({ contractId: cAddr, immuneRegistryId: cAddr }), /immuneChecker/);
});

test("immuneChecker accepts both SDK merchant address representations", async () => {
  for (const merchantAddress of ["merchant", Buffer.from("merchant")]) {
    let received;
    const guard = createSoroFenceGuard({
      contractId: "sample",
      immuneChecker: (merchant) => {
        received = merchant;
        return false;
      },
    });
    const result = await guard.evaluateSpend({ merchantId: "merchant", merchantAddress, amountStroops: 1n });
    assert.equal(result.allowed, true);
    assert.deepEqual(received, merchantAddress);
    if (Buffer.isBuffer(received)) assert.notEqual(received, merchantAddress);
  }
});


test("Uint8Array inputs match Buffer inputs and the allowlist owns its bytes", () => {
  const address = new Uint8Array([1, 2, 3, 4]);
  const salt = new Uint8Array(32).fill(9);
  const a = new MerkleAllowlist([["vendor", address, salt]]);
  const b = new MerkleAllowlist([["vendor", Buffer.from(address), Buffer.from(salt)]]);
  assert.equal(a.rootHex, b.rootHex);
  assert.deepEqual(computeThreatHash(address), computeThreatHash(Buffer.from(address)));
  const proof = a.proofFor("vendor");
  assert.equal(verifyMerkleProof({ root: new Uint8Array(Buffer.from(a.rootHex, "hex")), merchantBytes: address, leafSalt: salt, proof: proof.proof }), true);
  address.fill(0); salt.fill(0);
  assert.equal(a.rootHex, b.rootHex);
  assert.deepEqual(a.merchantFor("vendor"), b.merchantFor("vendor"));
  a.merchantFor("vendor").fill(0);
  assert.deepEqual(a.merchantFor("vendor"), b.merchantFor("vendor"));
});

test("merchant lookup keeps the same bytes across an async callback", async () => {
  const address = Buffer.from("original");
  const guard = createSoroFenceGuard({
    contractId: "sample",
    immuneChecker: async (merchant, { targetHash }) => {
      await Promise.resolve();
      assert.equal(computeThreatHash(merchant).toString("hex"), targetHash);
      return false;
    },
  });
  const decision = guard.evaluateSpend({ merchantId: "vendor", merchantAddress: address, amountStroops: 1 });
  address.fill(0);
  assert.equal((await decision).targetHash, computeThreatHash("original").toString("hex"));
});

test("binary fields require byte arrays", () => {
  for (const signaturePayload of ["a".repeat(32), new Uint8Array(31), new Uint8Array(33)]) {
    assert.throws(() => signWebAuthnAssertion({ signaturePayload }), /32-byte Soroban/);
  }
  assert.throws(() => normalizeP256LowS("a".repeat(64)), TypeError);
  const bytes = new Uint8Array(32);
  for (const name of ["agentXdr", "contractXdr", "merchantXdr"]) {
    assert.throws(() => computeCosignDigest({
      contractXdr: bytes, agentXdr: bytes, merchantXdr: bytes, amount: 1n,
      intentHash: bytes, expiryLedger: 10, [name]: "XDR",
    }), TypeError);
  }
});
