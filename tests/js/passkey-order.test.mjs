import {test} from "node:test";
import assert from "node:assert/strict";
import {generateKeyPairSync, sign, verify} from "node:crypto";
import {readFileSync} from "node:fs";
import {accountWasm, compactSignature, createDevice} from "../../docs/passkey.mjs";

test("the device demo uses the recorded smart account build", () => {
  const proof = JSON.parse(readFileSync(new URL("../../deploy/release.json", import.meta.url)));
  assert.equal(accountWasm, proof.smart_account.wasm_sha256);
});

test("WebAuthn DER conversion retains the P-256 signature and uses canonical low S", () => {
  const {publicKey, privateKey} = generateKeyPairSync("ec", {namedCurve:"prime256v1"});
  const message = Buffer.from("SoroFence test order");
  for (let i = 0; i < 12; ++i) {
    const der = sign("sha256", message, privateKey);
    const raw = compactSignature(der);
    assert.equal(raw.length, 64);
    assert.ok(raw[32] < 128);
    assert.ok(verify("sha256", message, {key:publicKey,dsaEncoding:"ieee-p1363"}, raw));
    assert.throws(() => compactSignature(der.subarray(1)));
  }
});

test("cancelled device enrollment does not start a software signer", async t => {
  globalThis.window = {PublicKeyCredential:{}};
  window.top = window;
  globalThis.location = new URL("https://localhost/");
  const original = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  t.after(() => {
    delete globalThis.window;
    delete globalThis.location;
    if (original) Object.defineProperty(globalThis, "navigator", original);
    else delete globalThis.navigator;
  });
  Object.defineProperty(globalThis, "navigator", {configurable:true, value:{
    credentials:{create:async () => {throw Error("Cancelled");}},
  }});
  await assert.rejects(createDevice(), /Cancelled/);
});

test("the requested authorization must match the smart account and contract call", async () => {
  const S = await import("@stellar/stellar-sdk");
  const {authorize} = await import("../../docs/passkey.mjs");
  const account = S.StrKey.encodeContract(Buffer.alloc(32, 7));
  const address = S.Address.fromString(account).toScAddress();
  const call = new S.Contract(account).call("register_capability").body.invokeHostFunctionOp.hostFunction;
  const entry = {credentials:{type:"sorobanCredentialsAddress", address:{address}},
    rootInvocation:{function:{contractFn:call.invokeContract}, subInvocations:[]}};
  const sim = {result:{auth:[entry]}, latestLedger:100};
  const tx = {operations:[{func:call}]};
  const sdk = {...S, authorizeEntry:async () => { throw Error("reached signer"); }};
  const check = () => authorize(sdk, sim, tx, account, null);
  await assert.rejects(check(), /reached signer/);
  entry.credentials = {type:"sorobanCredentialsAddressV2", addressV2:{address}};
  await assert.rejects(check(), /reached signer/);
  entry.credentials.addressV2.address = S.Address.fromString(S.Keypair.random().publicKey()).toScAddress();
  await assert.rejects(check(), /credential/);
  entry.credentials = {type:"sorobanCredentialsSourceAccount"};
  await assert.rejects(check(), /credential/);
  entry.credentials = {type:"sorobanCredentialsAddress", address:{address}};
  entry.rootInvocation.function = {};
  tx.operations[0].func = {};
  await assert.rejects(check(), /scope/);
});
