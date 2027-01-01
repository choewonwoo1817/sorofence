import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { Keypair, Networks, TransactionBuilder } from "@stellar/stellar-sdk";
import { verifyEnvelope } from "../../scripts/lib/verify-envelope.mjs";

const read = path => readFileSync(new URL("../../" + path, import.meta.url));
const history = JSON.parse(gunzipSync(read("docs/testnet-history.json.gz"))).transactions;
const xdr = new Map(history.map(tx => [tx.hash, tx.envelope_xdr]));
for (const trial of ["testnet", "rehearsal"]) {
  const doc = JSON.parse(read("deploy/" + trial + "-evidence.json"));
  test(trial + " checks the signed calls for every recorded operation", () => {
    for (const tx of doc.transactions) {
      assert.equal(verifyEnvelope(doc, tx, xdr.get(tx.hash)), true, tx.label);
    }
  });
  test(trial + " matches upload length and deployment sequence", () => {
    const [upload, create] = doc.transactions;
    for (const [tx, seq] of [[upload,2],[create,1],[create,3]]) {
      assert.equal(verifyEnvelope(doc, {...tx, seq}, xdr.get(tx.hash)), false);
    }
    const wrong = {...doc, wasm:{...doc.wasm, size:doc.wasm.size + 1}};
    assert.equal(verifyEnvelope(wrong, upload, xdr.get(upload.hash)), false);
  });
  test(trial + " separates the fee sponsor from the owner and agent", () => {
    const sponsor = Keypair.random();
    for (const tx of doc.transactions.filter(t => t.kind === "spend" || t.seq === 17)) {
      const inner = TransactionBuilder.fromXDR(xdr.get(tx.hash), Networks.TESTNET);
      const outer = TransactionBuilder.buildFeeBumpTransaction(sponsor, "10000000", inner, Networks.TESTNET);
      outer.sign(sponsor);
      const row = {...tx, hash:Buffer.from(outer.hash()).toString("hex")};
      assert.equal(verifyEnvelope(doc, row, outer.toXDR()), true);
      assert.equal(verifyEnvelope(doc, tx, outer.toXDR()), false);
      const wrong = tx.kind === "spend" ? {...row, amount:"1", amount_xlm:"0.0000001"} : {...row, seq:19};
      assert.equal(verifyEnvelope(doc, wrong, outer.toXDR()), false);
    }
  });
  test(trial + " binds the payment parties, amount and owner instructions", () => {
    const spend = doc.transactions.find(t => t.kind === "spend");
    const pause = doc.transactions.find(t => t.seq === 17);
    const rejects = (tx, patch) =>
      assert.equal(verifyEnvelope(doc, { ...tx, ...patch }, xdr.get(tx.hash)), false);
    rejects(spend, { amount: "1", amount_xlm: "0.0000001" });
    rejects(spend, { merchant_id: "merchant-compute" });
    rejects(spend, { agent_id: "agent-outreach" });
    rejects(pause, { seq: 19, label: doc.transactions.find(t => t.seq === 19).label });
    const other = structuredClone(doc);
    other.contract.owner = other.accounts.owner = other.accounts.agent_research;
    assert.equal(verifyEnvelope(other, pause, xdr.get(pause.hash)), false);
  });
}
