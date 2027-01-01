import assert from "node:assert/strict";
import test from "node:test";
import { signOwnerTransaction, walletOnTestnet, TESTNET_PASSPHRASE } from "../src/wallet.ts";

test("wallet needs an explicit Testnet passphrase even when the network label matches", async () => {
  assert.equal(await walletOnTestnet({}), false);
  assert.equal(await walletOnTestnet({ getNetworkDetails: async () => { throw Error(); } }), false);
  for (const networkPassphrase of [undefined, "other", TESTNET_PASSPHRASE]) {
    const api = { getNetworkDetails: async () => ({ network: "TESTNET", networkPassphrase }) };
    assert.equal(await walletOnTestnet(api), networkPassphrase === TESTNET_PASSPHRASE);
  }
});

test("recheck wallet before signing and return only the expected owner's envelope", async () => {
  let address = "other", networkPassphrase = "other", signerAddress = "other", calls = 0;
  const api = {
    getAddress: async () => ({ address }),
    getNetworkDetails: async () => ({ networkPassphrase }),
    signTransaction: async (xdr, opts) => {
      calls++;
      assert.equal(xdr, "unsigned");
      assert.deepEqual(opts, { address: "owner", networkPassphrase: TESTNET_PASSPHRASE });
      return { signerAddress, signedTxXdr: "signed" };
    },
  };
  const sign = () => signOwnerTransaction(api, "owner", "unsigned");
  assert.equal(await sign(), null);
  address = "owner";
  assert.equal(await sign(), null);
  assert.equal(calls, 0);
  networkPassphrase = TESTNET_PASSPHRASE;
  assert.equal(await sign(), null);
  signerAddress = "owner";
  assert.equal(await sign(), "signed");
  assert.equal(calls, 2);
});
