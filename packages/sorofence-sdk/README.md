# `@sorofence/sdk`

TypeScript/JavaScript SDK with no runtime library dependencies for integrating **SoroFence** active defense into `@x402/stellar`, Vercel AI SDK, LangChain JS, or custom autonomous Stellar Soroban agents.

Use Node.js 22.12+. The package includes Node type declarations for TypeScript consumers. The SDK uses Node buffers and `node:crypto`. The `immuneChecker` callback receives the merchant as a string or Buffer and a context with the target hash. The SDK passes a separate Buffer copy for every binary address, including Buffer inputs. The examples below run locally and never sign or submit a payment.

## Try a four-payment workflow

From the repository root, use Node.js 22.12+ with no install, network or wallet.

```bash
node packages/sorofence-sdk/examples/pilot.mjs
```

The example processes four synthetic purchases of 4, 3, 1 and 1 XLM in order. The last two are essential. A 6 XLM cap holds the second purchase and allows both essential calls. A 7 XLM cap allows the second purchase and holds both essential calls. A 9 XLM cap covers all four. Each cap starts from the same 10 XLM vault. The example assumes immediate settlement of approved purchases and one review per hold. In a live integration, refresh state from confirmed payments.

Pass your own daily caps as arguments, for example `6 6.9999999 7 --json` for full receipts. In a project with the tarball installed, run `node node_modules/@sorofence/sdk/examples/pilot.mjs`. The example imports only the browser-compatible policy entry point.

## Capabilities

- **`MerkleAllowlist` / `verifyMerkleProof`:** Compress up to `1,048,576` private merchants into a single 32-byte on-chain `merchant_merkle_root` (`SF_MERKLE_LEAF_V1` / `SF_MERKLE_NODE_V1`) without storing the full merchant list in the policy. Individual payment recipients remain visible.
- **`computeCosignDigest`:** Compute the exact 32-byte `SF_COSIGN_V1` digest signed by an out-of-band Tier-2 Semantic Firewall Ed25519 co-signer.
- **`signWebAuthnAssertion` / `normalizeP256LowS`:** Build CAP-0051 low-S `secp256r1` FIDO2/WebAuthn assertions for `SoroFenceSmartAccount` `__check_auth`.
- **`evaluatePolicy`** runs the basic spending rules against a supplied snapshot. It mirrors Python's `evaluate_rules`.
- **`createSoroFenceGuard`** checks the configured merchant list, immunity callback and co-signing threshold separately. The caller supplies the callback and any co-signature status.

The software helper `signWebAuthnAssertion` takes a 32-byte Soroban authorization payload. It does not prompt a hardware authenticator or demonstrate user presence. Before using it with the current smart account, the owner must authorize `set_owner_passkey` and `set_webauthn_policy(Some({rp_id_hash, origin}))`. Set `rp_id_hash` to SHA-256 of the RP ID and `origin` to the exact HTTPS site origin. Assertions require both UP and UV. Configuring this policy disables the raw `PasskeyP256` variant; owner Ed25519 recovery remains available.

The [smart account](../../contracts/sorofence-smart-account/src/lib.rs) requires `type: "webauthn.get"`, `challenge` and `origin`. It accepts optional `crossOrigin: false`, a matching `topOrigin`, Chromium’s `other_keys_can_be_added_here` string and a bounded `tokenBinding` object. Field order and JSON whitespace can vary. Duplicate or unknown fields, escaped or non-ASCII strings and cross-origin ceremonies are rejected. The SDK helper uses a software-generated signature. Browser registration, attestation and hardware verification are outside its scope.

## Browser usage

Browser applications can import `evaluatePolicy`, `xlmToStroops` and `stroopsToXlm` from `@sorofence/sdk/policy`. This entry point uses standard JavaScript and BigInt. The console uses this module for its local midnight budget comparison. The package root includes Node-only helpers.

## Run a local preflight

From the repository root, run `npm pack --ignore-scripts ./packages/sorofence-sdk`. In a Node.js project, install the resulting tarball with `npm install --ignore-scripts /path/to/sorofence-sdk-10.0.0.tgz`. Save the example as `preflight.mjs` and run `node preflight.mjs`.

```js
import { evaluatePolicy, xlmToStroops, stroopsToXlm } from "@sorofence/sdk";

const snapshot = {
  paused: false,
  policy: {
    active: true, per_tx_limit: "50000000", daily_limit: "100000000",
    allowed_merchants: ["data-api"], expires_at: 0,
  },
  now: 1797163200, spent_day: 20800, spent_today: "85000000",
  vault_balance: "500000000", merchant: "data-api",
};

for (const price of ["1.5", "1.5000001"]) {
  const d = evaluatePolicy({ ...snapshot, amount: xlmToStroops(price) });
  console.log(d.approved, d.reason, stroopsToXlm(d.daily_remaining), "XLM");
}
```

The two independent quotes print `true None 0 XLM` and `false AmountExceedsDailyLimit 1.5 XLM`. Both start from the same 8.5 XLM spent today. Use integer stroops (10,000,000 per XLM), Unix seconds for timestamps and UTC day numbers for `spent_day`. Use decimal strings or `bigint` for values outside JavaScript's safe integer range. Invalid numeric representations throw before a decision is made.

Pass decimal text directly to `xlmToStroops`. It accepts signed amounts in the i128 stroop range with up to 32 whole digits and seven fractional digits. It returns a bigint. Convert it to a string before JSON serialization. Group separators, exponents and extra fractional digits are rejected. The console payment API limits inputs to 18 whole digits. The policy evaluator returns `InvalidAmount` for zero or negative payments.

A null policy means an unregistered agent. This example reads no network state, reserves no funds and applies only the basic policy. A real payment still requires current on-chain checks, including any configured extensions, and submission by the wallet.

## Match a Python payment intent

Save this example as `intent.mjs` and run `node intent.mjs`. It uses the same seven fields as the Python example in the repository’s `docs/FRAMEWORK.md`. The price is **10 stroops** per item.

```js
import { canonicalIntentJson, intentHash } from "@sorofence/sdk";

const intent = {
  merchant: "A", resource: "data", action: "x402.purchase", qty: 1,
  max_unit_price: 10n, currency: "XLM", task_id: "001",
};
console.log(canonicalIntentJson(intent));
console.log(intentHash(intent));
```

The last line is `0b42bd7ae2a08c24e6a920a0a00f07dc9b2835ce280526ecad24ec23124adde5`.
The Node entry point accepts positive quantities and nonnegative unit prices through the signed 128-bit maximum. Use a safe integer or a bigint. Decimal strings are not intent integers. Pass the canonical text directly to other runtimes to preserve large integers. A hash commits to the request and does not authorize payment.

## Optional client checks

This local example uses two public Testnet addresses and fixed example salts. It prints `true true 1` followed by the root. The root belongs to this example only. Each lookup ID must be unique. For exact salt bytes, use a 32-byte Uint8Array or 64 hexadecimal digits without a prefix. Other text salts are hashed as UTF-8. The SDK rejects a 0x prefix and malformed 64-character hashes.

When you call `guard.evaluateSpend({ merchantId: "market-intel", amountStroops: 1n })`, the SDK uses the address registered for that ID. An explicit address must match the proof. Without a list, the ID itself is the default address. The callback must return a boolean. The boolean `hasCosign` reports caller state only. This helper does not verify a signature or evaluate a daily budget. Call `evaluatePolicy` separately for the base policy.

Pass a Stellar G or C address as text for automatic ScVal conversion. A Buffer must already contain serialized bytes. Encoding the address text with `Buffer.from(address)` produces different bytes. Use short labels only in local simulations. Keep entries in the same order in both languages.

```js
import { MerkleAllowlist, createSoroFenceGuard, verifyMerkleProof } from "@sorofence/sdk";

const merchant = "GDOVIFILHOH43F2EWSGAUIW2WDSVW2OUXYVNNCFWF5CBINW3O72AURFW";
const allowlist = new MerkleAllowlist([
  ["market-intel", merchant, "example-salt-1"],
  ["compute", "GBAVV6EJLRLPWJAUZUMK2FJRIRBOKJQBO64HUU5DSYLEYUD76254HBW7", "example-salt-2"],
]);

const guard = createSoroFenceGuard({
  contractId: "CBKOS7NL7KKKOFIISJDCRQRYWOB72YE5JNCTPE7JEL7WUS5MOUJ2PXQY",
  smartAccountId: "CCIAICHZ3P6YV7MOYJLAZXAHNQLMLGJ6ZRNAHBBBPRZURJOWRYNUTNXI",
  merkleAllowlist: allowlist,
  fastLaneLimitStroops: 10_000_000n, // 1 XLM Tier-1 autonomous fast lane
});

const proof = guard.attachMerkleProof("market-intel");
const needsCosign = guard.requiresCosigner(30_000_000n);
console.log(verifyMerkleProof({ ...proof, merchantBytes: merchant }), needsCosign, proof.depth, proof.root);
```

## Test

From this package directory in the repository, run the following commands. The policy tests use the shared fixtures in `shared/parity_vectors.json`.

```bash
npm ci --ignore-scripts
npm run typecheck
npm test
```

Return to the repository root and run `python3 scripts/verify-sdk.py` with the [console requirements](../../console/requirements.txt) installed. On Windows, use `python` instead of `python3`. It installs a local tarball in a temporary project, compiles a TypeScript consumer and compares the documented examples, canonical JSON, intent hashes and every receipt field with Python. The verifier uses the SDK lockfile and the npm cache populated by the package installation. To refill it from the repository root, run `npm ci --ignore-scripts --prefix packages/sorofence-sdk`.
