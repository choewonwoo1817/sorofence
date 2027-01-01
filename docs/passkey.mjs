// Only the public key and assertion travel to the disposable Testnet account.
export const accountWasm = "2a79433feab3802a78527bfdcc904af834dcd8ebe777ad953ec24c7d4dda105d";
const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const text = value => new TextEncoder().encode(value);

// WebAuthn returns two DER integers. Soroban expects fixed-width r || low-S.
export function compactSignature(input) {
  const der = new Uint8Array(input);
  if (der[0] !== 48 || der.length > 72 || der[1] !== der.length - 2) throw Error("Invalid signature");
  let i = 2;
  function integer() {
    if (der[i++] !== 2) throw Error("Invalid signature component");
    const size = der[i++];
    if (!size || size > 33 || i + size > der.length || der[i] >= 128 ||
        (size > 1 && der[i] === 0 && der[i + 1] < 128)) throw Error("Invalid integer");
    let n = 0n;
    for (let j = 0; j < size; j++) n = (n << 8n) + BigInt(der[i++]);
    if (n <= 0 || n >= order) throw Error("Invalid scalar");
    return n;
  }
  const r = integer(), s = integer();
  if (i !== der.length) throw Error("Trailing signature data");
  const fixed = n => n.toString(16).padStart(64, "0");
  const hex = fixed(r) + fixed(s > order / 2n ? order - s : s);
  return Uint8Array.from(hex.match(/../g), v => parseInt(v, 16));
}

export class DeviceError extends Error {}

export class DeviceCancelledError extends Error {}

async function deviceRequest(request) {
  try {
    return await request();
  } catch (error) {
    if (["AbortError", "TimeoutError", "NotAllowedError"].includes(error?.name)) {
      throw new DeviceCancelledError("Device approval cancelled", {cause:error});
    }
    throw error;
  }
}

export async function confirmOrder(button, item, report, sign, terms = "1.5 test XLM") {
  for (let attempt = 0; attempt < 2; attempt++) {
    report(attempt ? "Approval paused. Select Retry signing within 30 seconds." :
      "Select Sign within 60 seconds to confirm the displayed terms");
    button.textContent = (attempt ? "Retry signing " : "Sign ") + item + " · " + terms;
    button.hidden = false;
    button.focus();
    button.scrollIntoView?.({block:"nearest"});
    try {
      return await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new DeviceCancelledError("Approval expired")), attempt ? 30000 : 60000);
        button.onclick = async () => {
          clearTimeout(timer);
          button.onclick = null;
          button.hidden = true;
          try {
            report("Confirm on your device");
            const assertion = await deviceRequest(sign);
            report("Verifying signed authorization");
            resolve(assertion);
          } catch (error) { reject(error); }
        };
      });
    } catch (error) {
      if (attempt || !(error instanceof DeviceCancelledError)) throw error;
    } finally {
      button.onclick = null;
      button.hidden = true;
    }
  }
}

export async function createDevice(confirm) {
  if (window.top !== window || location.protocol !== "https:" || !window.PublicKeyCredential || !navigator.credentials) {
    throw new DeviceError("Open this page directly over HTTPS in a passkey-capable browser");
  }
  const rpId = location.hostname;
  const credential = await deviceRequest(() => navigator.credentials.create({signal:AbortSignal.timeout(90000), publicKey:{
    rp:{id:rpId, name:"SoroFence Testnet"},
    user:{id:crypto.getRandomValues(new Uint8Array(32)), name:"Testnet " + crypto.randomUUID().slice(0,8),
      displayName:"Disposable order approval"},
    challenge:crypto.getRandomValues(new Uint8Array(32)),
    pubKeyCredParams:[{type:"public-key", alg:-7}],
    authenticatorSelection:{authenticatorAttachment:"platform", userVerification:"required", residentKey:"discouraged"},
    attestation:"none", timeout:90000,
  }}));
  const transports = credential?.response.getTransports?.();
  const spki = credential?.response.getPublicKey?.();
  if (!spki) throw new DeviceError("Cannot read the device public key");
  const key = await crypto.subtle.importKey("spki", spki, {name:"ECDSA", namedCurve:"P-256"}, true, ["verify"]);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  return {publicKey, rpId, origin:location.origin, async sign(payload) {
    const assertion = await confirm(() => navigator.credentials.get({signal:AbortSignal.timeout(90000), publicKey:{
      challenge:payload, rpId, userVerification:"required", timeout:90000,
      allowCredentials:[{type:"public-key", id:credential.rawId, ...(transports?.length ? {transports} : {})}],
    }}));
    if (!assertion || assertion.id !== credential.id) throw new DeviceError("Device approval cancelled");
    const {authenticatorData, clientDataJSON, signature} = assertion.response;
    return {authenticatorData:new Uint8Array(authenticatorData), clientDataJSON:new Uint8Array(clientDataJSON),
      signature:compactSignature(signature)};
  }};
}

export function edSigner(S, key) {
  const bytes = v => S.nativeToScVal(v, {type:"bytes"});
  return async (_, payload) => ({signatureScVal:S.xdr.ScVal.scvVec([
    S.xdr.ScVal.scvSymbol("Ed25519"), bytes(key.rawPublicKey()), bytes(key.sign(payload)),
  ])});
}

export function accountSigners(S, recovery, device) {
  const {ScVal, ScMapEntry} = S.xdr;
  const bytes = v => S.nativeToScVal(v, {type:"bytes"});
  const map = fields => ScVal.scvMap(Object.entries(fields).map(([k,v]) =>
    new ScMapEntry({key:ScVal.scvSymbol(k), val:bytes(v)})));
  return {
    publicKey:recovery.rawPublicKey(),
    policy:map({origin:text(device.origin), rp_id_hash:S.hash(text(device.rpId))}),
    setup:edSigner(S, recovery),
    approve:async (_, payload) => {
      const wa = await device.sign(payload);
      return {signatureScVal:ScVal.scvVec([ScVal.scvSymbol("WebAuthn"), map({
        authenticator_data:wa.authenticatorData, client_data_json:wa.clientDataJSON, signature:wa.signature,
      })])};
    },
  };
}

// Pin the invocation tree before displaying a prompt or signing any setup call.
export async function authorize(S, sim, tx, account, signer, nested) {
  const entries = sim.result?.auth;
  if (entries?.length !== 1) throw Error("Expected one smart account authorization: " + (sim.error || "missing"));
  const entry = entries[0];
  const credentials = entry.credentials;
  const address = credentials?.type === "sorobanCredentialsAddress" ? credentials.address?.address :
    credentials?.type === "sorobanCredentialsAddressV2" ? credentials.addressV2?.address : null;
  if (!address || S.Address.fromScAddress(address).toString() !== account) {
    throw Error("Unexpected smart account credential");
  }
  const root = entry.rootInvocation;
  const actual = root.function.contractFn;
  const expected = tx.operations[0].func.invokeContract;
  const equal = (a,b) => !!a && !!b && a.toXDR("base64") === b.toXDR("base64");
  if (!equal(actual, expected) || root.subInvocations.length !== (nested ? 1 : 0)) {
    throw Error("Unexpected authorization scope");
  }
  if (nested) {
    const sub = root.subInvocations[0];
    if (!equal(sub.function.contractFn, nested) || sub.subInvocations.length) throw Error("Unexpected deposit");
  }
  const passphrase = S.Networks.TESTNET;
  const signed = await S.authorizeEntry(entry, signer, sim.latestLedger + 140, passphrase, account);
  const operation = S.Operation.invokeHostFunction({func:tx.operations[0].func, auth:[signed]});
  return S.TransactionBuilder.cloneFrom(tx).clearOperations().addOperation(operation).build();
}
