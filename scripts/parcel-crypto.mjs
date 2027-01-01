/** Node's Web Crypto API. Binary input via stdin only. Never write keys to a log. */
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";

const limit = 32 * 1024 * 1024;
const input = readFileSync(0);
const mode = process.argv[2];
async function apply(method, key, nonce, data) {
  const k = await crypto.subtle.importKey("raw", key, "AES-GCM", false, [method]);
  return Buffer.from(await crypto.subtle[method]({ name:"AES-GCM", iv:nonce }, k, data));
}

if (mode === "sizes") {
  const sizes = JSON.parse(input);
  if (!Array.isArray(sizes) || sizes.length > 10000 ||
      !sizes.every(n => Number.isSafeInteger(n) && n > 0 && n <= limit) ||
      sizes.reduce((a,b) => a+b,0) > 512*1024*1024) throw Error("Unexpected size study");
  for (const n of sizes) {
    const body = randomBytes(n), key = randomBytes(32), iv = randomBytes(12);
    const blob = await apply("encrypt", key, iv, body);
    if (blob.length !== n+16 || !body.equals(await apply("decrypt", key, iv, blob))) {
      throw Error("File differs");
    }
  }
  console.log(sizes.length);
} else {
  if (!["encrypt","decrypt"].includes(mode)) throw Error("Unknown file operation");
  const n = input.length - 44 - (mode === "decrypt" ? 16 : 0);
  if (n < 1 || n > limit) throw Error("Invalid file length");
  process.stdout.write(await apply(mode, input.subarray(0,32), input.subarray(32,44), input.subarray(44)));
}
