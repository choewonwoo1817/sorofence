// Pin the two sets of inputs used for the public demonstration and fee model.
const digests = {
  "worker-race.json":"3cc1e7782088c066854416d0efa235e9b2897fceedb7595086036b5f0095a5b0",
  "handoff.json":"e5130a08f9a11b50e1a48de15f8ab88ac91c64de00e83a68f7eaaee6e19a8923",
};

export async function workerRecords(name, get = fetch) {
  if (!Object.hasOwn(digests, name)) throw Error("Unknown worker trial");
  const response = await get(name, {credentials:"omit", redirect:"error", signal:AbortSignal.timeout(10000)});
  if (!response.ok) throw Error("Worker records unavailable");
  const bytes = await response.arrayBuffer();
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  const actual = Array.from(digest, n => n.toString(16).padStart(2,"0")).join("");
  if (actual !== digests[name]) throw Error("Worker records changed");
  return JSON.parse(new TextDecoder().decode(bytes));
}
