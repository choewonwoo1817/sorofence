import assert from "node:assert/strict";
import test from "node:test";
import { ApiError, apiGet, apiPost, endpoints, mergeLiveStatus } from "../src/api.ts";
import { readLanguage, saveLanguage } from "../src/preferences.ts";

test("resolved polling failures preserve same-vault forms but cannot authorize writes", () => {
  const previous = { ok: true, contract_id: "vault-a", source: "rpc", owner: "owner", agents: [{ address: "agent" }] };
  const failed = { ok: false, contract_id: "vault-a", source: "rpc", error: "unavailable" };
  const merged = mergeLiveStatus(previous, failed);
  assert.equal(merged.agents, previous.agents);
  assert.equal(merged.owner, previous.owner);
  assert.equal(merged.ok, false);
  assert.equal(mergeLiveStatus(previous, { ...failed, contract_id: "vault-b" }).agents, undefined);
  const recovered = { ...previous, owner: "new-owner" };
  assert.equal(mergeLiveStatus(merged, recovered), recovered);
});

test("language remains optional when site storage is disabled or full", (t) => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "window");
  t.after(() => {
    if (original) Object.defineProperty(globalThis, "window", original);
    else delete globalThis.window;
  });
  globalThis.window = { get localStorage() { throw new Error("disabled"); } };
  assert.equal(readLanguage(), "en");
  assert.doesNotThrow(() => saveLanguage("ko"));
  const values = new Map();
  globalThis.window = { localStorage: {
    getItem: (k) => values.get(k),
    setItem: (k, v) => values.set(k, v),
  } };
  saveLanguage("ko");
  assert.equal(readLanguage(), "ko");
  window.localStorage.setItem = () => { throw new Error("full"); };
  assert.doesNotThrow(() => saveLanguage("en"));
});

test("an HTML shell, missing content and invalid JSON shapes cannot be used as API data", async (t) => {
  const bodies = ["<html></html>", "", "null", "[]", "true", "42", "{}", "not ready"];
  const mock = t.mock.method(globalThis, "fetch", async () => new Response(bodies.shift()));
  for (let i = 0; i < 6; i++) {
    await assert.rejects(apiGet("/api/state?refresh=1"), (e) =>
      e instanceof ApiError && e.message === "Expected a JSON object from /api/state");
  }
  assert.deepEqual(await apiGet("/api/state"), {});
  await assert.rejects(apiPost("/api/example", {}), ApiError);
  assert.equal(mock.mock.callCount(), 8);
});

test("structured HTTP errors preserve their message and status", async (t) => {
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({ detail: { code: "not_ready", detail: "Starting up" } }, { status: 503 }));
  await assert.rejects(apiGet("/api/state"), (e) =>
    e instanceof ApiError && e.status === 503 && e.message === "Starting up");
});

test("incomplete startup responses surface as errors instead of reaching the views", async (t) => {
  const bodies = [
    {}, { mode: "testnet", decisions: [], deployments: [], evidence: { status: "DEPLOYED" } },
    { ok: true, contract_id: "vault" }, { ok: true, events: {} },
    { available: true, resources: [], scenarios: [] },
  ];
  t.mock.method(globalThis, "fetch", async () => Response.json(bodies.shift()));
  for (const load of [endpoints.state, endpoints.state, endpoints.liveStatus, endpoints.liveEvents, endpoints.catalog]) {
    await assert.rejects(load(), (e) => e instanceof ApiError && e.message.startsWith("Incomplete response from /api/"));
  }
});

test("missing deployment data and offline responses remain usable", async (t) => {
  const bodies = [
    { available: false, resources: [], scenarios: [] },
    { ok: false, source: "soroban-rpc", error: "no deployment" },
    { ok: false, snapshot: { agents: [] } },
    { ok: false, events: [] },
  ];
  t.mock.method(globalThis, "fetch", async () => Response.json(bodies.shift()));
  assert.equal((await endpoints.catalog()).available, false);
  assert.equal((await endpoints.liveStatus()).ok, false);
  assert.deepEqual((await endpoints.liveStatus()).snapshot.agents, []);
  assert.deepEqual((await endpoints.liveEvents()).events, []);
});

test("recovery requires all five recorded steps", async (t) => {
  const trial = { quorum: 1, registry_id: "test", steps: [] };
  const body = { mode: "testnet", decisions: [], deployments: [], evidence: { status: "DEPLOYED" },
    parity: { ready: true }, recovery_timeline: trial };
  t.mock.method(globalThis, "fetch", async () => Response.json(body));
  for (let i = 0; i < 5; i++) {
    await assert.rejects(endpoints.state(), ApiError);
    trial.steps.push({ ledger: i + 1, tx_hash: String(i).repeat(64), outcome: "ok" });
  }
  assert.deepEqual(await endpoints.state(), body);
});


test("API tokens attach to local writes and forced live reads and are cleared explicitly", async (t) => {
  const { setApiToken } = await import("../src/api.ts");
  const mock = t.mock.method(globalThis, "fetch", async () => new Response("{}"));
  t.after(() => setApiToken(""));
  assert.equal(setApiToken("한글"), false);
  assert.equal(setApiToken("“quoted”"), false);
  assert.equal(setApiToken("test-token"), true);
  await apiPost("/api/example", {});
  assert.equal(mock.mock.calls[0].arguments[1].headers.Authorization, "Bearer test-token");
  assert.equal(mock.mock.calls[0].arguments[1].redirect, "error");
  for (const path of ["https://example.com/api/write", "//example.com/api/write", "/api/../write"]) {
    await assert.rejects(apiPost(path, {}));
  }
  await apiGet("/api/state");
  assert.equal(mock.mock.calls[1].arguments[1].headers.Authorization, undefined);
  await apiGet("/api/live/events?limit=5&refresh=1");
  const options = mock.mock.calls[2].arguments[1];
  assert.equal(options.headers.Authorization, "Bearer test-token");
  assert.equal(options.redirect, "error");
  setApiToken("");
  await apiPost("/api/example", {});
  assert.equal(mock.mock.calls[3].arguments[1].headers.Authorization, undefined);
});

test("wallet keeps the prepared transaction link on a lost response and never resends", async (t) => {
  const hash = "a".repeat(64);
  const receipt = { hash, ok: true, status: "SUCCESS", ledger: 52 };
  const replies = [
    () => { throw new TypeError("lost response"); },
    () => new Response("unavailable", { status: 502 }),
    () => Response.json({ ...receipt, hash: "b".repeat(64) }),
    () => Response.json({ ...receipt, ledger: 0 }),
    () => Response.json(receipt),
    () => new Response("changed", { status: 400 }),
  ];
  const mock = t.mock.method(globalThis, "fetch", async (_path, init) => {
    assert.equal(JSON.parse(init.body).expected_hash, hash);
    return replies.shift()();
  });
  for (let i = 0; i < 4; i++) {
    const result = await endpoints.ownerSubmit("signed", hash);
    assert.equal(result.status, "UNCONFIRMED");
    assert.equal(result.ok, false);
    assert.ok(result.explorer_url.endsWith("/" + hash));
  }
  assert.equal((await endpoints.ownerSubmit("signed", hash)).status, "SUCCESS");
  await assert.rejects(endpoints.ownerSubmit("signed", hash), ApiError);
  await assert.rejects(endpoints.ownerSubmit("signed", ""), /Missing prepared/);
  assert.equal(mock.mock.callCount(), 6);
});
