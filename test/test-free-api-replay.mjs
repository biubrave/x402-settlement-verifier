import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { FREE_ENDPOINT, SEPOLIA_SAMPLE, verifyViaFreeApi, runReplay } from "../examples/free-api-replay.mjs";

const CANONICAL_FREE_ENDPOINT = "https://api.usebiu.com/v1/x402/verify";

test("standalone and package replay entry points default to the official free verification API", async () => {
  assert.equal(FREE_ENDPOINT, CANONICAL_FREE_ENDPOINT);
  const packaged = await import("x402-settlement-verifier/replay");
  assert.equal(packaged.FREE_ENDPOINT, CANONICAL_FREE_ENDPOINT);
  assert.equal(packaged.verifyViaFreeApi, verifyViaFreeApi);
});

const envelope = (verdict, extra = {}) => ({
  ok: true, schema: "biu-x402-settlement/v1", readOnly: true,
  fundsMoved: false, stored: false, verdict,
  ...(verdict === "settled" ? { boundBy: "authorization" } : {}), ...extra,
});
const response = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json", ...headers },
});

test("sample matches the existing public authorization fixture; flat HTTP input", async () => {
  const fixture = JSON.parse(await readFile(new URL("../fixtures/conformance-v0.1.0.json", import.meta.url)));
  const { transaction, expected } = fixture.fixtures[0].input;
  assert.deepEqual(SEPOLIA_SAMPLE, { transaction, ...expected });
  const observation = await verifyViaFreeApi(SEPOLIA_SAMPLE, { fetcher: async (url, options) => {
    assert.equal(url, FREE_ENDPOINT);
    assert.equal(options.method, "POST");
    assert.equal(options.redirect, "error");
    assert.equal(options.credentials, "omit");
    assert.deepEqual(JSON.parse(options.body), SEPOLIA_SAMPLE);
    assert.deepEqual(Object.keys(options.headers).sort(), ["accept", "content-type"]);
    assert(options.signal instanceof AbortSignal);
    return response(envelope("settled"), 200, { "cf-ray": "test-ray" });
  } });
  assert.equal(observation.status, "checked");
  assert.equal(observation.cfRay, "test-ray");
});

test("replay is exactly two serial requests with only amount +1 and writes original results", async () => {
  const requests = [], outputs = [];
  let active = false;
  const matched = await runReplay({ fetcher: async (url, options) => {
    assert.equal(url, CANONICAL_FREE_ENDPOINT);
    assert.equal(active, false);
    active = true;
    const request = JSON.parse(options.body);
    requests.push(request);
    await Promise.resolve();
    active = false;
    return response(envelope(request.amount === "1000" ? "settled" : "rejected"));
  }, write: line => outputs.push(JSON.parse(line)) });
  assert.equal(matched, true);
  assert.deepEqual(requests, [SEPOLIA_SAMPLE, { ...SEPOLIA_SAMPLE, amount: "1001" }]);
  assert.deepEqual(outputs.map(o => [o.case, o.matched, o.result.verdict]), [
    ["exact-amount", true, "settled"], ["amount-plus-one", true, "rejected"],
  ]);
  assert(outputs.every(o => o.endpoint === CANONICAL_FREE_ENDPOINT));
  assert.equal(outputs[1].result.boundBy, undefined);
});

for (const verdict of ["pending", "unavailable", "contradictory"]) {
  test(`${verdict} is an observed verdict, not a matched positive or failed payment`, async () => {
    const outputs = [];
    const matched = await runReplay({ fetcher: async () => response(envelope(verdict)),
      write: line => outputs.push(JSON.parse(line)) });
    assert.equal(matched, false);
    assert.equal(outputs.length, 2);
    assert(outputs.every(o => o.status === "checked" && !o.matched && o.result.verdict === verdict));
  });
}

for (const status of [400, 402, 429, 503]) {
  test(`HTTP ${status} stops replay without retry, payment or synthetic verdict`, async () => {
    let calls = 0;
    const outputs = [];
    const matched = await runReplay({ fetcher: async () => {
      calls++;
      return response({ error: "not completed" }, status, { "retry-after": "15" });
    }, write: line => outputs.push(JSON.parse(line)) });
    assert.equal(matched, false);
    assert.equal(calls, 1);
    assert.equal(outputs[0].status, "http-error");
    assert.equal(outputs[0].httpStatus, status);
    assert.equal(outputs[0].retryAfter, "15");
    assert.equal(outputs[0].result, null);
  });
}

test("transport, redirect rejection, timeout and invalid JSON never establish a verdict", async () => {
  for (const error of [new TypeError("fetch failed"), new DOMException("timed out", "TimeoutError"), new SyntaxError("bad JSON")]) {
    let calls = 0;
    const outputs = [];
    assert.equal(await runReplay({ fetcher: async () => { calls++; throw error; },
      write: line => outputs.push(JSON.parse(line)) }), false);
    assert.equal(calls, 1);
    assert.equal(outputs[0].status, "request-error");
    assert.equal(outputs[0].result, null);
    assert(!outputs[0].error.includes("fetch failed"));
  }
});

test("invalid envelope, unsafe flags, unknown verdict and missing binding fail closed", async () => {
  for (const data of [null, {}, envelope("unknown"), envelope("settled", { boundBy: undefined }),
    envelope("settled", { ok: false }), envelope("settled", { schema: "other" }),
    envelope("settled", { readOnly: false }), envelope("settled", { fundsMoved: true }),
    envelope("settled", { stored: true })]) {
    const observation = await verifyViaFreeApi(SEPOLIA_SAMPLE, { fetcher: async () => response(data) });
    assert.equal(observation.status, "invalid-response");
    assert.equal(observation.result, null);
  }
});

test("amount-only is valid API output but not the authorization fixture's expected result", async () => {
  const outputs = [];
  assert.equal(await runReplay({ fetcher: async () => response(envelope("settled", { boundBy: "amount-only" })),
    write: line => outputs.push(JSON.parse(line)) }), false);
  assert.equal(outputs[0].status, "checked");
  assert.equal(outputs[0].matched, false);
});

test("a slow request is aborted by the actual timeout signal", async () => {
  let keepAlive;
  try {
    // AbortSignal.timeout is unref'd; keep the test process alive until it fires.
    keepAlive = setInterval(() => {}, 50);
    const observation = await verifyViaFreeApi(SEPOLIA_SAMPLE, { timeoutMs: 10,
      fetcher: async (_url, { signal }) => new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(signal.reason), { once: true });
      }) });
    assert.equal(observation.status, "request-error");
    assert.match(observation.error, /^TimeoutError:/);
  } finally { clearInterval(keepAlive); }
});
