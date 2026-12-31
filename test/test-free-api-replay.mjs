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

const limited = (scope, retryAfter = "60", code = "RATE_LIMITED", status = 429) =>
  response({ ok: false, code, scope }, status, { "retry-after": retryAfter });

for (const scope of ["client", "edge"]) {
  test(`BIU 429 ${scope} preserves the full delay by default and when over budget`, async () => {
    for (const retryRateLimit of [false, true]) {
      let calls = 0;
      const obs = await verifyViaFreeApi(SEPOLIA_SAMPLE, {
        retryRateLimit, fetcher: async () => { calls++; return limited(scope); },
      });
      assert.equal(calls, 1);
      assert.equal(obs.httpStatus, 429);
      assert.equal(obs.scope, scope);
      assert.equal(obs.retryAfter, "60");
      assert.equal(obs.result, null);
    }
  });
}

test("explicit retry reuses the read-only body and signal exactly once, even on another 429", async () => {
  for (const success of [false, true]) {
    const calls = [];
    const request = { ...SEPOLIA_SAMPLE };
    const obs = await verifyViaFreeApi(request, { retryRateLimit: true, fetcher: async (url, init) => {
      calls.push({ url, ...init });
      request.amount = "2";
      return success && calls.length === 2 ? response(envelope("pending")) : limited("edge", "0");
    } });
    assert.equal(calls.length, 2);
    assert.equal(calls[0].url, FREE_ENDPOINT);
    assert.deepEqual(calls[1], calls[0]);
    assert.equal(calls[1].signal, calls[0].signal);
    assert.equal(calls[1].body, JSON.stringify(SEPOLIA_SAMPLE));
    assert.deepEqual(Object.keys(calls[1].headers).sort(), ["accept", "content-type"]);
    assert.equal(obs.scope, success ? null : "edge");
    assert.equal(obs.status, success ? "checked" : "http-error");
  }
});

test("non-200, non-BIU and malformed errors never settle or trigger retries", async () => {
  for (const item of [response(envelope("settled"), 202), limited("client", "0", "OTHER"),
    limited("other", "0"), limited("client", "-2"), limited("client", "0.5"), limited("edge", "999999999"),
    new Response("oops", {status:429}), ...[402,403,503].map(s => limited("edge", "0", "RATE_LIMITED", s))]) {
    let calls = 0;
    const obs = await verifyViaFreeApi(SEPOLIA_SAMPLE, {
      retryRateLimit: true, fetcher: async () => { calls++; return item; },
    });
    assert.equal(calls, 1);
    assert.equal(obs.result, null);
    assert.equal(obs.status, "http-error");
  }
});

test("retry transport failure clears the first 429 metadata", async () => {
  let calls = 0;
  const obs = await verifyViaFreeApi(SEPOLIA_SAMPLE, { retryRateLimit: true, fetcher: async () => {
    if (++calls === 1) return limited("client", "0");
    throw new TypeError("offline");
  } });
  assert.equal(calls, 2);
  assert.equal(obs.status, "request-error");
  for (const key of ["scope", "cfRay", "retryAfter", "httpStatus", "result"]) assert.equal(obs[key], null);
});
