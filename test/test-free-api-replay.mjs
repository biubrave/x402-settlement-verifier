import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { FREE_ENDPOINT, SEPOLIA_SAMPLE, verifyViaFreeApi, runReplay } from "../examples/free-api-replay.mjs";
import { verifyX402Http } from "../src/x402-http.mjs";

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

// Exercise the real HTTP adapter and verifier against both recorded provider views.
const fixture = JSON.parse(await readFile(new URL("../fixtures/conformance-v0.1.0.json", import.meta.url)));
const snapshot = fixture.rpcSnapshot;
async function recordedRpc(url, options) {
  assert(snapshot.providers.includes(url));
  const { id, method, params } = JSON.parse(options.body);
  const key = method === "eth_getBlockByNumber"
    ? method + (params[0] === "finalized" ? "_finalized" : "_tx") : method;
  assert(Object.hasOwn(snapshot, key));
  return Response.json({ jsonrpc: "2.0", id, result: snapshot[key] });
}
const recorded = {};
for (const amount of ["1000", "1001"]) {
  recorded[amount] = await verifyX402Http({ ...SEPOLIA_SAMPLE, amount }, recordedRpc,
    { providers: snapshot.providers, log: () => {} });
}
// Hosted /v1/x402/verify attaches reasonCode="amount_mismatch" and observed transfer evidence
// for the insufficient-amount negative control (without boundBy).
recorded["1001"] = {
  ...recorded["1001"],
  reasonCode: "amount_mismatch",
  evidence: structuredClone(recorded["1000"].evidence),
};

test("sample matches the existing public authorization fixture; flat HTTP input", async () => {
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
    return response(recorded[request.amount]);
  }, write: line => outputs.push(JSON.parse(line)) });
  assert.equal(matched, true);
  assert.deepEqual(requests, [SEPOLIA_SAMPLE, { ...SEPOLIA_SAMPLE, amount: "1001" }]);
  assert.deepEqual(outputs.map(o => [o.case, o.matched, o.result.verdict]), [
    ["exact-amount", true, "settled"], ["amount-plus-one", true, "rejected"],
  ]);
  assert(outputs.every(o => o.endpoint === CANONICAL_FREE_ENDPOINT));
  assert.deepEqual(outputs.map(o => o.result), [recorded["1000"], recorded["1001"]]);
  assert.equal(outputs[1].result.boundBy, undefined);
});

async function replayWithChange(amount, change) {
  const results = structuredClone(recorded);
  change(results[amount]);
  const outputs = [];
  const matched = await runReplay({
    fetcher: async (_, options) => response(results[JSON.parse(options.body).amount]),
    write: line => outputs.push(JSON.parse(line)),
  });
  assert.deepEqual(outputs.map(o => o.status), ["checked", "checked"]);
  return { matched, cases: outputs.map(o => o.matched) };
}

test("equivalent representations of transfer log 37 match the same historical event", async () => {
  for (const logIndex of [37, "0x25", "37"]) {
    const replay = await replayWithChange("1000", r => {
      r.evidence.logIndex = logIndex;
      // The quorum and current finality height can change between checks.
      r.evidence.providers = ["https://a.example", "https://b.example"];
      r.evidence.finalizedHeight = r.evidence.blockNumber;
    });
    assert.deepEqual(replay, { matched: true, cases: [true, true] });
  }
});

const differentHash = "0x" + "0".repeat(64);
const wrongReference = {
  network: "eip155:8453",
  transaction: differentHash,
};
const wrongEvidence = {
  transaction: differentHash, token: SEPOLIA_SAMPLE.payTo, from: SEPOLIA_SAMPLE.payTo,
  to: SEPOLIA_SAMPLE.payer, amount: "1001", blockNumber: "76304541", blockHash: differentHash,
  blockTimestamp: "1798182777", logIndex: "0x24", finalizedHeight: "76304539",
  providers: ["https://rpc.example/a", "https://rpc.example/b"],
};
for (const [field, value] of Object.entries(wrongEvidence)) {
  test(`exact amount requires the fixture's settlement evidence for ${field}`, async () => {
    for (const replacement of [undefined, null, value]) {
      const replay = await replayWithChange("1000", r => { r.evidence[field] = replacement; });
      assert.deepEqual(replay, { matched: false, cases: [false, true] });
    }
  });
}

test("a settlement verdict alone or an incomplete HTTPS quorum cannot match", async () => {
  for (const providers of [[], ["https://a.example"], ["https://a.example", "http://b.example"],
    ["https://a.example", "invalid"], ["https://a.example", "https://A.EXAMPLE."],
    ["https://a.example", "https://user@b.example"]]) {
    const replay = await replayWithChange("1000", r => { r.evidence.providers = providers; });
    assert.deepEqual(replay, { matched: false, cases: [false, true] });
  }
  const replay = await replayWithChange("1000", r => { delete r.evidence; });
  assert.deepEqual(replay, { matched: false, cases: [false, true] });
});

for (const amount of ["1000", "1001"]) {
  test(`the ${amount} control requires the same network and transaction`, async () => {
    for (const [field, value] of Object.entries(wrongReference)) {
      const replay = await replayWithChange(amount, r => { r[field] = value; });
      assert.deepEqual(replay, { matched: false, cases: [amount !== "1000", amount !== "1001"] });
    }
  });
}

test("neither replay control sent a facilitator claim or yielded a provider disagreement", async () => {
  for (const amount of ["1000", "1001"]) {
    for (const patch of [
      { facilitatorClaimedSuccess: true }, { facilitatorClaimedSuccess: false },
      { facilitatorClaimedSuccess: undefined }, { facilitatorClaimContradicted: true },
      { facilitatorClaimContradicted: undefined },
      { observations: [{ provider: "https://rpc.example", verdict: "pending" }] },
    ]) {
      const replay = await replayWithChange(amount, r => Object.assign(r, patch));
      assert.deepEqual(replay, { matched: false, cases: [amount !== "1000", amount !== "1001"] });
    }
  }
});

test("the negative control requires exact amount_mismatch metadata, no boundBy, and full observed evidence", async () => {
  for (const patch of [
    { reason: undefined }, { reason: "Transaction reverted." },
    { reason: "Transferred 999 units, less than the expected 1001." },
    { reason: "Transferred 1000 units, less than the expected 1002." },
    { reasonCode: undefined }, { reasonCode: "wrong_recipient" },
    { boundBy: "authorization" }, { boundBy: "amount-only" },
    { evidence: undefined }, { evidence: null },
  ]) {
    const replay = await replayWithChange("1001", r => Object.assign(r, patch));
    assert.deepEqual(replay, { matched: false, cases: [true, false] });
  }
  for (const [field, value] of Object.entries(wrongEvidence)) {
    for (const replacement of [undefined, null, value]) {
      const replay = await replayWithChange("1001", r => { r.evidence[field] = replacement; });
      assert.deepEqual(replay, { matched: false, cases: [true, false] });
    }
  }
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
  const replay = await replayWithChange("1000", r => { r.boundBy = "amount-only"; });
  assert.deepEqual(replay, { matched: false, cases: [false, true] });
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
