import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { triggerContext, probeConformance } from "../scripts/live-conformance-monitor.mjs";

const fixture = JSON.parse(readFileSync(new URL("../fixtures/conformance-v0.1.0.json", import.meta.url), "utf8"));
const expected = fixture.fixtures.find(item => item.id.includes("authorization")).input.expected;
const responses = [
  { status: 200, body: { ok: true, mode: "read-only", fundsMoved: false } },
  { status: 200, body: { verdict: "settled", boundBy: "authorization", fundsMoved: false, evidence: { providers: ["a", "b"], blockNumber: 76304540, finalizedHeight: 77203970 } } },
  { status: 200, body: { verdict: "rejected", reasonCode: "amount_mismatch", evidence: { amount: expected.amount, providers: ["a", "b"] } } },
  { status: 400, body: { code: "BAD_REQUEST" } }
];

function controlledFetch(values = responses, requests = []) {
  return async (url, init) => {
    const value = values[requests.length];
    requests.push({ url, ...init });
    if (value instanceof Error) throw value;
    return new Response(JSON.stringify(value.body), { status: value.status, headers: { "cf-ray": "test-ray" } });
  };
}

test("classifies primary, fallback and manual independently of a supplied cron", () => {
  const now = new Date("2027-01-02T12:23:00Z");
  assert.equal(triggerContext({ eventName: "schedule", cron: "17 */6 * * *", now }).trigger, "primary_schedule");
  assert.equal(triggerContext({ eventName: "schedule", cron: "23 * * * *", now }).trigger, "hourly_fallback_schedule");
  const manual = triggerContext({ eventName: "workflow_dispatch", cron: "17 */6 * * *", now });
  assert.equal(manual.trigger, "manual");
  assert.equal(manual.cron, null);
  assert.throws(() => triggerContext({ eventName: "schedule", cron: "* * * * *", now }), /Unrecognized/);
  assert.throws(() => triggerContext({ eventName: "push", now }), /Unrecognized/);
});

for (const [startedAt, slot, offset] of [
  ["2027-01-02T00:16:59Z", "2027-01-01T18:17:00.000Z", 21599],
  ["2027-01-02T00:17:00Z", "2027-01-02T00:17:00.000Z", 0],
  ["2027-01-02T06:17:00Z", "2027-01-02T06:17:00.000Z", 0],
  ["2027-01-03T01:23:00Z", "2027-01-03T00:17:00.000Z", 3960],
  ["2027-01-02T19:23:00Z", "2027-01-02T18:17:00.000Z", 3960]
]) {
  test(`derives the latest reference slot at probe start ${startedAt}`, () => {
    const context = triggerContext({ eventName: "schedule", cron: "17 */6 * * *", now: new Date(startedAt) });
    assert.equal(context.referenceSlotStart, slot);
    assert.equal(context.secondsSinceReferenceSlot, offset);
    assert.equal(context.referenceSlotBasis, "probe_started_at");
    assert.equal(context.probeStartedAt, new Date(startedAt).toISOString());
  });
}

test("rejects invalid observation time", () => {
  assert.throws(() => triggerContext({ eventName: "workflow_dispatch", now: new Date("invalid") }), /Invalid observation time/);
});

test("executes all four original controls with public fixture terms", async () => {
  const requests = [];
  const result = await probeConformance(fixture, { fetcher: controlledFetch(responses, requests) });
  assert.equal(result.ok, true);
  assert.equal(result.checksPassed, 4);
  assert.equal(result.checksAttempted, 4);
  assert.deepEqual(result.checks.map(item => [item.name, item.ok]), [["health", true], ["settled", true], ["amount_mismatch", true], ["zero_hash", true]]);
  assert.equal(requests.length, 4);
  assert.equal(requests[0].url, "https://api.usebiu.com/health");
  assert.equal(requests[0].method, "GET");
  for (const request of requests.slice(1)) {
    assert.equal(request.url, "https://api.usebiu.com/v1/x402/verify");
    assert.equal(request.method, "POST");
    assert.equal(request.redirect, "error");
    assert.equal(request.credentials, "omit");
    assert.equal(request.headers.authorization, undefined);
  }
  const [settled, rejected, zero] = requests.slice(1).map(item => JSON.parse(item.body));
  assert.equal(settled.authorizationNonce, expected.authorizationNonce);
  assert.equal(rejected.amount, String(BigInt(expected.amount) + 1n));
  assert.equal(rejected.authorizationNonce, undefined);
  assert.equal(zero.transaction, "0x" + "0".repeat(64));
  assert.equal(zero.payer, undefined);
});

for (const [name, index, patch] of [
  ["health status", 0, { status: 503 }],
  ["health ok", 0, { body: { ok: false } }],
  ["health mode", 0, { body: { mode: "write" } }],
  ["health funds", 0, { body: { fundsMoved: true } }],
  ["settled status", 1, { status: 503 }],
  ["settled verdict", 1, { body: { verdict: "unavailable" } }],
  ["authorization binding", 1, { body: { boundBy: "other" } }],
  ["settled funds", 1, { body: { fundsMoved: true } }],
  ["settled provider quorum", 1, { body: { evidence: { providers: ["a"] } } }],
  ["rejected status", 2, { status: 503 }],
  ["rejected verdict", 2, { body: { verdict: "settled" } }],
  ["rejection reason", 2, { body: { reasonCode: "other" } }],
  ["rejected evidence amount", 2, { body: { evidence: { amount: "0", providers: ["a", "b"] } } }],
  ["rejected provider quorum", 2, { body: { evidence: { amount: expected.amount, providers: ["a"] } } }],
  ["zero hash status", 3, { status: 200 }],
  ["zero hash code", 3, { body: { code: "OTHER" } }]
]) {
  test(`reports ${name} failure after attempting every control`, async () => {
    const values = structuredClone(responses);
    values[index] = { ...values[index], ...patch, body: { ...values[index].body, ...patch.body } };
    const requests = [];
    const result = await probeConformance(fixture, { fetcher: controlledFetch(values, requests) });
    assert.equal(requests.length, 4);
    assert.equal(result.ok, false);
    assert.equal(result.checksAttempted, 4);
    assert.equal(result.checksPassed, 3);
    assert.equal(result.checks[index].ok, false);
    assert.ok(result.checks[index].error);
  });
}

test("network errors do not prevent later controls", async () => {
  const requests = [];
  const result = await probeConformance(fixture, { fetcher: controlledFetch([new Error("network unavailable"), ...responses.slice(1)], requests) });
  assert.equal(requests.length, 4);
  assert.equal(result.checksPassed, 3);
  assert.equal(result.ok, false);
  assert.match(result.checks[0].error, /network unavailable/);
});

test("unreadable JSON does not prevent later controls", async () => {
  let calls = 0;
  const fetcher = async () => {
    calls++;
    return new Response("invalid json", { status: 200 });
  };
  const result = await probeConformance(fixture, { fetcher });
  assert.equal(calls, 4);
  assert.equal(result.checksPassed, 0);
  assert.equal(result.ok, false);
});

test("bounds every request even when a fetcher ignores abort", async () => {
  const signals = [];
  const result = await probeConformance(fixture, { timeoutMs: 2, fetcher: async (_url, init) => {
    signals.push(init.signal);
    return new Promise(() => {});
  } });
  assert.equal(signals.length, 4);
  assert.equal(result.checksPassed, 0);
  assert.ok(signals.every(signal => signal.aborted));
  assert.ok(result.checks.every(item => /timed out/.test(item.error)));
});

for (const fail of [false, true]) {
  test(`CLI writes auditable JSON and summary with exit ${fail ? 1 : 0}`, () => {
    const directory = mkdtempSync(join(tmpdir(), "conformance-monitor-"));
    try {
      const summary = join(directory, "summary.md");
      const script = fileURLToPath(new URL("../scripts/live-conformance-monitor.mjs", import.meta.url));
      const values = structuredClone(responses);
      if (fail) values[0].body.ok = false;
      const preload = `let index = 0; const values = ${JSON.stringify(values)}; globalThis.fetch = async () => { const value = values[index++]; return new Response(JSON.stringify(value.body), {status: value.status}); };`;
      const child = spawnSync(process.execPath, ["--import", "data:text/javascript," + encodeURIComponent(preload), script], {
        encoding: "utf8",
        env: { ...process.env, GITHUB_EVENT_NAME: "schedule", MONITOR_CRON: "23 * * * *", GITHUB_RUN_ID: "123", GITHUB_RUN_ATTEMPT: "2", GITHUB_SHA: "a".repeat(40), GITHUB_STEP_SUMMARY: summary }
      });
      assert.equal(child.status, fail ? 1 : 0, child.stderr);
      const result = JSON.parse(child.stdout.trim());
      assert.equal(result.ok, !fail);
      assert.equal(result.trigger, "hourly_fallback_schedule");
      assert.equal(result.eventName, "schedule");
      assert.equal(result.runId, "123");
      assert.equal(result.runAttempt, "2");
      assert.equal(result.sha, "a".repeat(40));
      assert.equal(result.checksAttempted, 4);
      assert.equal(result.checksPassed, fail ? 3 : 4);
      const markdown = readFileSync(summary, "utf8");
      assert.match(markdown, fail ? /FAIL/ : /PASS/);
      assert.match(markdown, /hourly_fallback_schedule/);
      assert.match(markdown, /probe start/);
      assert.match(markdown, /Manual runs are excluded/);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
}
