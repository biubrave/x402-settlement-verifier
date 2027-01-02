import assert from "node:assert/strict";
import { appendFileSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const PRIMARY_CRON = "17 */6 * * *";
export const FALLBACK_CRON = "23 * * * *";
const PERIOD_MS = 6 * 60 * 60 * 1000;
const OFFSET_MS = 17 * 60 * 1000;
const API = "https://api.usebiu.com";

export function triggerContext({ eventName, cron = "", runId = "", runAttempt = "", sha = "", now = new Date() }) {
  assert.ok(Number.isFinite(now.getTime()), "Invalid observation time");
  let trigger;
  if (eventName === "workflow_dispatch") trigger = "manual";
  else if (eventName === "schedule" && cron === PRIMARY_CRON) trigger = "primary_schedule";
  else if (eventName === "schedule" && cron === FALLBACK_CRON) trigger = "hourly_fallback_schedule";
  else throw new Error("Unrecognized monitor trigger");

  // GitHub does not supply the original scheduled-for time. This reference is
  // derived from actual probe start, including when a run arrives hours later.
  const boundary = Math.floor((now.getTime() - OFFSET_MS) / PERIOD_MS) * PERIOD_MS + OFFSET_MS;
  return {
    trigger, eventName, cron: eventName === "schedule" ? cron : null, runId, runAttempt, sha,
    probeStartedAt: now.toISOString(),
    referenceSlotStart: new Date(boundary).toISOString(),
    referenceSlotBasis: "probe_started_at",
    secondsSinceReferenceSlot: Math.floor((now.getTime() - boundary) / 1000)
  };
}

export async function probeConformance(fixture, { fetcher = globalThis.fetch, timeoutMs = 20000 } = {}) {
  const authCase = fixture.fixtures.find(item => item.id.includes("authorization"));
  assert.ok(authCase, "Missing authorization fixture");
  const { expected: exp, transaction } = authCase.input;
  const terms = { network: exp.network, payTo: exp.payTo, amount: exp.amount, payer: exp.payer, transaction };
  const checks = [];
  let settledEvidence;

  async function request(name, path, body) {
    const controller = new AbortController();
    let timer;
    try {
      return await Promise.race([
        (async () => {
          const response = await fetcher(API + path, {
            method: body ? "POST" : "GET", redirect: "error", cache: "no-store", credentials: "omit",
            headers: { "content-type": "application/json", "user-agent": "biu-live-conformance-monitor/1.1" },
            ...(body ? { body: JSON.stringify(body) } : {}), signal: controller.signal
          });
          return { status: response.status, cfRay: response.headers.get("cf-ray"), body: await response.json() };
        })(),
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(new Error(name + " probe timed out"));
          }, timeoutMs);
        })
      ]);
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  }

  async function attempt(name, path, body, validate) {
    let response;
    try {
      response = await request(name, path, body);
      validate(response);
      checks.push({ name, ok: true, status: response.status, cfRay: response.cfRay });
    } catch (error) {
      checks.push({ name, ok: false, status: response?.status ?? null, cfRay: response?.cfRay ?? null, error: error.message });
    }
  }

  await attempt("health", "/health", undefined, ({ status, body }) => {
    assert.equal(status, 200);
    assert.equal(body.ok, true);
    assert.equal(body.mode, "read-only");
    assert.equal(body.fundsMoved, false);
  });
  await attempt("settled", "/v1/x402/verify", { ...terms, authorizationNonce: exp.authorizationNonce }, ({ status, body }) => {
    assert.equal(status, 200);
    assert.equal(body.verdict, "settled");
    assert.equal(body.boundBy, "authorization");
    assert.equal(body.fundsMoved, false);
    assert.ok(Array.isArray(body.evidence?.providers) && body.evidence.providers.length >= 2);
    settledEvidence = body.evidence;
  });
  await attempt("amount_mismatch", "/v1/x402/verify", { ...terms, amount: String(BigInt(exp.amount) + 1n) }, ({ status, body }) => {
    assert.equal(status, 200);
    assert.equal(body.verdict, "rejected");
    assert.equal(body.reasonCode, "amount_mismatch");
    assert.equal(body.evidence?.amount, exp.amount);
    assert.ok(Array.isArray(body.evidence?.providers) && body.evidence.providers.length >= 2);
  });
  const zeroHashTerms = { network: exp.network, payTo: exp.payTo, amount: exp.amount, transaction: "0x" + "0".repeat(64) };
  await attempt("zero_hash", "/v1/x402/verify", zeroHashTerms, ({ status, body }) => {
    assert.equal(status, 400);
    assert.equal(body.code, "BAD_REQUEST");
  });

  const checksPassed = checks.filter(check => check.ok).length;
  return {
    ok: checksPassed === 4, checkedAt: new Date().toISOString(), checksAttempted: checks.length, checksPassed, checks,
    blockNumber: settledEvidence?.blockNumber, finalizedHeight: settledEvidence?.finalizedHeight
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let context;
  try {
    context = triggerContext({
      eventName: process.env.GITHUB_EVENT_NAME, cron: process.env.MONITOR_CRON,
      runId: process.env.GITHUB_RUN_ID, runAttempt: process.env.GITHUB_RUN_ATTEMPT, sha: process.env.GITHUB_SHA
    });
    const fixture = JSON.parse(readFileSync(new URL("../fixtures/conformance-v0.1.0.json", import.meta.url), "utf8"));
    const result = { ...context, ...await probeConformance(fixture) };
    console.log(JSON.stringify(result));
    if (process.env.GITHUB_STEP_SUMMARY) {
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, [
        "## Read-only public conformance " + (result.ok ? "PASS" : "FAIL"),
        "",
        "Trigger " + result.trigger + " with cron " + (result.cron ?? "none") + ". Run " + result.runId + ", attempt " + result.runAttempt + ".",
        "Observed from " + result.probeStartedAt + " through " + result.checkedAt + ".",
        "Checks passed " + result.checksPassed + "/4. Checks attempted " + result.checksAttempted + "/4.",
        "",
        "| Check | Result | HTTP status |",
        "| --- | --- | --- |",
        ...result.checks.map(check => "| " + check.name + " | " + (check.ok ? "PASS" : "FAIL") + " | " + (check.status ?? "unavailable") + " |"),
        "",
        "Reference slot " + result.referenceSlotStart + ", with an offset of " + result.secondsSinceReferenceSlot + " seconds.",
        "The reference slot is derived from probe start. Its offset does not measure scheduler latency or establish the original scheduled-for time.",
        "Manual runs are excluded from scheduled recovery evidence. A fallback run proves only that the fallback executed.",
        ""
      ].join("\n"));
    }
    if (!result.ok) {
      console.error("Read-only conformance failed with " + result.checksPassed + "/4 checks passed");
      process.exitCode = 1;
    }
  } catch (error) {
    console.error(JSON.stringify({ ...context, ok: false, error: error.message }));
    process.exitCode = 1;
  }
}
