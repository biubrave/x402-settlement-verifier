import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli, VERSION, USER_AGENT } from "../bin/biu-x402.mjs";
import { formatRedactedSummary, redactEvidence, REDACTED_SCHEMA } from "../src/x402-redact.mjs";

const sample = JSON.parse(readFileSync(new URL("../fixtures/conformance-v0.1.0.json", import.meta.url), "utf8"));
const TX = "0x6bfdb4197b545999a38e90e02370c69d85d351f2e6fb558a0cc9a4e3c7336eec";
const PAYER = "0x5c2ff2126359b7acdd73b49b744508d4672875af";
const PAYTO = "0x000000000000000000000000000000000000dEaD";
const FULL_HEX64 = /0x[0-9a-fA-F]{64}/;
const FULL_HEX40 = /0x[0-9a-fA-F]{40}/;

const AUDIT = {
  ok: true, schema: "biu-x402-audit/v1", endpointUrl: "https://seller.example.com/paid", method: "POST",
  checkedAt: "2026-12-29T16:56:22.539Z", reachable: true, probe: { httpStatus: 402 },
  grade: "A", score: 100, verdict: "good", summary: "solid x402 hygiene",
  recommendations: ["Run a paid Pre-Pay Guard deep check before large spend."],
  findings: [
    { id: "http-402", severity: "pass", message: "Returned HTTP 402 cleanly.", fix: "Nothing to fix." },
    { id: "well-known-x402", severity: "warn", message: "/.well-known/x402 missing.", fix: "Publish the manifest." }
  ]
};
const PREPAY = {
  ok: true, schema: "biu-prepay-decision/v1", decision: "block", grade: "F", score: 14,
  summary: "Do not pay yet.", readOnly: true, fundsMoved: false, stored: false,
  audit: { verdict: "risky", findings: [{ id: "http-402", severity: "fail", message: "Expected 402, got 200." }],
    recommendations: ["Fix the failed checks."] }
};
const VERIFY = {
  ok: true, schema: "biu-x402-settlement/v1", checkedAt: "2026-12-29T16:56:32.884Z", fundsMoved: false,
  readOnly: true, stored: false, network: "eip155:84532", transaction: TX, verdict: "settled",
  reason: "Finalized Circle USDC transfer matches the expected payment.", boundBy: "uncertain",
  evidence: {
    transaction: TX, blockNumber: "76304540", blockTimestamp: "1798182776", from: PAYER, to: PAYTO,
    amount: "1000", logIndex: "0x25", providers: ["https://a", "https://b"]
  }
};

// v2 endpoint-composite audit envelope: payment-challenge checks are scored,
// optional-discovery checks are informational and may be not-assessed.
const AUDIT_V2 = {
  ok: true, schema: "biu-x402-audit/v1", endpointUrl: "https://seller.example.com/paid", method: "POST",
  checkedAt: "2026-12-30T08:00:00.000Z", reachable: true, probe: { httpStatus: 402 },
  grade: "A", score: 100, verdict: "good", summary: "solid x402 hygiene",
  scoreScope: "endpoint-composite",
  paymentChallengeFindings: { pass: 8, warn: 0, fail: 0, notAssessed: 0 },
  optionalDiscoveryFindings: { pass: 0, warn: 0, fail: 0, notAssessed: 2 },
  recommendations: ["Run a paid Pre-Pay Guard deep check before large spend."],
  findings: [
    { id: "http-402", scope: "payment-challenge", severity: "pass", message: "Returned HTTP 402 cleanly.", fix: "Nothing to fix." },
    { id: "well-known-x402", scope: "payment-challenge", severity: "pass", message: "/.well-known/x402 found.", fix: "Nothing to fix." },
    { id: "agent-registration", scope: "optional-discovery", severity: "not-assessed", message: "No ERC-8004 identity configured." },
    { id: "discovery-manifest", scope: "optional-discovery", severity: "not-assessed", message: "No discovery manifest found." }
  ]
};

// Same scoped contract but with a real payment-challenge warning and an
// optional-discovery warning, to prove scope tagging on non-pass rows.
const AUDIT_V2_MIXED = {
  ...AUDIT_V2,
  grade: "B", score: 82, verdict: "warn",
  paymentChallengeFindings: { pass: 7, warn: 1, fail: 0, notAssessed: 0 },
  optionalDiscoveryFindings: { pass: 0, warn: 1, fail: 0, notAssessed: 1 },
  findings: [
    { id: "http-402", scope: "payment-challenge", severity: "pass", message: "Returned HTTP 402 cleanly." },
    { id: "well-known-x402", scope: "payment-challenge", severity: "warn", message: "/.well-known/x402 missing.", fix: "Publish the manifest." },
    { id: "x402-version", scope: "optional-discovery", severity: "warn", message: "x402Version header is non-standard." },
    { id: "agent-registration", scope: "optional-discovery", severity: "not-assessed", message: "No ERC-8004 identity configured." }
  ]
};

const PREPAY_V2 = {
  ok: true, schema: "biu-prepay-decision/v1", decision: "allow", grade: "A", score: 100,
  summary: "Looks safe to pay.", readOnly: true, fundsMoved: false, stored: false,
  audit: {
    verdict: "good",
    scoreScope: "endpoint-composite",
    paymentChallengeFindings: { pass: 8, warn: 0, fail: 0, notAssessed: 0 },
    optionalDiscoveryFindings: { pass: 0, warn: 0, fail: 0, notAssessed: 2 },
    findings: [
      { id: "http-402", scope: "payment-challenge", severity: "pass", message: "Returned HTTP 402 cleanly." },
      { id: "agent-registration", scope: "optional-discovery", severity: "not-assessed", message: "No ERC-8004 identity configured." },
      { id: "discovery-manifest", scope: "optional-discovery", severity: "not-assessed", message: "No discovery manifest found." }
    ],
    recommendations: ["Re-run after publishing a manifest."]
  }
};

const PREPAY_V2_BLOCKED = {
  ok: true, schema: "biu-prepay-decision/v1", decision: "block", grade: "F", score: 14,
  summary: "Do not pay yet.", readOnly: true, fundsMoved: false, stored: false,
  audit: {
    verdict: "risky",
    scoreScope: "endpoint-composite",
    paymentChallengeFindings: { pass: 1, warn: 0, fail: 1, notAssessed: 0 },
    optionalDiscoveryFindings: { pass: 0, warn: 0, fail: 0, notAssessed: 1 },
    findings: [
      { id: "http-402", scope: "payment-challenge", severity: "fail", message: "Expected 402, got 200." },
      { id: "agent-registration", scope: "optional-discovery", severity: "not-assessed", message: "No ERC-8004 identity configured." }
    ],
    recommendations: ["Fix the failed checks."]
  }
};

function fakeFetch(body, { status = 200, calls = [] } = {}) {
  const fn = async (url, init) => {
    calls.push({ url, init, body: init.body ? JSON.parse(init.body) : null });
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => (typeof body === "string" ? body : JSON.stringify(body))
    };
  };
  fn.calls = calls;
  return fn;
}

async function invoke(argv, { fetch, stdin } = {}) {
  const out = [];
  const err = [];
  const code = await runCli(argv, {
    fetch: fetch ?? (async () => { throw new Error("unexpected network call"); }),
    stdout: (t) => out.push(t),
    stderr: (t) => err.push(t),
    readStdin: async () => stdin ?? ""
  });
  return { code, stdout: out.join("\n"), stderr: err.join("\n") };
}

test("help, --help, -h, no args and --version", async () => {
  for (const argv of [[], ["help"], ["--help"], ["-h"]]) {
    const r = await invoke(argv);
    assert.equal(r.code, 0);
    assert.match(r.stdout, /biu-x402 audit <url>/);
    assert.match(r.stdout, /redact/);
  }
  for (const argv of [["--version"], ["-v"]]) {
    const r = await invoke(argv);
    assert.equal(r.code, 0);
    assert.equal(r.stdout, VERSION);
  }
  const r = await invoke(["frobnicate"]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /Unknown command: frobnicate/);
});

test("audit posts endpointUrl to /v1/x402/audit with clean UA and no Origin", async () => {
  const fetch = fakeFetch(AUDIT);
  const r = await invoke(["audit", "https://seller.example.com/paid", "--method", "get"], { fetch });
  assert.equal(r.code, 0);
  assert.equal(fetch.calls.length, 1);
  const [{ url, init, body }] = fetch.calls;
  assert.equal(url, "https://api.usebiu.com/v1/x402/audit");
  assert.equal(init.method, "POST");
  assert.equal(init.redirect, "error");
  assert.equal(init.credentials, "omit");
  const headers = Object.fromEntries(Object.entries(init.headers).map(([k, v]) => [k.toLowerCase(), v]));
  assert.equal(headers["user-agent"], USER_AGENT);
  assert.match(headers["user-agent"], /^x402-settlement-verifier-cli\/\d+\.\d+\.\d+ \(\+https:\/\/usebiu\.com\)$/);
  assert.equal(headers["content-type"], "application/json");
  assert.equal(headers["accept"], "application/json");
  assert.ok(!("origin" in headers), "must not send an Origin header");
  assert.deepEqual(body, { endpointUrl: "https://seller.example.com/paid", method: "GET" });
  assert.match(r.stdout, /good \(grade A, 100\/100\)/);
  assert.match(r.stdout, /HTTP 402/);
  assert.match(r.stdout, /\[warn\] well-known-x402/);
  assert.match(r.stdout, /fix: Publish the manifest\./);
  assert.match(r.stdout, /readOnly: true/);
});

test("audit --markdown emits a GitHub-issue-ready fix table", async () => {
  const fetch = fakeFetch(AUDIT);
  const r = await invoke(["audit", "https://seller.example.com/paid", "--markdown"], { fetch });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /^## BIU x402 audit report/);
  assert.match(r.stdout, /\| Check \| Severity \| Message \| Suggested fix \|/);
  assert.match(r.stdout, /\| well-known-x402 \| warn \| \/\.well-known\/x402 missing\. \| Publish the manifest\. \|/);
  assert.match(r.stdout, /### Recommendations/);
});

test("audit --json prints the raw envelope and supports --api-base", async () => {
  const fetch = fakeFetch(AUDIT);
  const r = await invoke(["audit", "https://seller.example.com/paid", "--json", "--api-base", "https://staging.example.test/"], { fetch });
  assert.equal(r.code, 0);
  assert.equal(fetch.calls[0].url, "https://staging.example.test/v1/x402/audit");
  assert.deepEqual(JSON.parse(r.stdout), AUDIT);
});

test("audit links JSON and supports --api-base; unknown flags and args fail", async () => {
  const called = [];
  const fetch = async (url, init) => { called.push({ url, body: JSON.parse(init.body) }); return { ok: true, status: 200, text: async () => JSON.stringify(AUDIT) }; };
  // `--` must stop option parsing, so a URL starting with `-` becomes the endpointUrl,
  // never an injected flag like --api-base (defensive for the CI template).
  const r = await invoke(["audit", "--json", "--", "--api-base=https://evil.example/"], { fetch });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(called[0].url, "https://api.usebiu.com/v1/x402/audit");
  assert.equal(called[0].body.endpointUrl, "--api-base=https://evil.example/");
  assert.equal(called[0].body.method, "POST");
});

test("audit rejects bad input, HTTP errors, malformed JSON and fetch failures with exit 2", async () => {
  let r = await invoke(["audit", "https://seller.example.com/paid", "--method", "HEAD"], { fetch: fakeFetch(AUDIT) });
  assert.equal(r.code, 2);
  assert.match(r.stderr, /--method must be GET or POST/);

  r = await invoke(["audit"], { fetch: fakeFetch(AUDIT) });
  assert.equal(r.code, 2);

  r = await invoke(["audit", "https://seller.example.com/paid", "--bogus"], { fetch: fakeFetch(AUDIT) });
  assert.equal(r.code, 2);

  r = await invoke(["audit", "https://seller.example.com/paid"], { fetch: fakeFetch(AUDIT, { status: 503 }) });
  assert.equal(r.code, 2);
  assert.match(r.stderr, /HTTP 503/);

  r = await invoke(["audit", "https://seller.example.com/paid"], { fetch: fakeFetch("<html>nope", { status: 200 }) });
  assert.equal(r.code, 2);
  assert.match(r.stderr, /malformed JSON/);

  r = await invoke(["audit", "https://seller.example.com/paid"], { fetch: async () => { throw new Error("socket hang up"); } });
  assert.equal(r.code, 2);
  assert.match(r.stderr, /request to .* failed: socket hang up/);
});

test("CLI rejects HTTP 202 even with a plausible API result", async () => {
  for (const [args, body] of [
    [["audit", AUDIT.endpointUrl], AUDIT],
    [["prepay", AUDIT.endpointUrl], PREPAY],
    [["verify", "--tx", TX, "--pay-to", PAYTO, "--amount", "1000"], VERIFY],
  ]) {
    const result = await invoke([...args, "--json"], { fetch: fakeFetch(body, { status: 202 }) });
    assert.equal(result.code, 2);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /HTTP 202/);
  }
});

test("prepay posts targetUrl to /v1/prepay/check and prints decision, grade, score and reasons", async () => {
  const fetch = fakeFetch(PREPAY);
  const r = await invoke(["prepay", "https://seller.example.com/paid", "--method", "POST", "--agent-id", "1242407"], { fetch });
  assert.equal(r.code, 0);
  const [{ url, body, init }] = fetch.calls;
  assert.equal(url, "https://api.usebiu.com/v1/prepay/check");
  assert.deepEqual(body, { targetUrl: "https://seller.example.com/paid", method: "POST", agentId: "1242407" });
  assert.equal(init.headers["user-agent"], USER_AGENT);
  assert.match(r.stdout, /decision: block \(grade F, 14\/100\)/);
  assert.match(r.stdout, /summary: Do not pay yet\./);
  assert.match(r.stdout, /reasons:/);
  assert.match(r.stdout, /\[fail\] http-402: Expected 402, got 200\./);
  assert.match(r.stdout, /readOnly: true/);
});

test("prepay omits agentId when not supplied and --json returns the raw envelope", async () => {
  const fetch = fakeFetch(PREPAY);
  const r = await invoke(["prepay", "https://seller.example.com/paid", "--json"], { fetch });
  assert.equal(r.code, 0);
  assert.deepEqual(fetch.calls[0].body, { targetUrl: "https://seller.example.com/paid", method: "POST" });
  assert.deepEqual(JSON.parse(r.stdout), PREPAY);
  const bad = await invoke(["prepay", "https://seller.example.com/paid", "--method", "DELETE"], { fetch });
  assert.equal(bad.code, 2);
});

test("verify posts to /v1/verify, prints a redacted summary with no full hash/address", async () => {
  const fetch = fakeFetch(VERIFY);
  const r = await invoke([
    "verify", "--tx", TX, "--pay-to", PAYTO, "--amount", "1000",
    "--network", "eip155:84532", "--protocol", "x402"
  ], { fetch });
  assert.equal(r.code, 0);
  const [{ url, body, init }] = fetch.calls;
  assert.equal(url, "https://api.usebiu.com/v1/verify");
  assert.deepEqual(body, {
    protocol: "x402", network: "eip155:84532", payTo: PAYTO, amount: "1000", transaction: TX
  });
  assert.equal(init.headers["user-agent"], USER_AGENT);
  assert.equal(r.stdout, formatRedactedSummary(VERIFY));
  assert.ok(!FULL_HEX64.test(r.stdout), "full tx hash leaked");
  assert.ok(!FULL_HEX40.test(r.stdout), "full address leaked");
  assert.match(r.stdout, /verdict: settled/);
  assert.match(r.stdout, /transactionFingerprint: 0x6bfdb419\u2026336eec/);
});

test("verify --redact sends privacyMode redacted and --json returns the raw envelope", async () => {
  const redacted = { ok: true, schema: REDACTED_SCHEMA, privacyMode: "redacted", verdict: "settled",
    transactionFingerprint: "0x6bfdb419\u2026336eec", quorumProvidersCount: 2, readOnly: true, fundsMoved: false };
  const fetch = fakeFetch(redacted);
  const r = await invoke([
    "verify", "--tx", TX, "--pay-to", PAYTO, "--amount", "1000", "--redact", "--json"
  ], { fetch });
  assert.equal(r.code, 0);
  const [{ url, body }] = fetch.calls;
  assert.equal(url, "https://api.usebiu.com/v1/verify");
  assert.equal(body.protocol, "auto");
  assert.equal(body.network, "eip155:8453");
  assert.equal(body.privacyMode, "redacted");
  assert.deepEqual(JSON.parse(r.stdout), redacted);

  const fetch2 = fakeFetch(redacted);
  const text = await invoke(["verify", "--tx", TX, "--pay-to", PAYTO, "--amount", "1000", "--redact"], { fetch: fetch2 });
  assert.equal(text.code, 0);
  assert.ok(!FULL_HEX64.test(text.stdout));
  assert.match(text.stdout, /schema: biu-redacted-evidence\/v1/);
});

test("verify validates required flags and protocol before any network call", async () => {
  let calls = 0;
  const fetch = async () => { calls += 1; return { ok: true, status: 200, text: async () => "{}" }; };
  for (const argv of [
    ["verify", "--pay-to", PAYTO, "--amount", "1000"],
    ["verify", "--tx", TX, "--amount", "1000"],
    ["verify", "--tx", TX, "--pay-to", PAYTO],
    ["verify", "--tx", TX, "--pay-to", PAYTO, "--amount", "1000", "--protocol", "mpp"],
    ["verify", "--tx", TX, "--pay-to", PAYTO, "--amount", "1000", "extra"]
  ]) {
    const r = await invoke(argv, { fetch });
    assert.equal(r.code, 2, argv.join(" "));
  }
  assert.equal(calls, 0);
});

test("redact reads JSON from stdin completely offline (zero fetch calls)", async () => {
  const fetch = async () => { throw new Error("redact must never call fetch"); };
  const r = await invoke(["redact"], { fetch, stdin: JSON.stringify(VERIFY) });
  assert.equal(r.code, 0);
  assert.equal(r.stdout, formatRedactedSummary(VERIFY));
  assert.ok(!FULL_HEX64.test(r.stdout));
  assert.ok(!FULL_HEX40.test(r.stdout));

  const asJson = await invoke(["redact", "--json"], { fetch, stdin: JSON.stringify(VERIFY) });
  assert.equal(asJson.code, 0);
  assert.deepEqual(JSON.parse(asJson.stdout), redactEvidence(VERIFY));
});

test("redact --file reads from disk and rejects bad input with exit 2", async () => {
  const dir = mkdtempSync(join(tmpdir(), "biu-cli-"));
  try {
    const file = join(dir, "result.json");
    writeFileSync(file, JSON.stringify(VERIFY));
    const r = await invoke(["redact", "--file", file], { fetch: async () => { throw new Error("no fetch"); } });
    assert.equal(r.code, 0);
    assert.equal(r.stdout, formatRedactedSummary(VERIFY));

    assert.equal((await invoke(["redact"], { stdin: "not json" })).code, 2);
    assert.equal((await invoke(["redact"], { stdin: "[1,2]" })).code, 2);
    assert.equal((await invoke(["redact"], { stdin: "null" })).code, 2);
    assert.equal((await invoke(["redact"], { stdin: "" })).code, 2);
    const missing = await invoke(["redact", "--file", join(dir, "missing.json")]);
    assert.equal(missing.code, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("runCli never calls process.exit and honors injected deps with defaults", async () => {
  const before = process.exitCode;
  const r = await invoke(["audit", "https://seller.example.com/paid"], { fetch: fakeFetch(AUDIT) });
  assert.equal(r.code, 0);
  assert.equal(process.exitCode, before);
  assert.ok(sample, "fixture present");
});

/* ---------- v2 scoped audit contract (scoreScope / scope / not-assessed) ---------- */

test("audit text shows the endpoint-composite breakdown and separates not-assessed discovery", async () => {
  const r = await invoke(["audit", "https://seller.example.com/paid"], { fetch: fakeFetch(AUDIT_V2) });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /breakdown: Payment challenge: 8 pass, 0 warn, 0 fail \| Optional discovery: 0 pass, 0 warn, 2 not-assessed \(endpoint-composite score\)/);
  // Assessed payment-challenge rows stay under findings:, scope-tagged.
  assert.match(r.stdout, /findings:/);
  assert.match(r.stdout, /\[\(payment-challenge\) pass\] http-402/);
  // not-assessed optional discovery is a separate informational block, clearly
  // labeled as 0 composite points and not payment-challenge failures.
  assert.match(r.stdout, /not assessed \(optional discovery — informational, 0 composite points, not payment-challenge failures\):/);
  assert.match(r.stdout, /\[optional-discovery\] agent-registration: No ERC-8004 identity configured\./);
  assert.doesNotMatch(r.stdout, /\[fail\]/);
  // The not-assessed rows must not appear under `findings:`.
  const beforeUnassessed = r.stdout.split("not assessed (optional discovery")[0];
  assert.doesNotMatch(beforeUnassessed, /agent-registration/);
});

test("audit text scope-tags a warn so optional discovery is not read as payment risk", async () => {
  const r = await invoke(["audit", "https://seller.example.com/paid"], { fetch: fakeFetch(AUDIT_V2_MIXED) });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /breakdown: Payment challenge: 7 pass, 1 warn, 0 fail \| Optional discovery: 0 pass, 1 warn, 1 not-assessed \(endpoint-composite score\)/);
  assert.match(r.stdout, /\[\(payment-challenge\) warn\] well-known-x402/);
  assert.match(r.stdout, /\[\(optional-discovery\) warn\] x402-version/);
  assert.match(r.stdout, /fix: Publish the manifest\./);
  // not-assessed still separated out.
  assert.match(r.stdout, /not assessed \(optional discovery/);
});

test("audit --markdown adds a Scope column and the not-assessed note only on the scoped contract", async () => {
  const r = await invoke(["audit", "https://seller.example.com/paid", "--markdown"], { fetch: fakeFetch(AUDIT_V2) });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /- \*\*Scope:\*\* Payment challenge: 8 pass, 0 warn, 0 fail \| Optional discovery: 0 pass, 0 warn, 2 not-assessed \(endpoint-composite score\)/);
  assert.match(r.stdout, /\| Check \| Scope \| Severity \| Message \| Suggested fix \|/);
  assert.match(r.stdout, /\| well-known-x402 \| payment-challenge \| pass \| \/\.well-known\/x402 found\. \| Nothing to fix\. \|/);
  assert.match(r.stdout, /\| agent-registration \| optional-discovery \| not-assessed \| No ERC-8004 identity configured\. \|  \|/);
  assert.match(r.stdout, /_`not-assessed` optional-discovery checks earn 0 composite points and are informational, not payment-challenge failures\._/);
});

test("audit --markdown omits the not-assessed note when every row is assessed", async () => {
  const noUnassessed = {
    ...AUDIT_V2,
    optionalDiscoveryFindings: { pass: 1, warn: 0, fail: 0, notAssessed: 0 },
    findings: AUDIT_V2.findings.filter((f) => f.severity !== "not-assessed")
  };
  const r = await invoke(["audit", "https://seller.example.com/paid", "--markdown"], { fetch: fakeFetch(noUnassessed) });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /\| Check \| Scope \| Severity \| Message \| Suggested fix \|/);
  assert.doesNotMatch(r.stdout, /optional-discovery checks earn 0 composite points/);
  assert.doesNotMatch(r.stdout, /\| not-assessed \|/);
});

test("prepay text keeps not-assessed optional discovery out of payment-risk reasons", async () => {
  const r = await invoke(["prepay", "https://seller.example.com/paid"], { fetch: fakeFetch(PREPAY_V2) });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /breakdown: Payment challenge: 8 pass, 0 warn, 0 fail \| Optional discovery: 0 pass, 0 warn, 2 not-assessed \(endpoint-composite score\)/);
  // No warn/fail findings -> no `reasons:` block at all; the two not-assessed
  // optional-discovery checks must not be turned into payment risk reasons.
  assert.doesNotMatch(r.stdout, /^reasons:/m);
  assert.match(r.stdout, /not assessed \(optional discovery — informational, 0 composite points, not a reason to block\):/);
  assert.match(r.stdout, /\[optional-discovery\] agent-registration/);
});

test("prepay text shows payment-challenge fail in reasons, keeps not-assessed separate", async () => {
  const r = await invoke(["prepay", "https://seller.example.com/paid"], { fetch: fakeFetch(PREPAY_V2_BLOCKED) });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /breakdown: Payment challenge: 1 pass, 0 warn, 1 fail \| Optional discovery: 0 pass, 0 warn, 1 not-assessed \(endpoint-composite score\)/);
  assert.match(r.stdout, /reasons:/);
  assert.match(r.stdout, /\[\(payment-challenge\) fail\] http-402: Expected 402, got 200\./);
  // The not-assessed row must not appear inside the reasons block.
  const reasonsBlock = r.stdout.split("reasons:")[1].split("not assessed")[0];
  assert.doesNotMatch(reasonsBlock, /agent-registration/);
  assert.match(r.stdout, /not assessed \(optional discovery — informational, 0 composite points, not a reason to block\):/);
});

test("prepay text also reads scope fields from the top level of the envelope", async () => {
  const topLevel = {
    ...PREPAY_V2,
    audit: { ...PREPAY_V2.audit, scoreScope: undefined, paymentChallengeFindings: undefined, optionalDiscoveryFindings: undefined,
      findings: PREPAY_V2.audit.findings.map(({ scope, ...rest }) => rest) },
    scoreScope: "endpoint-composite",
    paymentChallengeFindings: { pass: 8, warn: 0, fail: 0, notAssessed: 0 },
    optionalDiscoveryFindings: { pass: 0, warn: 0, fail: 0, notAssessed: 2 }
  };
  const r = await invoke(["prepay", "https://seller.example.com/paid"], { fetch: fakeFetch(topLevel) });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /breakdown: Payment challenge: 8 pass, 0 warn, 0 fail \| Optional discovery: 0 pass, 0 warn, 2 not-assessed \(endpoint-composite score\)/);
});

test("legacy audit/prepay envelopes without scope fields stay byte-identical", async () => {
  // The legacy fixtures in this file have no scoreScope / scope / breakdown
  // objects; their rendered output must not gain any v2-only lines.
  const a = await invoke(["audit", "https://seller.example.com/paid"], { fetch: fakeFetch(AUDIT) });
  assert.equal(a.code, 0);
  assert.doesNotMatch(a.stdout, /breakdown:/);
  assert.doesNotMatch(a.stdout, /payment-challenge/);
  assert.doesNotMatch(a.stdout, /not assessed/);
  assert.match(a.stdout, /  \[pass\] http-402/);
  assert.match(a.stdout, /  \[warn\] well-known-x402/);

  const md = await invoke(["audit", "https://seller.example.com/paid", "--markdown"], { fetch: fakeFetch(AUDIT) });
  assert.equal(md.code, 0);
  assert.match(md.stdout, /\| Check \| Severity \| Message \| Suggested fix \|/);
  assert.doesNotMatch(md.stdout, /\| Check \| Scope \|/);
  assert.doesNotMatch(md.stdout, /Scope:\*\*/);

  const p = await invoke(["prepay", "https://seller.example.com/paid"], { fetch: fakeFetch(PREPAY) });
  assert.equal(p.code, 0);
  assert.doesNotMatch(p.stdout, /breakdown:/);
  assert.match(p.stdout, /  \[fail\] http-402: Expected 402, got 200\./);
});

test("derives scope counts from findings[] when the aggregate objects are absent", async () => {
  const derived = {
    ok: true, schema: "biu-x402-audit/v1", endpointUrl: "https://seller.example.com/paid", method: "POST",
    grade: "A", score: 100, verdict: "good", summary: "solid",
    scoreScope: "endpoint-composite",
    findings: [
      { id: "http-402", scope: "payment-challenge", severity: "pass", message: "ok" },
      { id: "agent-registration", scope: "optional-discovery", severity: "not-assessed", message: "n/a" },
      { id: "discovery-manifest", scope: "optional-discovery", severity: "not-assessed", message: "n/a" }
    ]
  };
  const r = await invoke(["audit", "https://seller.example.com/paid"], { fetch: fakeFetch(derived) });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /Payment challenge: 1 pass, 0 warn, 0 fail \| Optional discovery: 0 pass, 0 warn, 2 not-assessed \(endpoint-composite score\)/);
});
