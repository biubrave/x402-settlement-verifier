import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function runNode(script) {
  return execFileSync(process.execPath, [join(ROOT, script)], {
    cwd: ROOT, encoding: "utf8", timeout: 60_000, stdio: ["ignore", "pipe", "pipe"],
  });
}

function runPython(script) {
  const python = process.env.BIU_PYTHON
    || (existsSync(join(ROOT, "python", ".venv", "bin", "python"))
      ? join(ROOT, "python", ".venv", "bin", "python") : "python3");
  return execFileSync(python, [join(ROOT, script)], {
    cwd: ROOT, encoding: "utf8", timeout: 60_000, stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, PYTHONPATH: join(ROOT, "python") },
  });
}

test("examples/seller-guard-node.mjs runs offline, exits 0, shows 200/409/402", () => {
  const out = runNode("examples/seller-guard-node.mjs");
  assert.match(out, /first settlement: HTTP 200/);
  assert.match(out, /replayed settlement: HTTP 409/);
  assert.match(out, /rejected payment: HTTP 402/);
  assert.match(out, /not proof of delivery/);
});

test("examples/seller-guard-asgi.py runs offline with zero deps, exits 0", () => {
  const out = runPython("examples/seller-guard-asgi.py");
  assert.match(out, /first settlement: HTTP 200/);
  assert.match(out, /replayed settlement: HTTP 409/);
  assert.match(out, /rejected payment: HTTP 402/);
  assert.match(out, /reached_app=True/);
});

test("examples/python-agent-tools.py runs offline with zero deps, exits 0", () => {
  const out = runPython("examples/python-agent-tools.py");
  assert.match(out, /challenge verdict: allow/);
  assert.match(out, /tool: biu_prepay_check/);
  assert.match(out, /tool: biu_verify_payment/);
  assert.match(out, /no network, no wallet/);
});

test("no example reaches the network: the Python tool handlers are never invoked", () => {
  // create_agent_tools handlers perform HTTP; assert their schemas are printed
  // but no HTTP call is attempted (the demo only reads name/schema).
  const out = runPython("examples/python-agent-tools.py");
  assert.doesNotMatch(out, /Error|Traceback/);
  assert.match(out, /required=\[.endpoint_url.\]/);
  assert.match(out, /required=\[.protocol., .payload.\]/);
});

/* ---------- examples/github-action-x402-audit.yml (CI template, offline checks) ---------- */

const WORKFLOW_PATH = join(ROOT, "examples", "github-action-x402-audit.yml");
const PINNED_CLI = "x402-settlement-verifier@0.6.2";

test("CI template: exists, concise, read-only, pinned CLI, no secrets or remote pipe", () => {
  assert.ok(existsSync(WORKFLOW_PATH), "examples/github-action-x402-audit.yml must exist");
  const yml = readFileSync(WORKFLOW_PATH, "utf8");
  const lines = yml.split("\n");
  assert.ok(lines.length <= 60, `CI template should stay <= 60 lines, got ${lines.length}`);
  assert.match(yml, /^permissions:\n\s+contents: read$/m);
  assert.doesNotMatch(yml, /^\s*permissions:.*(write|id-token)/m);
  assert.match(yml, /workflow_dispatch:/);
  assert.match(yml, /actions\/setup-node@v4/);
  assert.match(yml, /node-version:\s*"24"/);
  assert.ok(yml.includes(`npx --yes ${PINNED_CLI} audit --method "\${X402_METHOD:-GET}" --markdown -- "$X402_ENDPOINT_URL"`));
  assert.ok(yml.includes(`npx --yes ${PINNED_CLI} audit --method "\${X402_METHOD:-GET}" --json -- "$X402_ENDPOINT_URL"`));
  // Endpoint URL must sit after `--` so a value starting with `--` cannot be parsed as a CLI option.
  assert.ok(yml.includes('-- "$X402_ENDPOINT_URL"'));
  // Untrusted inputs flow only through env:, never interpolated into run: (single-line or `run: |` blocks).
  const wfLines = yml.split("\n");
  for (let i = 0; i < wfLines.length; i++) {
    const line = wfLines[i];
    const m = line.match(/^(\s*)(?:-\s+)?run:\s*(.*)$/);
    if (!m) continue;
    assert.doesNotMatch(m[2], /\$\{\{/, `no \${{ }} expression inside run: line ${i + 1}`);
    if (/^\s*[|>]/.test(m[2])) {
      const indent = m[1].length;
      for (let j = i + 1; j < wfLines.length; j++) {
        const next = wfLines[j];
        if (next.trim() === "") continue;
        if (next.match(/^(\s*)/)[1].length <= indent) break;
        assert.doesNotMatch(next, /\$\{\{/, `no \${{ }} expression inside run block line ${j + 1}`);
      }
    }
  }
  assert.ok(yml.includes("--markdown"));
  assert.ok(yml.includes("$GITHUB_STEP_SUMMARY"));
  assert.doesNotMatch(yml, /444\.loc\.cc/);
  assert.doesNotMatch(yml, /\bcurl\b[^\n]*\|\s*(sh|bash)/);
  assert.doesNotMatch(yml, /\|\s*(sh|bash)\b/);
  assert.doesNotMatch(yml, /\$\{\{\s*secrets\./);
  assert.doesNotMatch(yml, /private[_-]?key|mnemonic|seed phrase|PRIVATE_KEY/);
  assert.doesNotMatch(yml, /npm install/);
});

/* Extract the embedded `node -e` gate script and run it against synthetic audit JSON. */
function runWorkflowGate(auditJson) {
  const yml = readFileSync(WORKFLOW_PATH, "utf8");
  const m = yml.match(/node -e '([^']+)'/);
  assert.ok(m, "workflow must embed a single-quoted `node -e` gate script");
  const dir = mkdtempSync(join(tmpdir(), "biu-gate-"));
  try {
    const raw = typeof auditJson === "string" ? auditJson : JSON.stringify(auditJson);
    writeFileSync(join(dir, "audit.json"), raw, "utf8");
    const r = spawnSync(process.execPath, ["-e", m[1]], { cwd: dir, encoding: "utf8" });
    return { status: r.status, stdout: r.stdout, stderr: r.stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("CI template: gate passes on clean grade A with not-assessed optional discovery", () => {
  const r = runWorkflowGate({
    ok: true,
    reachable: true,
    grade: "A",
    paymentChallengeFindings: { pass: 8, warn: 0, fail: 0, notAssessed: 0 },
    optionalDiscoveryFindings: { pass: 0, warn: 0, fail: 0, notAssessed: 2 },
    findings: [
      { id: "http-402", scope: "payment-challenge", severity: "pass" },
      { id: "discovery-manifest", scope: "optional-discovery", severity: "not-assessed" },
      { id: "agent-registration", scope: "optional-discovery", severity: "not-assessed" },
    ],
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /payment-challenge fails: 0; grade: A/);
});

test("CI template: gate fails on payment-challenge fail count or grade F", () => {
  const rFail = runWorkflowGate({
    ok: true,
    reachable: true,
    grade: "C",
    paymentChallengeFindings: { pass: 6, warn: 1, fail: 1, notAssessed: 0 },
    optionalDiscoveryFindings: { pass: 0, warn: 0, fail: 0, notAssessed: 2 },
    findings: [{ id: "http-402", scope: "payment-challenge", severity: "fail" }],
  });
  assert.equal(rFail.status, 1);
  assert.match(rFail.stdout, /payment-challenge fails: 1/);

  const rGradeF = runWorkflowGate({ ok: true, reachable: true, grade: "F", paymentChallengeFindings: { pass: 0, warn: 0, fail: 0 } });
  assert.equal(rGradeF.status, 1);

  // Legacy envelope without paymentChallengeFindings: derive fail count from findings[] scope.
  const rLegacy = runWorkflowGate({
    ok: true,
    reachable: true,
    grade: "B",
    findings: [{ id: "x", scope: "payment-challenge", severity: "fail" }],
  });
  assert.equal(rLegacy.status, 1);
});

test("CI template: gate fails closed on malformed, unreachable or non-ok audit envelopes", () => {
  // Malformed JSON (e.g. truncated output / CLI error text captured into audit.json).
  assert.equal(runWorkflowGate("{not json").status, 1);
  // API reported the audit itself did not run.
  assert.equal(runWorkflowGate({ ok: false, reason: "unsafe endpoint_url" }).status, 1);
  // Endpoint was unreachable -> no grade can be trusted.
  assert.equal(runWorkflowGate({ ok: true, reachable: false, grade: null, findings: [] }).status, 1);
  // Missing grade must never pass.
  assert.equal(runWorkflowGate({ ok: true, reachable: true, paymentChallengeFindings: { pass: 1, warn: 0, fail: 0 } }).status, 1);
  assert.equal(runWorkflowGate({ ok: true, reachable: true, grade: "unknown" }).status, 1);
  // Non-integer, string or negative fail counts must fail closed rather than coerce to 0.
  assert.equal(runWorkflowGate({ ok: true, reachable: true, grade: "A", paymentChallengeFindings: { fail: "0" } }).status, 1);
  assert.equal(runWorkflowGate({ ok: true, reachable: true, grade: "A", paymentChallengeFindings: { fail: -1 } }).status, 1);
  assert.equal(runWorkflowGate({ ok: true, reachable: true, grade: "A", paymentChallengeFindings: { fail: 0.5 } }).status, 1);
  // No paymentChallengeFindings and no findings array at all.
  assert.equal(runWorkflowGate({ ok: true, reachable: true, grade: "A" }).status, 1);
  // F-letter variants are still F grades.
  assert.equal(runWorkflowGate({ ok: true, reachable: true, grade: "F+", paymentChallengeFindings: { fail: 0 } }).status, 1);
  // reachable may be omitted on legacy envelopes; an explicit false fails.
  assert.equal(runWorkflowGate({ ok: true, grade: "A", paymentChallengeFindings: { fail: 0 } }).status, 0);
});
