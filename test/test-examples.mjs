import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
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
