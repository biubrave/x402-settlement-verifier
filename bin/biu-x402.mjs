#!/usr/bin/env node
/* biu-x402 — zero-dependency CLI for the BIU x402 settlement verifier.
 * Thin argument parser + formatters: audit/prepay/verify POST once to the free
 * read-only BIU API; redact is fully offline. Redaction/formatting delegates to
 * src/x402-redact.mjs. No keys, no funds, nothing stored. */
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { redactEvidence, formatRedactedSummary } from "../src/x402-redact.mjs";

const PKG = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
export const VERSION = PKG.version;
export const DEFAULT_API_BASE = "https://api.usebiu.com";
export const USER_AGENT = `x402-settlement-verifier-cli/${VERSION} (+https://usebiu.com)`;
const ALLOWED_METHODS = new Set(["GET", "POST"]);
const PROTOCOLS = ["auto", "x402", "solana", "usdc"];
const DEFAULT_NETWORK = "eip155:8453";

const HELP = `biu-x402 — free, read-only x402 checks (no keys, no funds, no storage)

Usage:
  biu-x402 audit <url> [--method GET|POST] [--api-base URL] [--markdown] [--json]
  biu-x402 prepay <url> [--method GET|POST] [--api-base URL] [--agent-id ID] [--json]
  biu-x402 verify --tx <hash|sig> --pay-to <addr> --amount <atomic>
                  [--network CAIP2] [--protocol auto|x402|solana|usdc] [--redact] [--json]
  biu-x402 redact [--file <path>] [--json]      (offline: stdin -> redacted receipt)
  biu-x402 help | --help | -h | --version | -v

verify prints a share-safe formatRedactedSummary unless --json is passed;
--redact additionally requests a biu-redacted-evidence/v1 envelope from the API.`;

class CliError extends Error {}
const json = (value) => JSON.stringify(value, null, 2);

async function postJson(fetchImpl, apiBase, path, payload) {
  const url = `${String(apiBase).replace(/\/+$/, "")}${path}`;
  let response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "user-agent": USER_AGENT },
      body: JSON.stringify(payload),
      redirect: "error",
      credentials: "omit",
      signal: AbortSignal.timeout(20000),
    });
  } catch (error) {
    throw new CliError(`request to ${url} failed: ${error?.message || error}`);
  }
  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new CliError(`HTTP ${response.status} from ${url}: malformed JSON response`);
  }
  if (!response.ok || response.status !== 200) {
    const detail = body && typeof body === "object" ? (body.message || body.code || "") : "";
    throw new CliError(`HTTP ${response.status} from ${url}${detail ? `: ${detail}` : ""}`);
  }
  return body;
}

function parseOrThrow(argv, options) {
  try {
    return parseArgs({ args: argv, options, allowPositionals: true, strict: true });
  } catch (error) {
    throw new CliError(error.message);
  }
}

function requireUrl(positionals, label) {
  if (positionals.length !== 1) throw new CliError(`expected exactly one <url> argument (${label})`);
  return positionals[0];
}

function normalizeMethod(value) {
  const method = String(value ?? "").trim().toUpperCase();
  if (!ALLOWED_METHODS.has(method)) throw new CliError(`--method must be GET or POST (got ${value})`);
  return method;
}

/* ---------- v2 composite-scope audit contract helpers ---------- */

/* The live API's audit / prepay envelope scopes its findings and reports the
 * composite score breakdown:
 *   scoreScope: "endpoint-composite"
 *   paymentChallengeFindings: { pass, warn, fail, notAssessed }
 *   optionalDiscoveryFindings:  { pass, warn, fail, notAssessed }
 * each finding[] item carrying scope: "payment-challenge" | "optional-discovery"
 * and severity: "pass" | "warn" | "fail" | "not-assessed".
 * Older envelopes (and older fixtures) lack these keys; every formatter treats
 * that as "legacy" and emits byte-identical output. */
function countFrom(v) {
  const c = v && typeof v === "object" ? v : {};
  return {
    pass: Number.isFinite(c.pass) ? c.pass : 0,
    warn: Number.isFinite(c.warn) ? c.warn : 0,
    fail: Number.isFinite(c.fail) ? c.fail : 0,
    notAssessed: Number.isFinite(c.notAssessed) ? c.notAssessed : 0,
  };
}

function isScopedContract(a) {
  if (!a || typeof a !== "object") return false;
  if (a.scoreScope || a.paymentChallengeFindings || a.optionalDiscoveryFindings) return true;
  return Array.isArray(a.findings) && a.findings.some((f) => f && typeof f === "object" && f.scope);
}

function isNotAssessed(f) {
  return f && (f.severity === "not-assessed" || f.severity === "not_assessed");
}

/* Aggregate counts for one scope: prefer the object's own totals, else derive
 * from the matching findings[] rows. */
function scopeCounts(a, findings, scope) {
  if (scope === "payment-challenge" && a?.paymentChallengeFindings) {
    return countFrom(a.paymentChallengeFindings);
  }
  if (scope === "optional-discovery" && a?.optionalDiscoveryFindings) {
    return countFrom(a.optionalDiscoveryFindings);
  }
  const rows = findings.filter((f) => (f.scope ?? "payment-challenge") === scope);
  return {
    pass: rows.filter((f) => f.severity === "pass").length,
    warn: rows.filter((f) => f.severity === "warn").length,
    fail: rows.filter((f) => f.severity === "fail").length,
    notAssessed: rows.filter(isNotAssessed).length,
  };
}

/* One-line scope breakdown, e.g.
 *   Payment challenge: 8 pass, 0 warn, 0 fail | Optional discovery: 0 pass, 0 warn, 2 not-assessed (endpoint-composite score)
 * The payment-challenge counts always show pass/warn/fail; optional discovery
 * shows fail only when non-zero and always ends with its not-assessed count
 * (those checks contribute 0 composite points and are not failures). */
function auditBreakdownLine(a, findings) {
  if (!isScopedContract(a)) return null;
  const pc = scopeCounts(a, findings, "payment-challenge");
  const od = scopeCounts(a, findings, "optional-discovery");
  const scope = a.scoreScope && a.scoreScope !== "unknown" ? a.scoreScope : "endpoint-composite";
  const pcParts = [`${pc.pass} pass`, `${pc.warn} warn`, `${pc.fail} fail`];
  if (pc.notAssessed > 0) pcParts.push(`${pc.notAssessed} not-assessed`);
  const odParts = [`${od.pass} pass`, `${od.warn} warn`];
  if (od.fail > 0) odParts.push(`${od.fail} fail`);
  odParts.push(`${od.notAssessed} not-assessed`);
  return `Payment challenge: ${pcParts.join(", ")} | Optional discovery: ${odParts.join(", ")} (${scope} score)`;
}

function formatAuditText(a) {
  const lines = [
    `BIU x402 audit — ${a.verdict ?? "unknown"} (grade ${a.grade ?? "?"}, ${a.score ?? "?"}/100)`,
    `endpoint: ${a.endpointUrl ?? "?"} (${a.method ?? "?"})` + (a.probe?.httpStatus !== undefined ? ` — HTTP ${a.probe.httpStatus}` : ""),
    `summary: ${a.summary ?? "n/a"}`,
  ];
  const breakdown = auditBreakdownLine(a, Array.isArray(a.findings) ? a.findings : []);
  if (breakdown) lines.push(`breakdown: ${breakdown}`);
  const findings = Array.isArray(a.findings) ? a.findings : [];
  const scoped = isScopedContract(a);
  // Assessed findings (pass / warn / fail) from both scopes stay in the main
  // list; on the scoped contract each row carries its scope so an optional
  // discovery warning is never mistaken for a payment-challenge failure.
  // `not-assessed` rows are split into a separate informational block below.
  const assessed = findings.filter((f) => !isNotAssessed(f));
  if (assessed.length) {
    lines.push("findings:");
    for (const f of assessed) {
      const scopeTag = scoped ? `(${f.scope ?? "payment-challenge"}) ` : "";
      lines.push(`  [${scopeTag}${f.severity ?? "?"}] ${f.id ?? "?"}: ${f.message ?? ""}`);
      if (f.severity !== "pass" && f.fix) lines.push(`      fix: ${f.fix}`);
    }
  }
  const unassessed = findings.filter(isNotAssessed);
  if (unassessed.length) {
    lines.push("not assessed (optional discovery — informational, 0 composite points, not payment-challenge failures):");
    for (const f of unassessed) {
      lines.push(`  [${f.scope ?? "optional-discovery"}] ${f.id ?? "?"}: ${f.message ?? ""}`);
    }
  }
  const recs = Array.isArray(a.recommendations) ? a.recommendations : [];
  if (recs.length) lines.push("recommendations:", ...recs.map((r) => `  - ${r}`));
  lines.push("readOnly: true — this audit moved no funds and proves no payment or delivery.");
  return lines.join("\n");
}

function formatAuditMarkdown(a) {
  const cell = (v) => String(v ?? "").replace(/\|/g, "\\|").replace(/\s*\n\s*/g, " ").trim();
  const findings = Array.isArray(a.findings) ? a.findings : [];
  const recs = Array.isArray(a.recommendations) ? a.recommendations : [];
  const scoped = isScopedContract(a);
  const lines = [
    "## BIU x402 audit report", "",
    `- **Endpoint:** \`${a.endpointUrl ?? "?"}\` (${a.method ?? "?"})`,
    `- **Checked:** ${a.checkedAt ?? "n/a"} — read-only, no funds moved`,
    `- **Verdict:** **${a.verdict ?? "unknown"}** — grade **${a.grade ?? "?"}**, score **${a.score ?? "?"}/100**`,
    `- **Summary:** ${a.summary ?? "n/a"}`,
  ];
  const breakdown = auditBreakdownLine(a, findings);
  if (breakdown) lines.push(`- **Scope:** ${breakdown}`, "");
  else lines.push("");
  if (scoped) {
    lines.push("| Check | Scope | Severity | Message | Suggested fix |", "|---|---|---|---|---|",
      ...findings.map((f) => `| ${cell(f.id)} | ${cell(f.scope ?? "payment-challenge")} | ${cell(f.severity)} | ${cell(f.message)} | ${cell(f.fix ?? "")} |`));
    const hasUnassessed = findings.some((f) => f.severity === "not-assessed" || f.severity === "not_assessed");
    if (hasUnassessed) {
      lines.push("", "_`not-assessed` optional-discovery checks earn 0 composite points and are informational, not payment-challenge failures._");
    }
  } else {
    lines.push("| Check | Severity | Message | Suggested fix |", "|---|---|---|---|",
      ...findings.map((f) => `| ${cell(f.id)} | ${cell(f.severity)} | ${cell(f.message)} | ${cell(f.fix ?? "")} |`));
  }
  if (recs.length) lines.push("", "### Recommendations", "", ...recs.map((r) => `- ${cell(r)}`));
  lines.push("", "_Read-only audit by BIU (api.usebiu.com). HTTP 200 means the audit ran; it does not prove a payment or delivery._");
  return lines.join("\n");
}

function formatPrepayText(d) {
  const audit = d.audit && typeof d.audit === "object" ? d.audit : {};
  const findings = Array.isArray(audit.findings) ? audit.findings : [];
  // Scope fields normally live on the embedded audit; fall back to the top
  // level of the prepay envelope so either shape is formatted correctly.
  const scopeSource = isScopedContract(audit) ? audit : (isScopedContract(d) ? d : null);
  const scoped = scopeSource !== null;
  const lines = [
    `BIU Pre-Pay Guard — decision: ${d.decision ?? "unknown"} (grade ${d.grade ?? "?"}, ${d.score ?? "?"}/100)`,
    `summary: ${d.summary ?? "n/a"}`,
  ];
  const breakdown = scopeSource ? auditBreakdownLine(scopeSource, findings) : null;
  if (breakdown) lines.push(`breakdown: ${breakdown}`);
  // Payment-risk warnings only ever come from warn/fail findings. `not-assessed`
  // optional-discovery rows are informational: they must never be read as a
  // reason to block, nor add noise to reasons. Any optional-discovery warn/fail
  // stays visible but is scope-tagged so it is not mistaken for a payment risk.
  const reasons = findings.filter((f) => !isNotAssessed(f) && f.severity !== "pass");
  if (reasons.length) {
    lines.push("reasons:");
    for (const f of reasons) {
      const scopeTag = scoped ? `(${f.scope ?? "payment-challenge"}) ` : "";
      lines.push(`  [${scopeTag}${f.severity ?? "?"}] ${f.id ?? "?"}: ${f.message ?? ""}`);
    }
  }
  if (scoped) {
    const unassessed = findings.filter(isNotAssessed);
    if (unassessed.length) {
      lines.push("not assessed (optional discovery — informational, 0 composite points, not a reason to block):");
      for (const f of unassessed) lines.push(`  [${f.scope ?? "optional-discovery"}] ${f.id ?? "?"}: ${f.message ?? ""}`);
    }
  }
  const recs = Array.isArray(audit.recommendations) ? audit.recommendations : [];
  if (recs.length) lines.push("recommendations:", ...recs.map((r) => `  - ${r}`));
  lines.push("readOnly: true — this check moved no funds; allow is not a guarantee of delivery.");
  return lines.join("\n");
}

async function runAudit(rest, deps, out) {
  const { values, positionals } = parseOrThrow(rest, {
    method: { type: "string", default: "POST" },
    "api-base": { type: "string", default: DEFAULT_API_BASE },
    markdown: { type: "boolean", default: false },
    json: { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  });
  if (values.help) { out(HELP); return 0; }
  const url = requireUrl(positionals, "audit");
  const payload = { endpointUrl: url, method: normalizeMethod(values.method) };
  const result = await postJson(deps.fetch, values["api-base"], "/v1/x402/audit", payload);
  out(values.json ? json(result) : values.markdown ? formatAuditMarkdown(result) : formatAuditText(result));
  return 0;
}

async function runPrepay(rest, deps, out) {
  const { values, positionals } = parseOrThrow(rest, {
    method: { type: "string", default: "POST" },
    "api-base": { type: "string", default: DEFAULT_API_BASE },
    "agent-id": { type: "string" },
    json: { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  });
  if (values.help) { out(HELP); return 0; }
  const url = requireUrl(positionals, "prepay");
  const payload = { targetUrl: url, method: normalizeMethod(values.method) };
  if (values["agent-id"] !== undefined) payload.agentId = values["agent-id"];
  const result = await postJson(deps.fetch, values["api-base"], "/v1/prepay/check", payload);
  out(values.json ? json(result) : formatPrepayText(result));
  return 0;
}

async function runVerify(rest, deps, out) {
  const { values, positionals } = parseOrThrow(rest, {
    tx: { type: "string" },
    "pay-to": { type: "string" },
    amount: { type: "string" },
    network: { type: "string", default: DEFAULT_NETWORK },
    protocol: { type: "string", default: "auto" },
    "api-base": { type: "string", default: DEFAULT_API_BASE },
    redact: { type: "boolean", default: false },
    json: { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  });
  if (values.help) { out(HELP); return 0; }
  if (positionals.length) throw new CliError(`unexpected positional argument: ${positionals[0]}`);
  for (const required of ["tx", "pay-to", "amount"]) {
    if (!values[required]) throw new CliError(`--${required} is required`);
  }
  const protocol = String(values.protocol).trim().toLowerCase();
  if (!PROTOCOLS.includes(protocol)) {
    throw new CliError(`--protocol must be one of ${PROTOCOLS.join("|")} (got ${values.protocol})`);
  }
  const payload = {
    protocol, network: values.network, payTo: values["pay-to"], amount: values.amount, transaction: values.tx,
  };
  if (values.redact) payload.privacyMode = "redacted";
  const result = await postJson(deps.fetch, values["api-base"], "/v1/verify", payload);
  out(values.json ? json(result) : formatRedactedSummary(result));
  return 0;
}

async function runRedact(rest, deps, out) {
  const { values, positionals } = parseOrThrow(rest, {
    file: { type: "string" },
    json: { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  });
  if (values.help) { out(HELP); return 0; }
  if (positionals.length) throw new CliError(`unexpected positional argument: ${positionals[0]}`);
  let raw;
  try {
    raw = values.file !== undefined ? readFileSync(values.file, "utf8") : await deps.readStdin();
  } catch (error) {
    throw new CliError(`redact: cannot read input: ${error?.message || error}`);
  }
  let input;
  try {
    input = JSON.parse(raw);
  } catch {
    throw new CliError("redact: input is not valid JSON");
  }
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new CliError("redact: input must be a verifier result JSON object");
  }
  let safe;
  try {
    safe = redactEvidence(input);
  } catch (error) {
    throw new CliError(`redact: ${error.message}`);
  }
  out(values.json ? json(safe) : formatRedactedSummary(input));
  return 0;
}

const COMMANDS = { audit: runAudit, prepay: runPrepay, verify: runVerify, redact: runRedact };

export async function runCli(argv, deps = {}) {
  const resolved = {
    fetch: deps.fetch ?? globalThis.fetch,
    stdout: deps.stdout ?? ((text) => process.stdout.write(`${text}\n`)),
    stderr: deps.stderr ?? ((text) => process.stderr.write(`${text}\n`)),
    readStdin: deps.readStdin ?? (async () => {
      let data = "";
      for await (const chunk of process.stdin) data += chunk;
      return data;
    }),
  };
  const args = [...(argv ?? [])];
  const first = args[0];
  if (!first || first === "help" || first === "--help" || first === "-h") { resolved.stdout(HELP); return 0; }
  if (first === "--version" || first === "-v") { resolved.stdout(VERSION); return 0; }
  const command = COMMANDS[first];
  if (!command) { resolved.stderr(`Unknown command: ${first}\n\n${HELP}`); return 2; }
  try {
    return await command(args.slice(1), resolved, (text) => resolved.stdout(text));
  } catch (error) {
    if (error instanceof CliError) { resolved.stderr(`biu-x402: ${error.message}`); return 2; }
    resolved.stderr(`biu-x402: unexpected error: ${error?.message || error}`);
    return 1;
  }
}

function isDirectEntry() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectEntry()) runCli(process.argv.slice(2)).then((code) => { process.exitCode = code; });
