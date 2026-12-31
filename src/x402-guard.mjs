/* x402 buyer-side guard. Zero dependencies, read-only, pure ESM.
 * Inspects an x402 402 challenge BEFORE a buyer wallet signs anything, and wraps
 * any fetch (or @x402/fetch payment client) so an unsafe challenge can never
 * reach the signing path. Holds no keys, moves no funds, stores nothing.
 * Works in Node >= 20 and Cloudflare Workers (uses only standard globals).

Chain registry, network normalization, address/URL/SSRF validation and exact
atomic USD conversion live in ./x402-chains.mjs and are re-exported here for
backwards compatibility. */

import {
  CIRCLE_USDC_BY_NETWORK,
  ADDR,
  ATOMIC,
  ZERO_ADDR,
  lower,
  isValidSolanaAddress,
  isSolanaNetwork,
  payToKey,
  canonicalNetwork,
  usdcFor,
  usdToAtomic,
  resolveSpendCap,
  checkUrl,
} from "./x402-chains.mjs";

/* Re-export every public symbol so `import { CIRCLE_USDC_BY_NETWORK, ... } from
 * "x402-settlement-verifier/guard"` stays 100 % backwards-compatible. */
export { CIRCLE_USDC_BY_NETWORK };

export class X402GuardError extends Error {
  constructor(code, message, details = {}) {
    super(message || `x402 guard blocked the request (${code}).`);
    this.name = "X402GuardError";
    this.code = typeof code === "string" && code ? code : "BLOCKED";
    this.details = details;
    this.verdict = "block";
  }
}

const MAX_HEADER_CHARS = 16384;
const MAX_BODY_CHARS = 65536;
const MAX_ACCEPTS = 16;
const DEFAULT_MAX_TIMEOUT_SECONDS = 600;

/* Highest priority first: the block reason reported for a challenge with several problems. */
const FINDING_PRIORITY = Object.freeze([
  "CHALLENGE_TOO_LARGE",
  "MALFORMED_CHALLENGE",
  "MISSING_SPEND_CAP",
  "INVALID_SPEND_CAP",
  "UNSUPPORTED_X402_VERSION",
  "EMPTY_ACCEPTS",
  "UNSUPPORTED_ASSET",
  "MAX_AMOUNT_EXCEEDED",
  "BLOCKED_PAY_TO",
  "PAY_TO_NOT_ALLOWED",
  "INVALID_PAY_TO",
  "UNSUPPORTED_NETWORK",
  "UNSUPPORTED_SCHEME",
  "INVALID_AMOUNT",
  "TIMEOUT_EXCEEDED",
  "INVALID_TIMEOUT",
  "PREPAY_AUDIT_BLOCKED",
  "PREPAY_AUDIT_UNAVAILABLE",
  "UNSAFE_URL"
]);

const HIGH_RISK = new Set([
  "CHALLENGE_TOO_LARGE",
  "MALFORMED_CHALLENGE",
  "MISSING_SPEND_CAP",
  "INVALID_SPEND_CAP",
  "EMPTY_ACCEPTS",
  "UNSUPPORTED_ASSET",
  "MAX_AMOUNT_EXCEEDED",
  "BLOCKED_PAY_TO",
  "PAY_TO_NOT_ALLOWED",
  "INVALID_PAY_TO",
  "UNSUPPORTED_NETWORK",
  "PREPAY_AUDIT_BLOCKED",
  "PREPAY_AUDIT_UNAVAILABLE",
  "UNSAFE_URL"
]);

const isPlainObject = v => v !== null && typeof v === "object" && !Array.isArray(v);

/* Decode base64 / base64url into UTF-8 JSON. Returns { ok, value, error }. */
function decodeBase64Json(text) {
  if (typeof text !== "string") return { ok: false, error: "not a string" };
  const trimmed = text.trim();
  if (!trimmed) return { ok: false, error: "empty" };
  if (trimmed.length > MAX_HEADER_CHARS) return { ok: false, error: "too_large" };
  // base64url -> base64, then pad.
  let b64 = trimmed.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return { ok: false, error: "not_base64" };
  while (b64.length % 4) b64 += "=";
  let json;
  try {
    const bin = atob(b64);
    const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
    json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { ok: false, error: "not_base64" };
  }
  if (json.length > MAX_BODY_CHARS) return { ok: false, error: "too_large" };
  try {
    return { ok: true, value: JSON.parse(json) };
  } catch {
    return { ok: false, error: "not_json" };
  }
}

function headerValue(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === "function") {
    const v = headers.get(name);
    if (typeof v === "string" && v.trim()) return v;
    return null;
  }
  if (isPlainObject(headers)) {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === name.toLowerCase() && typeof v === "string" && v.trim()) return v;
    }
  }
  return null;
}

/* Extract the raw challenge object from whatever the caller passed.
 * Returns { ok, challenge } or { ok: false, code, detail }. Never throws. */
async function extractChallenge(input) {
  if (input === null || input === undefined) {
    return { ok: false, code: "MALFORMED_CHALLENGE", detail: "missing challenge" };
  }

  // 1. Response (or response-like) object.
  const looksLikeResponse = typeof Response !== "undefined" && input instanceof Response;
  const looksLikeResponseLike = isPlainObject(input) && input.headers !== undefined &&
    (typeof input.status === "number" || typeof input.json === "function" || typeof input.text === "function");
  if (looksLikeResponse || looksLikeResponseLike) {
    const header = headerValue(input.headers, "PAYMENT-REQUIRED") ?? headerValue(input.headers, "X-PAYMENT-REQUIRED");
    if (header !== null) {
      if (header.trim().length > MAX_HEADER_CHARS) return { ok: false, code: "CHALLENGE_TOO_LARGE", detail: "PAYMENT-REQUIRED header too large" };
      const decoded = decodeBase64Json(header);
      if (!decoded.ok) {
        return {
          ok: false,
          code: decoded.error === "too_large" ? "CHALLENGE_TOO_LARGE" : "MALFORMED_CHALLENGE",
          detail: `PAYMENT-REQUIRED header is not base64 JSON (${decoded.error})`
        };
      }
      return { ok: true, challenge: decoded.value };
    }
    // No header: read the JSON body from a clone so the caller's response is untouched.
    try {
      const bodySource = typeof input.clone === "function" ? input.clone() : input;
      let body;
      if (typeof bodySource.json === "function") {
        body = await bodySource.json();
      } else if (typeof bodySource.text === "function") {
        const text = await bodySource.text();
        if (text.length > MAX_BODY_CHARS) return { ok: false, code: "CHALLENGE_TOO_LARGE", detail: "402 body too large" };
        body = JSON.parse(text);
      } else {
        return { ok: false, code: "MALFORMED_CHALLENGE", detail: "402 response has no readable challenge" };
      }
      return { ok: true, challenge: body };
    } catch {
      return { ok: false, code: "MALFORMED_CHALLENGE", detail: "402 response body is not JSON" };
    }
  }

  // 2. String: JSON text or base64 PAYMENT-REQUIRED value.
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) return { ok: false, code: "MALFORMED_CHALLENGE", detail: "empty challenge string" };
    if (trimmed.length > MAX_BODY_CHARS) return { ok: false, code: "CHALLENGE_TOO_LARGE", detail: "challenge string too large" };
    if (trimmed.startsWith("{")) {
      try {
        return { ok: true, challenge: JSON.parse(trimmed) };
      } catch {
        return { ok: false, code: "MALFORMED_CHALLENGE", detail: "challenge string is not JSON" };
      }
    }
    const decoded = decodeBase64Json(trimmed);
    if (!decoded.ok) {
      return {
        ok: false,
        code: decoded.error === "too_large" ? "CHALLENGE_TOO_LARGE" : "MALFORMED_CHALLENGE",
        detail: `string is neither JSON nor base64 JSON (${decoded.error})`
      };
    }
    return { ok: true, challenge: decoded.value };
  }

  // 3. Plain challenge object (or wrapper with headers/body).
  if (isPlainObject(input)) {
    if (Array.isArray(input.accepts)) return { ok: true, challenge: input };
    const header = headerValue(input.headers, "PAYMENT-REQUIRED") ?? headerValue(input.headers, "X-PAYMENT-REQUIRED");
    if (header !== null) {
      const decoded = decodeBase64Json(header);
      if (!decoded.ok) return { ok: false, code: "MALFORMED_CHALLENGE", detail: "PAYMENT-REQUIRED header is not base64 JSON" };
      return { ok: true, challenge: decoded.value };
    }
    if (typeof input.paymentRequired === "string") {
      const decoded = decodeBase64Json(input.paymentRequired);
      if (!decoded.ok) return { ok: false, code: "MALFORMED_CHALLENGE", detail: "paymentRequired is not base64 JSON" };
      return { ok: true, challenge: decoded.value };
    }
    if (typeof input.body === "string") {
      if (input.body.length > MAX_BODY_CHARS) return { ok: false, code: "CHALLENGE_TOO_LARGE", detail: "body too large" };
      try { return { ok: true, challenge: JSON.parse(input.body) }; } catch {
        return { ok: false, code: "MALFORMED_CHALLENGE", detail: "body is not JSON" };
      }
    }
    if (isPlainObject(input.body)) return { ok: true, challenge: input.body };
    return { ok: false, code: "MALFORMED_CHALLENGE", detail: "object has no accepts array" };
  }

  return { ok: false, code: "MALFORMED_CHALLENGE", detail: "unsupported challenge input" };
}

function finding(code, message, extra = {}) {
  return { code, message, ...extra };
}

function pickReason(findings) {
  for (const code of FINDING_PRIORITY) {
    const hit = findings.find(f => f.code === code);
    if (hit) return hit.code;
  }
  return findings[0]?.code ?? "BLOCKED";
}

function blockResult(findings, extra = {}) {
  const reason = pickReason(findings);
  const riskLevel = findings.some(f => HIGH_RISK.has(f.code)) ? "high" : "medium";
  return {
    ok: false,
    safe: false,
    verdict: "block",
    reason,
    findings,
    selectedAccept: null,
    riskLevel,
    ...extra
  };
}

function normalizePolicy(policy) {
  const p = isPlainObject(policy) ? policy : {};
  // An explicit array (even an empty one) is authoritative: [] denies every network.
  // Only an absent field falls back to the Base-mainnet default.
  const allowedNetworksRaw = Array.isArray(p.allowedNetworks)
    ? p.allowedNetworks
    : ["eip155:8453"];
  const allowedNetworks = [];
  for (const n of allowedNetworksRaw) {
    const canonical = canonicalNetwork(n);
    if (canonical && !allowedNetworks.includes(canonical)) allowedNetworks.push(canonical);
  }
  // Normalize payTo list entries. EVM addresses are lower-cased; Solana base58 is
  // case-sensitive and kept as-is. Both are validated to be structurally sound.
  const normalizePayToList = v => Array.isArray(v)
    ? v.filter(x => typeof x === "string" && (ADDR.test(x) || isValidSolanaAddress(x)))
        .map(x => (ADDR.test(x) ? x.toLowerCase() : x))
    : [];
  let maxTimeoutSeconds = DEFAULT_MAX_TIMEOUT_SECONDS;
  if (p.maxTimeoutSeconds !== undefined && p.maxTimeoutSeconds !== null) {
    if (Number.isSafeInteger(p.maxTimeoutSeconds) && p.maxTimeoutSeconds > 0) maxTimeoutSeconds = p.maxTimeoutSeconds;
    else maxTimeoutSeconds = 0; // invalid policy bound: every accept fails the timeout check
  }
  return {
    allowedNetworks,
    blockedPayToRaw: normalizePayToList(p.blockedPayTo),
    allowedPayToRaw: normalizePayToList(p.allowedPayTo),
    maxTimeoutSeconds
  };
}

/* Inspect an x402 challenge (v2 PAYMENT-REQUIRED header or v1/v2 JSON body) against a
 * caller policy. Read-only and deterministic; never throws on attacker-controlled input.
 * The spend cap is mandatory: no cap means the challenge is blocked (MISSING_SPEND_CAP). */
export async function inspectX402Challenge(challengeOrResponse, policy) {
  const p = isPlainObject(policy) ? policy : {};
  const findings = [];

  // Mandatory spend cap comes first: an uncapped guard never allows anything.
  const spend = resolveSpendCap(p);
  if (spend.missing) {
    return blockResult([finding("MISSING_SPEND_CAP", "Policy must set maxAmountAtomic or maxAmountUsd; refusing to run uncapped.")]);
  }
  if (spend.cap === null) {
    return blockResult([finding("INVALID_SPEND_CAP", "maxAmountAtomic / maxAmountUsd is invalid; refusing to run.")]);
  }

  const extracted = await extractChallenge(challengeOrResponse);
  if (!extracted.ok) {
    return blockResult([finding(extracted.code, extracted.detail)]);
  }
  const challenge = extracted.challenge;
  if (!isPlainObject(challenge)) {
    return blockResult([finding("MALFORMED_CHALLENGE", "Challenge is not a JSON object.")]);
  }

  let x402Version = null;
  if (challenge.x402Version !== undefined && challenge.x402Version !== null) {
    if (challenge.x402Version !== 1 && challenge.x402Version !== 2) {
      findings.push(finding("UNSUPPORTED_X402_VERSION", `Unsupported x402Version: ${String(challenge.x402Version)}`));
      return blockResult(findings);
    }
    x402Version = challenge.x402Version;
  }

  const accepts = challenge.accepts;
  if (!Array.isArray(accepts) || accepts.length === 0) {
    findings.push(finding("EMPTY_ACCEPTS", "Challenge has no accepts[] entries."));
    return blockResult(findings, { x402Version });
  }
  if (accepts.length > MAX_ACCEPTS) {
    findings.push(finding("CHALLENGE_TOO_LARGE", `Challenge has too many accepts[] entries (${accepts.length} > ${MAX_ACCEPTS}).`));
    return blockResult(findings, { x402Version });
  }

  const norm = normalizePolicy(p);
  const policyFindings = [];
  if (norm.allowedNetworks.length === 0) {
    policyFindings.push(finding("UNSUPPORTED_NETWORK", "Policy allowedNetworks contains no supported network."));
  }

  const passed = [];
  accepts.forEach((accept, index) => {
    const accFindings = [];
    if (!isPlainObject(accept)) {
      accFindings.push(finding("MALFORMED_CHALLENGE", "Accept entry is not an object.", { acceptIndex: index }));
    } else {
      const scheme = accept.scheme;
      if (scheme !== "exact") {
        accFindings.push(finding("UNSUPPORTED_SCHEME", `Unsupported scheme: ${String(scheme)}`, { acceptIndex: index }));
      }

      const canonical = canonicalNetwork(accept.network);
      const networkAllowed = canonical && norm.allowedNetworks.includes(canonical);
      if (!canonical) {
        accFindings.push(finding("UNSUPPORTED_NETWORK", `Unsupported network: ${String(accept.network)}`, { acceptIndex: index }));
      } else if (!networkAllowed) {
        accFindings.push(finding("UNSUPPORTED_NETWORK", `Network not allowed by policy: ${canonical}`, { acceptIndex: index }));
      }

      const expectedAsset = canonical ? usdcFor(canonical) : null;
      const asset = accept.asset;
      const assetOk = typeof asset === "string" && !!expectedAsset &&
        (isSolanaNetwork(canonical) ? asset === expectedAsset : lower(asset) === expectedAsset);
      if (!assetOk) {
        accFindings.push(finding("UNSUPPORTED_ASSET", "Asset is not Circle native USDC for the stated network.", { acceptIndex: index }));
      }

      const payTo = accept.payTo;
      const payToValid = typeof payTo === "string" && (isSolanaNetwork(canonical)
        ? isValidSolanaAddress(payTo)
        : (ADDR.test(payTo) && lower(payTo) !== ZERO_ADDR));
      if (!payToValid) {
        accFindings.push(finding("INVALID_PAY_TO", "payTo is not a valid non-zero address for the stated network.", { acceptIndex: index }));
      } else {
        const key = payToKey(canonical, payTo);
        const blocked = norm.blockedPayToRaw.includes(key);
        const notAllowed = norm.allowedPayToRaw.length > 0 && !norm.allowedPayToRaw.includes(key);
        if (blocked) {
          accFindings.push(finding("BLOCKED_PAY_TO", "payTo is on the policy blockedPayTo list.", { acceptIndex: index }));
        } else if (notAllowed) {
          accFindings.push(finding("PAY_TO_NOT_ALLOWED", "payTo is not on the policy allowedPayTo list.", { acceptIndex: index }));
        }
      }

      // v2 uses amount; v1 uses maxAmountRequired.
      const rawAmount = accept.amount !== undefined ? accept.amount : accept.maxAmountRequired;
      let amountAtomic = null;
      if (typeof rawAmount !== "string" || !ATOMIC.test(rawAmount)) {
        accFindings.push(finding("INVALID_AMOUNT", "Amount must be a positive USDC atomic integer string.", { acceptIndex: index }));
      } else {
        amountAtomic = BigInt(rawAmount);
        if (amountAtomic <= 0n) {
          accFindings.push(finding("INVALID_AMOUNT", "Amount must be greater than zero.", { acceptIndex: index }));
          amountAtomic = null;
        }
      }
      if (amountAtomic !== null && amountAtomic > spend.cap) {
        accFindings.push(finding("MAX_AMOUNT_EXCEEDED",
          `Amount ${amountAtomic} exceeds spend cap ${spend.cap} atomic USDC.`, { acceptIndex: index }));
      }

      const timeout = accept.maxTimeoutSeconds;
      if (!Number.isSafeInteger(timeout) || timeout <= 0) {
        accFindings.push(finding("INVALID_TIMEOUT", "maxTimeoutSeconds must be a positive integer.", { acceptIndex: index }));
      } else if (norm.maxTimeoutSeconds === 0) {
        accFindings.push(finding("INVALID_TIMEOUT", "Policy maxTimeoutSeconds is invalid.", { acceptIndex: index }));
      } else if (timeout > norm.maxTimeoutSeconds) {
        accFindings.push(finding("TIMEOUT_EXCEEDED",
          `maxTimeoutSeconds ${timeout} exceeds policy bound ${norm.maxTimeoutSeconds}.`, { acceptIndex: index }));
      }

      if (accFindings.length === 0) {
        passed.push({
          index,
          amountAtomic,
          normalized: {
            x402Version: x402Version ?? (accept.maxAmountRequired !== undefined ? 1 : 2),
            scheme,
            network: canonical,
            asset: expectedAsset,
            payTo: payToKey(canonical, payTo),
            payToOriginal: payTo,
            amount: amountAtomic.toString(),
            maxTimeoutSeconds: timeout,
            resource: typeof challenge.resource?.url === "string" ? challenge.resource.url : (typeof challenge.resource === "string" ? challenge.resource : null),
            description: typeof accept.description === "string" ? accept.description : null
          }
        });
      }
    }
    findings.push(...accFindings);
  });

  findings.unshift(...policyFindings);

  if (passed.length === 0) {
    if (findings.length === 0) findings.push(finding("MALFORMED_CHALLENGE", "No acceptable payment option found."));
    return blockResult(findings, { x402Version, acceptedCount: accepts.length });
  }

  // Deterministic pick: lowest amount, then earliest index. Everything else is a finding.
  passed.sort((a, b) => (a.amountAtomic < b.amountAtomic ? -1 : a.amountAtomic > b.amountAtomic ? 1 : a.index - b.index));
  const chosen = passed[0];

  return {
    ok: true,
    safe: true,
    verdict: "allow",
    reason: "Challenge matches policy.",
    findings,
    selectedAccept: chosen.normalized,
    riskLevel: "low",
    x402Version,
    acceptedCount: accepts.length
  };
}

/* ---------- fetch guard ---------- */

const AUDIT_BODY_FIELDS = ["x402Version", "scheme", "network", "asset", "payTo", "amount", "maxTimeoutSeconds", "resource"];

function auditPayload(result, url) {
  const selected = result.selectedAccept || {};
  const body = { resource: url ? String(url) : null };
  for (const key of AUDIT_BODY_FIELDS) {
    if (selected[key] !== undefined && selected[key] !== null) body[key] = selected[key];
  }
  return body;
}

async function runPrepayAudit(auditUrl, result, url, policy, fetchFn) {
  const timeoutMs = Number.isSafeInteger(policy.prepayAuditTimeoutMs) && policy.prepayAuditTimeoutMs > 0
    ? policy.prepayAuditTimeoutMs
    : 5000;
  let response;
  try {
    const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(timeoutMs)
      : undefined;
    response = await fetchFn(auditUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(auditPayload(result, url)),
      signal
    });
  } catch (e) {
    return { ok: false, code: "PREPAY_AUDIT_UNAVAILABLE", message: `Prepay audit unreachable: ${e?.message || e}` };
  }
  if (!response || typeof response.json !== "function") {
    return { ok: false, code: "PREPAY_AUDIT_UNAVAILABLE", message: "Prepay audit returned no JSON body." };
  }
  let data;
  try {
    data = await response.json();
  } catch {
    return { ok: false, code: "PREPAY_AUDIT_UNAVAILABLE", message: "Prepay audit returned invalid JSON." };
  }
  if (response.ok && response.status === 200 && isPlainObject(data) && data.ok === true && data.safe !== false) {
    return { ok: true };
  }
  const code = isPlainObject(data) && (data.ok === false || data.safe === false)
    ? "PREPAY_AUDIT_BLOCKED"
    : "PREPAY_AUDIT_UNAVAILABLE";
  const reason = isPlainObject(data) && typeof data.reason === "string" ? data.reason : `HTTP ${response.status ?? "error"}`;
  return { ok: false, code, message: `Prepay audit did not approve: ${reason}` };
}

/* Wrap a fetch (or an @x402/fetch payment client) in one line.
 * - Blocks non-HTTPS and SSRF-style URLs before any request is sent.
 * - On HTTP 402, inspects the challenge with inspectX402Challenge before the caller can
 *   sign: an unsafe or uncapped challenge throws X402GuardError and never reaches the wallet.
 * - Non-402 responses pass through untouched.
 * Policy: maxAmountAtomic | maxAmountUsd (one required), allowedNetworks, blockedPayTo,
 * allowedPayTo, maxTimeoutSeconds, allowHttpLocalhost, prepayAuditUrl,
 * prepayAuditTimeoutMs, prepayAuditFailClosed, onBlocked, onApprovedChallenge. */
export function guardX402Fetch(fetchFn, policy) {
  if (typeof fetchFn !== "function") {
    throw new X402GuardError("INVALID_ARGUMENT", "guardX402Fetch requires a fetch function.", {});
  }
  const p = isPlainObject(policy) ? policy : {};
  // Fail closed at construction: an uncapped or misconfigured guard is refused up front,
  // so no agent can run one even for pass-through traffic.
  const spend = resolveSpendCap(p);
  if (spend.missing) {
    throw new X402GuardError("MISSING_SPEND_CAP",
      "Policy must set maxAmountAtomic or maxAmountUsd; refusing to create an uncapped guard.",
      { findings: [finding("MISSING_SPEND_CAP", "Policy must set maxAmountAtomic or maxAmountUsd.")] });
  }
  if (spend.cap === null) {
    throw new X402GuardError("INVALID_SPEND_CAP",
      "maxAmountAtomic / maxAmountUsd is invalid; refusing to create the guard.",
      { findings: [finding("INVALID_SPEND_CAP", "maxAmountAtomic / maxAmountUsd is invalid.")] });
  }

  return async function guardedFetch(input, init) {
    const urlCheck = checkUrl(input, p);
    if (!urlCheck.ok) {
      const result = {
        ok: false, safe: false, verdict: "block", reason: urlCheck.code,
        findings: [finding(urlCheck.code, urlCheck.message)],
        selectedAccept: null, riskLevel: "high"
      };
      await notifyBlocked(p, result, { url: typeof input === "string" ? input : input?.url ?? null });
      throw new X402GuardError(urlCheck.code, urlCheck.message, { inspection: result });
    }
    const url = urlCheck.url;

    const response = await fetchFn(input, init);
    if (!response || response.status !== 402) return response;

    let inspection;
    try {
      inspection = await inspectX402Challenge(response, p);
    } catch (e) {
      inspection = {
        ok: false, safe: false, verdict: "block", reason: "MALFORMED_CHALLENGE",
        findings: [finding("MALFORMED_CHALLENGE", `Challenge inspection failed: ${e?.message || e}`)],
        selectedAccept: null, riskLevel: "high"
      };
    }
    if (!inspection.safe || inspection.verdict !== "allow") {
      await notifyBlocked(p, inspection, { url: url.toString() });
      throw new X402GuardError(
        inspection.reason || "BLOCKED",
        `x402 challenge blocked by guard: ${inspection.reason || "BLOCKED"}.`,
        { inspection, url: url.toString() }
      );
    }

    if (typeof p.prepayAuditUrl === "string" && p.prepayAuditUrl.trim()) {
      let auditUrl;
      try {
        auditUrl = new URL(p.prepayAuditUrl);
      } catch {
        auditUrl = null;
      }
      if (!auditUrl || auditUrl.protocol !== "https:") {
        const blocked = {
          ...inspection, ok: false, safe: false, verdict: "block", reason: "UNSAFE_URL", riskLevel: "high",
          findings: [...inspection.findings, finding("UNSAFE_URL", "prepayAuditUrl must be an https URL.")]
        };
        await notifyBlocked(p, blocked, { url: url.toString() });
        throw new X402GuardError("UNSAFE_URL", "prepayAuditUrl must be an https URL.", { inspection: blocked });
      }
      const audit = await runPrepayAudit(auditUrl.toString(), inspection, url, p, fetchFn);
      if (!audit.ok) {
        const failClosed = audit.code === "PREPAY_AUDIT_BLOCKED" || p.prepayAuditFailClosed !== false;
        if (failClosed) {
          const blocked = {
            ...inspection, ok: false, safe: false, verdict: "block", reason: audit.code, riskLevel: "high",
            findings: [...inspection.findings, finding(audit.code, audit.message)]
          };
          await notifyBlocked(p, blocked, { url: url.toString() });
          throw new X402GuardError(audit.code, audit.message, { inspection: blocked });
        }
      }
    }

    if (typeof p.onApprovedChallenge === "function") {
      await p.onApprovedChallenge(inspection, { url: url.toString(), response });
    }
    return response;
  };
}

async function notifyBlocked(policy, inspection, ctx) {
  if (typeof policy.onBlocked !== "function") return;
  try {
    await policy.onBlocked(inspection, ctx);
  } catch {
    // Observability hook errors must never turn a block into an allow.
  }
}
