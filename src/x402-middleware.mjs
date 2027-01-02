/* x402 seller-side replay / idempotency guard and framework middleware.
 * Zero dependencies, pure ESM, works in Node >= 20 and Cloudflare Workers.
 *
 * Solves the #1 seller-side x402 pain point: concurrent /settle race conditions and
 * replayed transaction hashes / EIP-3009 authorization nonces being settled twice.
 * The canonical replay identity is the verified finalized on-chain transfer event
 * (network + transaction + canonical decimal logIndex), never the binding mode. An
 * authorizationNonce is an additional verification requirement, not a separate replay
 * namespace. That one event key is claimed atomically right after a `settled` verdict,
 * so a duplicate or concurrent re-submission gets verdict "replayed" (HTTP 409) instead
 * of re-releasing the paid resource. pending / unavailable / contradictory / rejected
 * proofs are never marked consumed.
 *
 * Read-only verification: the guard holds no keys and moves no funds. It verifies a
 * settlement either with the bundled two-node verifier (Base / Base Sepolia) or the
 * hosted read-only endpoint, then enforces idempotency in the replay store. */

import { verifySettlement } from "./x402-settlement.mjs";
import { canonicalNetwork, usdcFor } from "./x402-chains.mjs";

export const HOSTED_VERIFY_URL = "https://api.usebiu.com/v1/x402/verify";

const VERDICTS = new Set(["settled", "pending", "rejected", "contradictory", "unavailable"]);
const DEFAULT_MAX_ENTRIES = 10000;
const DEFAULT_TTL_MS = 86400000;

/* ---------- shared validation helpers ---------- */

const EVM_TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_TX_HASH = "0x" + "0".repeat(64);
const POSITIVE_INT_RE = /^[1-9][0-9]*$/;

/* A non-zero 32-byte EVM transaction hash (`0x` + 64 hex). Malformed or zero
 * transaction identity must fail closed before it can become a replay key. */
function isValidEvmTxHash(value) {
  return typeof value === "string" && EVM_TX_HASH_RE.test(value) && value.toLowerCase() !== ZERO_TX_HASH;
}

/* A bytes32 EIP-3009 authorization nonce (`0x` + 64 hex; zero is technically valid). */
function isValidNonce(value) {
  return typeof value === "string" && EVM_TX_HASH_RE.test(value);
}

/* A USDC atomic-unit amount as a positive integer string (no sign, no decimals,
 * no leading zeros). */
function isPositiveIntString(value) {
  return typeof value === "string" && POSITIVE_INT_RE.test(value);
}

/* ---------- replay store ---------- */

/* Bounded, TTL'd in-memory store of claimed replay keys.
 * `claim(key, metadata)` is atomic (single-threaded JS): it returns
 *   { claimed: true }                 the first time a key is seen,
 *   { claimed: false, existing }      on any later (or concurrent) same-key claim.
 * `release(key)` forgets a key so a later claim can win (used when a claim did not
 * actually settle). `has(key)` is a cheap read. `prune()` drops expired and
 * over-limit entries. Nothing is persisted across process restarts. */
export function createMemoryReplayStore({
  maxEntries = DEFAULT_MAX_ENTRIES,
  ttlMs = DEFAULT_TTL_MS,
  clock,
} = {}) {
  const map = new Map();
  const limit = Number.isSafeInteger(maxEntries) && maxEntries > 0 ? maxEntries : DEFAULT_MAX_ENTRIES;
  const ttl = Number.isSafeInteger(ttlMs) && ttlMs > 0 ? ttlMs : DEFAULT_TTL_MS;
  const now = typeof clock === "function" ? clock : () => Date.now();

  function prune(nowTs = now()) {
    for (const [key, entry] of map) {
      if (entry.expiresAt <= nowTs) map.delete(key);
    }
    while (map.size > limit) map.delete(map.keys().next().value);
  }

  function claim(key, metadata) {
    if (typeof key !== "string" || key.length === 0) {
      throw new Error("Replay claim requires a non-empty string key.");
    }
    key = normalizeStoredReplayKey(key) ?? key;
    const ts = now();
    const existing = map.get(key);
    if (existing && existing.expiresAt > ts) {
      return { claimed: false, existing: { ...existing.metadata } };
    }
    const entry = { expiresAt: ts + ttl, metadata: metadata == null ? {} : metadata };
    // Re-insert so insertion order reflects claim order for bounded eviction.
    map.delete(key);
    map.set(key, entry);
    prune(ts);
    return { claimed: true };
  }

  function release(key) {
    map.delete(normalizeStoredReplayKey(key) ?? key);
  }

  function has(key) {
    const existing = map.get(normalizeStoredReplayKey(key) ?? key);
    return !!existing && existing.expiresAt > now();
  }

  return { claim, release, has, prune, size: () => map.size };
}

/* ---------- proof extraction ---------- */

function headerGet(headers) {
  if (!headers) return () => null;
  if (typeof headers.get === "function") return name => headers.get(name);
  return name => {
    const lowerName = name.toLowerCase();
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === lowerName) return v;
    }
    return null;
  };
}

/* Decode a base64 PAYMENT-RESPONSE / X-PAYMENT-RESPONSE header into the raw string and,
 * when it is valid JSON, its parsed fields. Returns null when absent/undecodable. */
export function decodePaymentResponseProof(raw) {
  if (typeof raw !== "string" || !raw.trim() || raw.length > 8192) return null;
  try {
    const bin = atob(raw.trim());
    const text = new TextDecoder("utf-8", { fatal: true }).decode(
      Uint8Array.from(bin, c => c.charCodeAt(0))
    );
    const parsed = JSON.parse(text);
    return {
      paymentResponse: raw.trim(),
      transaction: typeof parsed?.transaction === "string" ? parsed.transaction : null,
      network: typeof parsed?.network === "string" ? parsed.network : null,
      payer: typeof parsed?.payer === "string" ? parsed.payer : null,
    };
  } catch {
    return null;
  }
}

/* Default proof extractor for a Web Request or Express-style request: read the
 * PAYMENT-RESPONSE / X-PAYMENT-RESPONSE header. Returns a proof object or null. */
export function getProofFromRequest(req) {
  const get = headerGet(req?.headers);
  const raw = get("PAYMENT-RESPONSE") ?? get("X-PAYMENT-RESPONSE")
    ?? get("payment-response") ?? get("x-payment-response");
  return decodePaymentResponseProof(raw);
}

/* ---------- verifier adapters ---------- */

/* Bundled local two-node verifier (Base / Base Sepolia). `verify` has the shape
 * verify(input) -> { verdict, boundBy, evidence, reason } and may be replaced by tests. */
export function createLocalX402Verifier(options = {}) {
  return async function verify(input) {
    return verifySettlement(input, options);
  };
}

/* Hosted read-only endpoint verifier. POSTs the flat request body, maps the envelope
 * defensively: non-200, invalid JSON or schema mismatch is `unavailable`, never rejected. */
export function createHostedX402Verifier({
  url = HOSTED_VERIFY_URL,
  fetcher = (...args) => globalThis.fetch(...args),
  timeoutMs = 20000,
} = {}) {
  return async function verify(input) {
    const expected = input?.expected || {};
    const body = { network: expected.network, payTo: expected.payTo, amount: expected.amount };
    if (expected.payer) body.payer = expected.payer;
    if (expected.authorizationNonce) body.authorizationNonce = expected.authorizationNonce;
    if (input?.transaction) body.transaction = input.transaction;
    if (input?.paymentResponse) body.paymentResponse = input.paymentResponse;
    let res;
    try {
      const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(timeoutMs)
        : undefined;
      res = await fetcher(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(body),
        redirect: "error",
        credentials: "omit",
        signal,
      });
    } catch (error) {
      return { verdict: "unavailable", reason: `Hosted verifier unreachable: ${error?.message || error}` };
    }
    if (!res || !res.ok || res.status !== 200) {
      return { verdict: "unavailable", reason: `Hosted verifier HTTP ${res?.status ?? "error"}; check not completed.` };
    }
    let data;
    try {
      data = await res.json();
    } catch {
      return { verdict: "unavailable", reason: "Hosted verifier returned invalid JSON." };
    }
    if (data?.ok !== true || data.schema !== "biu-x402-settlement/v1" || !VERDICTS.has(data.verdict)
        || data.readOnly !== true || data.stored !== false || data.fundsMoved !== false) {
      return { verdict: "unavailable", reason: "Hosted verifier returned an unexpected envelope." };
    }
    if (data.verdict === "settled") {
      // Never change replay namespaces or fill in missing hosted evidence from the proof.
      // Fail closed unless the response is bound to exactly the terms that were requested:
      // same rule (boundBy), same finalized event, same network, payTo, amount (and payer).
      // The hosted schema does NOT emit a top-level `authorizationNonce`; it is checked
      // only when present, and evidence.from remains mandatory for authorization mode.
      const binding = body.authorizationNonce ? "authorization" : "amount-only";
      const evidence = data.evidence;
      const requestedTx = typeof body.transaction === "string" && body.transaction
        ? body.transaction
        : (decodePaymentResponseProof(body.paymentResponse)?.transaction ?? null);
      const txOk = isValidEvmTxHash(evidence?.transaction)
        && isValidEvmTxHash(requestedTx)
        && evidence.transaction.toLowerCase() === requestedTx.toLowerCase()
        && (!("transaction" in data) || (isValidEvmTxHash(data.transaction)
          && data.transaction.toLowerCase() === evidence.transaction.toLowerCase()));
      const bodyCanonical = canonicalNetwork(body.network);
      const respCanonical = canonicalNetwork(data.network);
      // Hosted x402 verifies the six supported Circle-native EVM USDC networks.
      // Never infer a missing network or accept a different asset as USDC.
      const HOSTED_EVM_NETWORKS = new Set(["eip155:8453", "eip155:84532", "eip155:137", "eip155:42161", "eip155:10", "eip155:1"]);
      const networkOk = HOSTED_EVM_NETWORKS.has(bodyCanonical) && respCanonical === bodyCanonical;
      const tokenOk = networkOk && typeof evidence?.token === "string"
        && evidence.token.toLowerCase() === usdcFor(bodyCanonical);
      const evmNetwork = bodyCanonical !== null ? bodyCanonical.startsWith("eip155:") : /^eip155:/i.test(String(body.network));
      const sameAddress = (a, b) => (typeof a === "string" && typeof b === "string" && a !== "" && b !== ""
        && (evmNetwork ? a.toLowerCase() === b.toLowerCase() : a === b));
      const payToOk = sameAddress(evidence?.to, body.payTo);
      const amountOk = isPositiveIntString(evidence?.amount) && evidence.amount === body.amount;
      const payerOk = !body.payer || sameAddress(evidence?.from, body.payer);
      const fromKnown = !body.authorizationNonce || (typeof evidence?.from === "string" && evidence.from !== "");
      const nonceOk = data.authorizationNonce == null
        || (typeof data.authorizationNonce === "string" && typeof body.authorizationNonce === "string"
          && data.authorizationNonce.toLowerCase() === body.authorizationNonce.toLowerCase());
      if (data.boundBy !== binding || !txOk || !networkOk || !tokenOk || !payToOk || !amountOk || !payerOk || !fromKnown || !nonceOk) {
        return { verdict: "unavailable", reason: "Missing or inconsistent hosted settlement evidence." };
      }
    }
    return data;
  };
}

const defaultVerifier = options => (options.mode === "hosted"
  ? createHostedX402Verifier({ fetcher: options.fetcher, url: options.hostedUrl || HOSTED_VERIFY_URL, timeoutMs: options.timeoutMs })
  : createLocalX402Verifier({ fetcher: options.fetcher, log: options.log }));

/* ---------- canonical replay key ---------- */

// Bound parsing before conversion. Both SDKs use the same exact integer range.
function replayIndex(value) {
  if (typeof value === "string" && value.length <= 80 && /^(?:0x[0-9a-f]+|[0-9]+)$/i.test(value)) {
    value = Number(value);
  }
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

/** Normalize a stored transaction-event key for a reviewed migration.
 * `tx:<network>:<tx>:<hex|decimal>` maps to the canonical event key
 * `tx:<network>:<tx>:<logIndex>`: known network aliases (`base`, `base-sepolia`, ...),
 * compared after trimming and lower-casing, collapse to their CAIP-2 id; EVM 32-byte
 * transaction hashes are lower-cased; and the index becomes canonical decimal.
 * Unknown/custom networks keep their spelling and case, and non-EVM transaction ids
 * keep their case. Legacy `authorization:<network>:<payer>:<nonce>` keys carry no
 * transaction or log index and cannot be mapped to a chain event, so they return
 * null for manual review (map them through order records before cutover; never
 * delete them to free an event). Unknown prefixes and non-canonical encodings also
 * return null: audit every stored key explicitly before migrating — nothing here
 * rewrites custom key schemes automatically. */
export function normalizeStoredReplayKey(key) {
  if (typeof key !== "string" || !key.startsWith("tx:")) return null;
  const end = key.lastIndexOf(":");
  const start = key.lastIndexOf(":", end - 1);
  if (start <= 3 || end <= start + 1) return null;
  const network = key.slice(3, start);
  const tx = key.slice(start + 1, end);
  if (!network || !tx) return null;
  const index = replayIndex(key.slice(end + 1));
  if (index === null) return null;
  const canonical = canonicalNetwork(network.trim().toLowerCase()) ?? canonicalNetwork(network);
  const keyNetwork = canonical ?? network;
  const solana = keyNetwork.startsWith("solana:");
  const normTx = !solana && /^0[xX][0-9a-fA-F]{64}$/.test(tx) ? tx.toLowerCase() : tx;
  return `tx:${keyNetwork}:${normTx}:${index}`;
}

/* Legacy published SDKs (0.5.4 and earlier) stored authorization-bound claims under
 * `authorization:<network>:<payer>:<nonce>`. That key has no chain-event identity, so
 * it is never written again; it is only read to keep an existing claim blocking. */
function legacyAuthorizationReplayKey({ network, payer, authorizationNonce }) {
  if (!network || !authorizationNonce) return null;
  const canonical = canonicalNetwork(network);
  const keyNetwork = canonical ?? network;
  const solana = (typeof network === "string" && network.startsWith("solana:")) ||
    (canonical !== null && canonical.startsWith("solana:"));
  const norm = v => (solana ? v : typeof v === "string" ? v.toLowerCase() : v);
  return `authorization:${keyNetwork}:${payer ? norm(payer) : ""}:${norm(authorizationNonce)}`;
}

/* Build the canonical replay key for a verified settled transfer event:
 *   tx:<network>:<txHash>:<logIndex>
 * The finalized on-chain transfer (network + transaction + canonical decimal logIndex)
 * is the single durable identity of a settlement, whatever verification rule produced
 * the verdict. `boundBy`, `authorizationNonce` and `payer` are accepted for backwards
 * call compatibility but never change the key: an EIP-3009 authorization is an extra
 * verification requirement, not a separate replay namespace.
 * Known network aliases ("base", "solana", "solana-mainnet", ...) canonicalize to their
 * CAIP-2 id so the same payment yields one key however the network was spelled; unknown
 * networks keep their string verbatim. EVM hashes/addresses are lower-cased; Solana
 * values keep their case.
 * Returns null when network, transaction or a valid logIndex is missing. */
export function buildReplayKey({ network, transaction, logIndex } = {}) {
  if (typeof network !== "string" || !network) return null;
  if (typeof transaction !== "string" || !transaction) return null;
  const canonical = canonicalNetwork(network);
  // Known aliases ("base", "solana", "solana-mainnet", ...) collapse to their canonical
  // CAIP-2 id so the same payment yields the same key regardless of alias spelling.
  // Unknown/custom networks (e.g. a Solana Devnet CAIP-2) stay verbatim, case included.
  const keyNetwork = canonical ?? network;
  const solana = network.startsWith("solana:") ||
    (canonical !== null && canonical.startsWith("solana:"));
  const norm = v => (solana ? v : v.toLowerCase());
  const index = replayIndex(logIndex);
  if (index === null) return null;
  return `tx:${keyNetwork}:${norm(transaction)}:${index}`;
}

/* ---------- core seller guard ---------- */

function normalizeVerifyResult(raw) {
  if (!raw || typeof raw !== "object") {
    return { verdict: "unavailable", reason: "Verifier returned no result." };
  }
  const verdict = typeof raw.verdict === "string" ? raw.verdict : "";
  if (!VERDICTS.has(verdict)) {
    return { verdict: "unavailable", reason: `Unexpected verifier verdict: ${verdict || "(none)"}`, raw };
  }
  return {
    verdict,
    boundBy: raw.boundBy ?? null,
    evidence: raw.evidence ?? null,
    reason: raw.reason ?? null,
    authorizationNonce: raw.authorizationNonce ?? null,
  };
}

/* createX402SellerGuard({ verify, replayStore, network, payTo, amount, mode })
 * Returns an async guard function `guard(proof)` where proof is
 *   { paymentResponse?: string, transaction?: string, authorizationNonce?: string, payer?: string }
 * and the result is { ok, httpStatus, verdict, evidence, key?, boundBy?, reason? }.
 * - settled + first claim  -> ok:true,  httpStatus 200
 * - settled + already seen -> ok:false, httpStatus 409, verdict "replayed"
 * - rejected               -> ok:false, httpStatus 402, verdict "rejected"
 * - pending / unavailable / contradictory -> ok:false, httpStatus 503
 * Non-settled verdicts never consume a replay key, so a later retry may still settle.
 * Never throws for chain or replay state. */
export function createX402SellerGuard(options = {}) {
  const o = options && typeof options === "object" ? options : {};
  const expected = {
    network: o.network,
    payTo: o.payTo,
    amount: o.amount,
    ...(o.payer ? { payer: o.payer } : {}),
  };
  if (!expected.network || !expected.payTo || !expected.amount) {
    throw new Error("createX402SellerGuard requires network, payTo and amount.");
  }
  const replayStore = o.replayStore || createMemoryReplayStore();
  const verify = typeof o.verify === "function" ? o.verify : defaultVerifier(o);

  // Synchronous read-only lookups used only to honour claims written by older SDKs.
  // All live writers below perform exactly one atomic claim on the event key.
  function storeHas(key) {
    const hit = replayStore.has(key);
    if (typeof hit !== "boolean") throw new Error("Expected synchronous has()");
    return hit;
  }

  function hasLegacyClaim(key) {
    if (!key.startsWith("tx:")) return false;
    const end = key.lastIndexOf(":") + 1;
    const hexKey = key.slice(0, end) + "0x" + Number(key.slice(end)).toString(16);
    return storeHas(hexKey);
  }

  const guard = async function guard(proofInput) {
    const proof = proofInput && typeof proofInput === "object" ? proofInput : {};

    // Merchant-configured payment terms win: a caller-supplied nonce may never
    // silently replace the configured authorizationNonce. Validate both values and
    // reject an explicit conflict BEFORE any verification or replay-store interaction
    // (0 verifier calls, 0 claims). A same-nonce difference in hex case is allowed.
    const configuredNonce = o.authorizationNonce;
    const fixedNonce = configuredNonce == null || configuredNonce === "" ? null : configuredNonce;
    const suppliedNonce = proof.authorizationNonce;
    if ((fixedNonce !== null && !isValidNonce(fixedNonce))
        || (suppliedNonce != null && !isValidNonce(suppliedNonce))) {
      return {
        ok: false,
        httpStatus: 402,
        verdict: "rejected",
        evidence: null,
        reason: "Authorization nonce must be a 0x-prefixed 32-byte hex string.",
      };
    }
    if (fixedNonce !== null && suppliedNonce != null
        && fixedNonce.toLowerCase() !== suppliedNonce.toLowerCase()) {
      return {
        ok: false,
        httpStatus: 402,
        verdict: "rejected",
        evidence: null,
        reason: "Authorization nonce conflicts with configured payment terms.",
      };
    }
    const authorizationNonce = fixedNonce ?? suppliedNonce ?? null;
    const input = {
      expected: { ...expected, ...(authorizationNonce ? { authorizationNonce } : {}) },
      ...(proof.transaction ? { transaction: proof.transaction } : {}),
      ...(proof.paymentResponse ? { paymentResponse: proof.paymentResponse } : {}),
    };

    let raw;
    try {
      raw = await verify(input);
    } catch (error) {
      return {
        ok: false,
        httpStatus: 503,
        verdict: "unavailable",
        evidence: null,
        reason: `Verification failed: ${error?.message || "unknown"}`,
      };
    }
    const result = normalizeVerifyResult(raw);

    if (result.verdict !== "settled") {
      const httpStatus = result.verdict === "rejected" ? 402
        : result.verdict === "pending" || result.verdict === "unavailable" || result.verdict === "contradictory" ? 503
        : 503;
      return {
        ok: false,
        httpStatus,
        verdict: result.verdict,
        evidence: result.evidence,
        reason: result.reason,
      };
    }

    const evidence = result.evidence || {};
    const payer = evidence.from ?? proof.payer ?? expected.payer ?? null;
    // The replay identity comes only from the verified result, never from caller
    // input: the finalized transfer event's transaction and log index must exist.
    // A malformed (non 32-byte, zero) EVM transaction identity fails closed before
    // it can become a replay key; non-EVM ids keep their existing handling.
    const transaction = evidence.transaction ?? null;
    const logIndex = evidence.logIndex ?? null;
    const canonicalNet = canonicalNetwork(expected.network);
    if ((canonicalNet === null ? /^eip155:/i.test(expected.network) : canonicalNet.startsWith("eip155:"))
        && !isValidEvmTxHash(transaction)) {
      return {
        ok: false,
        httpStatus: 503,
        verdict: "unavailable",
        evidence,
        reason: "Settled transfer lacks the fields needed to build a replay key.",
      };
    }
    const boundBy = result.boundBy === "authorization" ? "authorization" : "tx";
    const nonce = boundBy === "authorization"
      ? (result.authorizationNonce || authorizationNonce)
      : null;

    const key = buildReplayKey({
      network: expected.network,
      transaction,
      logIndex,
    });
    if (!key) {
      return {
        ok: false,
        httpStatus: 503,
        verdict: "unavailable",
        evidence,
        reason: "Settled transfer lacks the fields needed to build a replay key.",
      };
    }

    // Old SDKs emitted lowercase RPC hex tx keys and, for authorization-bound
    // settlements, `authorization:` keys. Read those retired namespaces only.
    // All live writers use one atomic decimal claim on the event key, never two writes.
    let claimed;
    try {
      const legacyAuthorization = nonce
        ? legacyAuthorizationReplayKey({ network: expected.network, payer, authorizationNonce: nonce })
        : null;
      const legacyClaim = hasLegacyClaim(key)
        || (legacyAuthorization !== null && storeHas(legacyAuthorization));
      claimed = !legacyClaim && replayStore.claim(key, {
        settledAt: new Date().toISOString(),
        transaction,
        network: expected.network,
        boundBy,
        logIndex: Number(key.slice(key.lastIndexOf(":") + 1)),
        ...(payer ? { payer } : {}),
        ...(nonce ? { authorizationNonce: nonce } : {}),
      }).claimed;
      if (typeof claimed !== "boolean") throw new Error("Expected synchronous claim()");
    } catch {
      return { ok: false, httpStatus: 503, verdict: "unavailable", evidence, reason: "Replay store unavailable." };
    }
    if (!claimed) {
      return {
        ok: false,
        httpStatus: 409,
        verdict: "replayed",
        evidence,
        key,
        boundBy,
        reason: "This settlement was already claimed; refusing to release twice.",
      };
    }

    return { ok: true, httpStatus: 200, verdict: "settled", evidence, key, boundBy };
  };

  // Expose the store handles for handlers that need to release a claim (e.g. a
  // release-on-non-delivery after the guard settled) or introspect (has).
  guard.release = key => replayStore.release(key);
  guard.has = key => {
    const normalized = normalizeStoredReplayKey(key);
    return replayStore.has(normalized ?? key) || (normalized !== null && hasLegacyClaim(normalized));
  };
  guard.settled = guard.has;
  guard.store = replayStore;
  return guard;
}

/* ---------- Express / Connect middleware ---------- */

/* createExpressX402Guard({ verify, replayStore, network, payTo, amount, mode, getProof })
 * Returns standard (req, res, next) middleware. On settled it attaches
 * req.x402Evidence and calls next(); on rejection it writes a JSON body with the
 * right status (402 rejected, 409 replayed, 503 pending/unavailable/contradictory)
 * and does not call next(). */
export function createExpressX402Guard(options = {}) {
  const o = options && typeof options === "object" ? options : {};
  const getProof = typeof o.getProof === "function" ? o.getProof : getProofFromRequest;
  const guard = createX402SellerGuard(o);
  return async function x402GuardMiddleware(req, res, next) {
    let proof = null;
    try {
      proof = getProof(req) || null;
    } catch {
      proof = null;
    }
    const outcome = await guard(proof || {});
    if (outcome.ok) {
      req.x402Evidence = {
        verdict: outcome.verdict,
        evidence: outcome.evidence,
        key: outcome.key,
        boundBy: outcome.boundBy,
      };
      return next();
    }
    const payload = {
      verdict: outcome.verdict,
      ...(outcome.reason ? { reason: outcome.reason } : {}),
      ...(outcome.evidence ? { evidence: outcome.evidence } : {}),
    };
    return res.status(outcome.httpStatus).json(payload);
  };
}

/* ---------- Web Fetch wrapper (Hono, Workers, Next.js App Router, Deno, Bun) ---------- */

/* createFetchX402Guard({ verify, replayStore, network, payTo, amount, mode, getProof })
 * Returns a standard Web Fetch wrapper `(request, handler)`:
 *   - settled (first claim) -> handler(request, { verdict, evidence, key, boundBy })
 *   - rejected               -> 402 JSON Response
 *   - replayed               -> 409 JSON Response
 *   - pending/unavailable/contradictory -> 503 JSON Response
 * The handler is never invoked unless the settlement verified and the key claimed. */
export function createFetchX402Guard(options = {}) {
  const o = options && typeof options === "object" ? options : {};
  const getProof = typeof o.getProof === "function" ? o.getProof : getProofFromRequest;
  const guard = createX402SellerGuard(o);
  return async function fetchX402Guard(request, handler) {
    let proof = null;
    try {
      proof = getProof(request) || null;
    } catch {
      proof = null;
    }
    const outcome = await guard(proof || {});
    if (outcome.ok) {
      if (typeof handler !== "function") {
        return Response.json({
          verdict: outcome.verdict,
          evidence: outcome.evidence,
          key: outcome.key,
          boundBy: outcome.boundBy,
        }, { status: 200 });
      }
      return handler(request, {
        verdict: outcome.verdict,
        evidence: outcome.evidence,
        key: outcome.key,
        boundBy: outcome.boundBy,
      });
    }
    return Response.json({
      verdict: outcome.verdict,
      ...(outcome.reason ? { reason: outcome.reason } : {}),
      ...(outcome.evidence ? { evidence: outcome.evidence } : {}),
    }, { status: outcome.httpStatus });
  };
}
