/* Share-safe redacted receipt formatting for BIU x402 settlement results.
 *
 * Pure ESM, zero dependencies, no Node-only APIs: runs in Node >= 20 and
 * Cloudflare Workers. Read-only: never touches the network, keys or storage.
 *
 * redactEvidence(result) turns a full verifier result (verifySettlement, the
 * hosted /v1/x402/verify envelope, or the Python SDK's biu_verify_payment
 * dict) into a biu-redacted-evidence/v1 object that is safe to paste into a
 * public issue, support ticket or chat: full transaction hashes, EVM
 * addresses, Solana pubkeys/signatures and second-level timestamps are
 * removed or truncated to short prefix…suffix fingerprints.
 *
 * formatRedactedSummary(result) renders the same object as a crisp
 * copy-paste-ready text block.
 *
 * What is kept on purpose: verdict, reason, network, boundBy, the quorum
 * provider count, short fingerprints, the USDC amount (atomic units), block
 * number / log index / UTC block date, readOnly: true, fundsMoved: false and
 * an explicit privacy notice. Everything else in the input is dropped, never
 * copied through. */

export const REDACTED_SCHEMA = "biu-redacted-evidence/v1";

export const REDACTED_PRIVACY_NOTICE =
  "Share-safe redacted proof (biu-redacted-evidence/v1). Full transaction hashes, wallet addresses, " +
  "Solana pubkeys/signatures and exact timestamps were removed or truncated to short prefix…suffix " +
  "fingerprints; fingerprints are pseudonymous, not anonymous, so omit them too if you do not want the " +
  "transfer to be recognisable. readOnly:true and fundsMoved:false describe this verification check " +
  "only: the check moved no funds. A settled verdict means a finalized Circle USDC transfer matched " +
  "the supplied terms; it does not prove who the parties are, what was bought, invoice/order binding, " +
  "or that a service was delivered. pending/unavailable/contradictory are not proof of non-payment.";

export const REDACTED_OMITTED_FIELDS = Object.freeze([
  "transaction (full hash/signature)",
  "evidence.transaction (full hash/signature)",
  "payer / evidence.from (wallet address)",
  "payTo / evidence.to (wallet address)",
  "evidence.blockHash (full hash)",
  "evidence.token / asset (contract address)",
  "evidence.providers / RPC URLs",
  "authorizationNonce (full hash)",
  "paymentResponse (raw header)",
  "checkedAt and other second-level timestamps"
]);

const ELLIPSIS = "\u2026";
const HEX64 = /^0x[0-9a-fA-F]{64}$/;
const HEX40 = /^0x[0-9a-fA-F]{40}$/;
const HEX_ANY = /^0x[0-9a-fA-F]{16,}$/;
const BASE58_FULL = /^[1-9A-HJ-NP-Za-km-z]{32,}$/;

/* Scanning patterns used to scrub free text (e.g. reason strings). */
const HEX64_SCAN = /(?<![0-9a-fA-F])0x[0-9a-fA-F]{64}(?![0-9a-fA-F])/g;
const HEX40_SCAN = /(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g;
const BASE58_SCAN = /(?<![0-9A-Za-z])[1-9A-HJ-NP-Za-km-z]{32,}(?![0-9A-Za-z])/g;
const ISO_SECONDS = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/g;

function fpHex(value, head, tail) {
  const hex = value.slice(2).toLowerCase();
  return "0x" + hex.slice(0, head) + ELLIPSIS + hex.slice(-tail);
}

function fpBase58(value) {
  const head = Math.min(4, Math.floor(value.length / 3));
  return value.slice(0, head) + ELLIPSIS + value.slice(-head);
}

/* Replace any full hash, address, base58 pubkey/signature or ISO timestamp
 * embedded in free text with its short fingerprint / UTC date. */
export function scrubRedactedText(value) {
  if (typeof value !== "string") return value;
  return value
    .replace(HEX64_SCAN, (m) => fpHex(m, 8, 6))
    .replace(HEX40_SCAN, (m) => fpHex(m, 4, 4))
    .replace(BASE58_SCAN, (m) => fpBase58(m))
    .replace(ISO_SECONDS, (m) => m.slice(0, 10));
}

/* Short, non-reversible-by-truncation fingerprint for a single identifier. */
export function fingerprint(value) {
  if (typeof value !== "string") return null;
  const v = value.trim();
  if (!v) return null;
  if (HEX64.test(v)) return fpHex(v, 8, 6);
  if (HEX40.test(v)) return fpHex(v, 4, 4);
  if (HEX_ANY.test(v)) return fpHex(v, 8, 6);
  if (BASE58_FULL.test(v)) return fpBase58(v);
  return scrubRedactedText(v);
}

function asString(value) {
  if (typeof value === "string") return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return null;
}

function pickString(...values) {
  for (const value of values) if (typeof value === "string" && value.trim()) return value;
  return null;
}

function pickScalar(...values) {
  for (const value of values) {
    const s = asString(value);
    if (s !== null && s.trim()) return s.trim();
  }
  return null;
}

/* Second-level timestamps are truncated to a UTC calendar date (YYYY-MM-DD). */
function utcDate(value) {
  if (typeof value === "number" && Number.isFinite(value)) value = String(Math.trunc(value));
  if (typeof value !== "string") return null;
  const v = value.trim();
  if (/^\d{9,13}$/.test(v)) {
    const raw = Number(v);
    const seconds = v.length >= 13 ? Math.floor(raw / 1000) : raw;
    const d = new Date(seconds * 1000);
    return Number.isNaN(d.getTime()) ? null : d.toISOString().slice(0, 10);
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return v;
  if (/^\d{4}-\d{2}-\d{2}T/.test(v)) {
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? v.slice(0, 10) : d.toISOString().slice(0, 10);
  }
  return null;
}

function quorumCount(result, evidence) {
  if (Array.isArray(evidence.providers)) return evidence.providers.length;
  if (Number.isFinite(result.quorumProvidersCount) && result.quorumProvidersCount >= 0) {
    return Math.trunc(result.quorumProvidersCount);
  }
  if (Array.isArray(result.observations)) return result.observations.length;
  return 0;
}

/* redactEvidence(result) -> biu-redacted-evidence/v1 object.
 * Accepts a raw verifySettlement result, a hosted /v1/x402/verify envelope
 * ({ok, schema, checkedAt, fundsMoved, ...result}), an already-redacted
 * object (idempotent), or a comparable dict from the Python SDK. Never
 * mutates its input. Throws TypeError for non-object input. */
export function redactEvidence(result) {
  if (result === null || typeof result !== "object" || Array.isArray(result)) {
    throw new TypeError("redactEvidence expects a verifier result object.");
  }
  const evidence = result.evidence && typeof result.evidence === "object" && !Array.isArray(result.evidence)
    ? result.evidence
    : {};

  const transaction = pickString(
    evidence.transaction, evidence.txHash, evidence.signature,
    result.transaction, result.txHash, result.signature, result.transactionFingerprint
  );
  const payer = pickString(
    evidence.from, evidence.payer, evidence.source,
    result.from, result.payer, result.payerFingerprint
  );
  const payee = pickString(
    evidence.to, evidence.payTo, evidence.recipient,
    result.to, result.payTo, result.payeeFingerprint
  );

  const verdict = typeof result.verdict === "string" ? scrubRedactedText(result.verdict.trim()) : null;
  const reason = typeof result.reason === "string" ? scrubRedactedText(result.reason.trim()) : null;
  /* Network is a public CAIP-2 chain id (e.g. the Solana mainnet id is a
   * well-known chain reference, not a counterparty key), so it is kept
   * verbatim when it looks like one; anything else is scrubbed. */
  const rawNetwork = typeof result.network === "string" ? result.network.trim() : "";
  const network = rawNetwork.length <= 64
    ? (/^[A-Za-z0-9:._-]+$/.test(rawNetwork) ? rawNetwork : scrubRedactedText(rawNetwork))
    : scrubRedactedText(rawNetwork.slice(0, 64));
  const boundBy = typeof result.boundBy === "string" ? scrubRedactedText(result.boundBy.trim()) : null;

  const amount = pickScalar(evidence.amount, result.amount);
  const blockNumber = pickScalar(evidence.blockNumber, result.blockNumber, evidence.slot, result.slot);
  const logIndex = pickScalar(evidence.logIndex, result.logIndex);
  const blockDate = utcDate(
    evidence.blockTimestamp ?? evidence.timestamp ?? result.blockTimestamp ?? result.blockDate
  );

  return {
    schema: REDACTED_SCHEMA,
    verdict,
    reason,
    network,
    boundBy,
    quorumProvidersCount: quorumCount(result, evidence),
    transactionFingerprint: fingerprint(transaction),
    payerFingerprint: fingerprint(payer),
    payeeFingerprint: fingerprint(payee),
    amount: amount === null ? null : scrubRedactedText(amount),
    blockNumber: blockNumber === null ? null : scrubRedactedText(blockNumber),
    logIndex: logIndex === null ? null : scrubRedactedText(logIndex),
    blockDate,
    readOnly: true,
    fundsMoved: false,
    privacyNotice: REDACTED_PRIVACY_NOTICE,
    omitted: [...REDACTED_OMITTED_FIELDS]
  };
}

/* formatRedactedSummary(result) -> copy-paste-ready plain-text / Markdown
 * proof block. Safe for Discord, Slack, email and support tickets: it never
 * contains a full hash, a full address, a base58 key or a second-level time. */
export function formatRedactedSummary(result) {
  const r = redactEvidence(result);
  const na = (v) => (v === null || v === undefined || v === "" ? "n/a" : String(v));
  const text = [
    "BIU x402 — redacted settlement proof",
    `schema: ${r.schema}`,
    `verdict: ${na(r.verdict)}`,
    `reason: ${na(r.reason)}`,
    `network: ${na(r.network)}`,
    `boundBy: ${na(r.boundBy)}`,
    `quorumProvidersCount: ${r.quorumProvidersCount}`,
    `transactionFingerprint: ${na(r.transactionFingerprint)}`,
    `payerFingerprint: ${na(r.payerFingerprint)}`,
    `payeeFingerprint: ${na(r.payeeFingerprint)}`,
    `amount: ${na(r.amount)}`,
    `blockNumber: ${na(r.blockNumber)}`,
    `logIndex: ${na(r.logIndex)}`,
    `blockDate: ${na(r.blockDate)}`,
    `readOnly: ${r.readOnly}`,
    `fundsMoved: ${r.fundsMoved}`,
    `privacy: ${r.privacyNotice}`
  ].join("\n");
  return scrubRedactedText(text);
}
