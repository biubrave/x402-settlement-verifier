/* Type declarations for `x402-settlement-verifier/middleware` (`src/x402-middleware.mjs`).
 * Seller-side replay/idempotency guard and framework middleware. */

import type {
  BoundBy,
  FetchLike,
  SettlementEvidence,
  SettlementVerdict,
  VerifySettlementInput,
  VerifySettlementOptions,
} from "./common.js";

/** Hosted read-only verify endpoint used when `mode: "hosted"`. */
export declare const HOSTED_VERIFY_URL: "https://api.usebiu.com/v1/x402/verify";

/* ---------- replay store ---------- */

/** Options for `createMemoryReplayStore()`. */
export interface MemoryReplayStoreOptions {
  /** Maximum retained keys before oldest entries are evicted (default 10000). */
  maxEntries?: number;
  /** Time-to-live in milliseconds for each claimed key (default 86400000). */
  ttlMs?: number;
  /** Clock returning epoch milliseconds (default `Date.now`). */
  clock?: () => number;
}

/** Result of `claim()`: `{ claimed: true }` the first time a key is seen, or
 * `{ claimed: false, existing }` on any later (or concurrent) same-key claim. */
export type ReplayClaimResult =
  | { readonly claimed: true }
  | { readonly claimed: false; readonly existing: Record<string, unknown> };

/** Bounded, TTL'd in-memory store of claimed replay keys. */
export interface MemoryReplayStore {
  claim(key: string, metadata?: Record<string, unknown>): ReplayClaimResult;
  release(key: string): void;
  has(key: string): boolean;
  prune(nowTs?: number): void;
  size(): number;
}

/** Create a bounded, TTL'd in-memory replay store. */
export declare function createMemoryReplayStore(options?: MemoryReplayStoreOptions): MemoryReplayStore;

/* ---------- proof extraction ---------- */

/** Fields decoded from a base64 `PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE` header.
 * `transaction`, `network` and `payer` are `null` when absent or not strings. */
export interface PaymentResponseProof {
  readonly paymentResponse: string;
  readonly transaction: string | null;
  readonly network: string | null;
  readonly payer: string | null;
}

/** Decode a base64 payment response header into a proof, or `null` when absent or
 * not valid JSON. */
export declare function decodePaymentResponseProof(raw: string | null | undefined): PaymentResponseProof | null;

/** Default proof extractor for a Web Request or Express-style request: reads the
 * `PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE` header. Returns a proof object or `null`. */
export declare function getProofFromRequest(
  req: { headers?: unknown } | null | undefined,
): PaymentResponseProof | null;

/* ---------- verifier adapters ---------- */

/** Verifier verdict shape the seller guard normalizes defensively: `verdict` is required,
 * everything else is optional (hosted failures return `{ verdict: "unavailable", reason }`). */
export interface VerifierVerdictResult {
  verdict: SettlementVerdict;
  boundBy?: BoundBy | null;
  evidence?: unknown;
  reason?: string | null;
  authorizationNonce?: string | null;
}

/** Verifier function shape the seller guard accepts (`verify(input)`). Local uses the
 * bundled two-node check; hosted POSTs the hosted endpoint. */
export type X402GuardVerifier = (input: VerifySettlementInput) => Promise<VerifierVerdictResult>;

/** Create a local verifier backed by the bundled two-node verifier. */
export declare function createLocalX402Verifier(options?: VerifySettlementOptions): X402GuardVerifier;

/** Options for `createHostedX402Verifier()`. */
export interface HostedX402VerifierOptions {
  /** Endpoint URL (default `HOSTED_VERIFY_URL`). */
  url?: string;
  /** Custom fetch implementation (default `globalThis.fetch`). */
  fetcher?: FetchLike;
  /** Request timeout in milliseconds (default 20000). */
  timeoutMs?: number;
}

/** Create a verifier backed by the hosted read-only endpoint. Non-200 / invalid JSON /
 * schema mismatch is always `{ verdict: "unavailable", reason }`, never `rejected`.
 * A `settled` response is accepted only when it binds to the exact requested terms:
 * matching `boundBy`, `evidence.transaction` equal to the requested (or decoded
 * `paymentResponse`) transaction, matching top-level `transaction`/`network` when
 * present, `evidence.to` = `payTo`, `evidence.amount` = `amount`, `evidence.from` =
 * `payer` when requested (and mandatory for authorization-bound settlements), and a
 * top-level `authorizationNonce` when present must match the requested nonce. Any
 * mismatch or malformed field is returned as `{ verdict: "unavailable" }`. */
export declare function createHostedX402Verifier(options?: HostedX402VerifierOptions): X402GuardVerifier;

/* ---------- canonical replay key ---------- */

/** Inputs to `buildReplayKey()`. Only `network`, `transaction` and `logIndex`
 * affect the key; the binding fields are accepted for call compatibility and
 * ignored. */
export interface ReplayKeyInput {
  network?: string | null;
  /** Accepted for compatibility; never changes the key (the chain event is the
   * single replay identity, whatever binding produced the verdict). */
  boundBy?: BoundBy | string | null;
  /** Accepted for compatibility; never changes the key. */
  authorizationNonce?: string | null;
  /** Accepted for compatibility; never changes the key. */
  payer?: string | null;
  transaction?: string | null;
  /** Nonnegative safe integer or decimal/0x text (up to 80 characters). */
  logIndex?: string | number | null;
}

/** Normalize a stored `tx:<network>:<transaction>:<hex|decimal>` key to the canonical
 * event key `tx:<network>:<transaction>:<decimal logIndex>` for a reviewed migration:
 * known network aliases (trimmed, lower-cased) collapse to their CAIP-2 id, EVM
 * 32-byte hex transaction hashes are lower-cased, and hex indices become canonical
 * decimal. Unknown/custom networks keep their spelling and case, non-EVM transaction
 * ids keep their case. Legacy `authorization:` keys carry no chain-event identity and
 * return `null` for manual review, as do unknown prefixes and non-canonical
 * encodings — audit custom key schemes explicitly before migrating. */
export declare function normalizeStoredReplayKey(key: string): string | null;

/** Build the canonical replay key for a verified settled transfer event
 * (`tx:<network>:<transaction>:<decimal logIndex>`, the single replay identity
 * across binding modes), or `null` when `network`, `transaction` or a valid
 * `logIndex` is missing. */
export declare function buildReplayKey(input: ReplayKeyInput): string | null;

/* ---------- core seller guard ---------- */

/** Options for `createX402SellerGuard()`. */
export interface SellerGuardOptions {
  network: string;
  payTo: string;
  amount: string;
  payer?: string;
  /** Merchant-configured EIP-3009 nonce (0x-prefixed 32-byte hex). Validated up front
   * and always used: a caller-supplied `proof.authorizationNonce` that differs from
   * it (case-insensitively) is rejected with HTTP 402 `rejected` before verification
   * or any replay claim. Same nonce in different hex case is accepted. */
  authorizationNonce?: string;
  /** Which verifier to use: `"local"` (default) or `"hosted"`. */
  mode?: "local" | "hosted";
  /** Override verifier function (tests inject a stub). */
  verify?: X402GuardVerifier;
  /** Replay store to claim keys in (defaults to a new in-memory store). */
  replayStore?: MemoryReplayStore;
  /** Custom fetch implementation for the local verifier. */
  fetcher?: FetchLike;
  /** Endpoint URL for hosted mode. */
  hostedUrl?: string;
  /** Hosted mode timeout in milliseconds. */
  timeoutMs?: number;
  /** Custom log sink for the local verifier. */
  log?: ((line: string) => void) | null;
}

/** Proof input accepted by the seller guard callable. */
export interface SellerGuardProof {
  paymentResponse?: string | null;
  transaction?: string | null;
  authorizationNonce?: string | null;
  payer?: string | null;
}

/** Verdict reported by the seller guard outcome. */
export type SellerGuardVerdict = SettlementVerdict | "replayed";

/** Outcome returned by the seller guard callable.
 * - settled + first claim -> `ok: true`, `httpStatus: 200`
 * - settled + already seen -> `ok: false`, `httpStatus: 409`, `verdict: "replayed"`
 * - rejected -> `ok: false`, `httpStatus: 402`, `verdict: "rejected"`
 * - pending / unavailable / contradictory -> `ok: false`, `httpStatus: 503`
 * Non-settled verdicts never consume a replay key. */
export interface SellerGuardOutcome {
  ok: boolean;
  httpStatus: 200 | 402 | 409 | 503;
  verdict: SellerGuardVerdict;
  evidence: SettlementEvidence | Record<string, unknown> | null;
  key?: string;
  boundBy?: BoundBy | "tx";
  reason?: string | null;
}

/** Guard callable with handle methods for releasing, introspecting and sharing claims. */
export interface X402SellerGuard {
  (proof?: SellerGuardProof | null): Promise<SellerGuardOutcome>;
  release(key: string): void;
  has(key: string): boolean;
  settled(key: string): boolean;
  store: MemoryReplayStore;
}

/** Create the seller-side settlement guard. Never throws for chain or replay state. */
export declare function createX402SellerGuard(options?: SellerGuardOptions): X402SellerGuard;

/* ---------- Express / Connect middleware ---------- */

/** Express-like response slice used by the middleware. */
export interface ExpressLikeResponse {
  status(code: number): { json(body: unknown): unknown };
}

/** Express/Connect-compatible request extended with `x402Evidence` on success. */
export interface ExpressX402Request {
  headers?: unknown;
  x402Evidence?: {
    verdict: SettlementVerdict;
    evidence: unknown;
    key: unknown;
    boundBy: unknown;
  };
  [key: string]: unknown;
}

/** Express/Connect middleware handler. */
export type ExpressX402Handler = (
  req: ExpressX402Request,
  res: ExpressLikeResponse,
  next: () => unknown,
) => Promise<void>;

/** Options for `createExpressX402Guard()`: seller guard options plus a custom proof
 * extractor (defaults to `getProofFromRequest`). */
export interface ExpressX402GuardOptions extends SellerGuardOptions {
  getProof?: (req: unknown) => PaymentResponseProof | null;
}

/** Create standard `(req, res, next)` middleware. On settled it attaches
 * `req.x402Evidence` and calls `next()`; otherwise it writes a JSON body with the right
 * status (402 rejected, 409 replayed, 503 pending/unavailable/contradictory). */
export declare function createExpressX402Guard(options?: ExpressX402GuardOptions): ExpressX402Handler;

/* ---------- Web Fetch wrapper ---------- */

/** Second argument passed to the wrapped handler when a payment settles. */
export interface FetchX402GuardContext {
  verdict: SettlementVerdict;
  evidence: unknown;
  key: unknown;
  boundBy: unknown;
}

/** Handler invoked only after the settlement verified and the replay key claimed. */
export type FetchX402Handler = (request: unknown, context: FetchX402GuardContext) => Promise<Response> | Response;

/** Options for `createFetchX402Guard()`: seller guard options plus a custom proof
 * extractor (defaults to `getProofFromRequest`). */
export interface FetchX402GuardOptions extends SellerGuardOptions {
  getProof?: (req: unknown) => PaymentResponseProof | null;
}

/** Create a standard Web Fetch wrapper `(request, handler)`. Never invokes `handler`
 * unless the settlement verified and the replay key claimed; returns JSON Responses for
 * 402/409/503 outcomes. Works in Hono, Workers, Next.js App Router, Deno, Bun. */
export declare function createFetchX402Guard(
  options?: FetchX402GuardOptions,
): (request: unknown, handler?: FetchX402Handler) => Promise<Response>;
