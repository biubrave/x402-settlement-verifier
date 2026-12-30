/* Type declarations for `x402-settlement-verifier/guard` (`src/x402-guard.mjs`).
 * Buyer-side guard: inspects an x402 402 challenge before a wallet signs, and wraps
 * fetch so unsafe challenges never reach the signing path. */

import type { CanonicalNetwork } from "./common.js";

/** Re-exported from `src/x402-chains.mjs` for backwards compatibility. */
export type { CanonicalNetwork } from "./common.js";

/** Official Circle native USDC contract/mint per network (CAIP-2 + v1 aliases).
 * Re-exported from `src/x402-chains.mjs`. */
export declare const CIRCLE_USDC_BY_NETWORK: Readonly<Record<string, string>>;

/** Error codes `X402GuardError.code` can carry (not exhaustive: code falls back to `"BLOCKED"`). */
export type GuardErrorCode =
  | "BLOCKED"
  | "INVALID_ARGUMENT"
  | "CHALLENGE_TOO_LARGE"
  | "MALFORMED_CHALLENGE"
  | "MISSING_SPEND_CAP"
  | "INVALID_SPEND_CAP"
  | "UNSUPPORTED_X402_VERSION"
  | "EMPTY_ACCEPTS"
  | "UNSUPPORTED_ASSET"
  | "MAX_AMOUNT_EXCEEDED"
  | "BLOCKED_PAY_TO"
  | "PAY_TO_NOT_ALLOWED"
  | "INVALID_PAY_TO"
  | "UNSUPPORTED_NETWORK"
  | "UNSUPPORTED_SCHEME"
  | "INVALID_AMOUNT"
  | "TIMEOUT_EXCEEDED"
  | "INVALID_TIMEOUT"
  | "PREPAY_AUDIT_BLOCKED"
  | "PREPAY_AUDIT_UNAVAILABLE"
  | "UNSAFE_URL";

/** Finding codes a challenge inspection can report. Ordered by reporting priority. */
export type GuardFindingCode = GuardErrorCode;

/** A single safety finding (block or pass observation) on a challenge or accept. */
export interface GuardFinding {
  readonly code: GuardFindingCode | string;
  readonly message: string;
  readonly acceptIndex?: number;
}

/** Spend cap as supplied to a guard policy: USDC atomic units or a USD amount. */
export type SpendCapInput =
  | { readonly maxAmountAtomic?: bigint | number | string }
  | { readonly maxAmountUsd?: number | string };

/** Optional network/payTo allow and block lists. */
export interface GuardNetworkPolicy {
  /** Networks allowed to settle. Omit for the Base-mainnet default; `[]` denies all. */
  allowedNetworks?: readonly (CanonicalNetwork | string)[];
  /** EVM / Solana payTo addresses to block. */
  blockedPayTo?: readonly string[];
  /** EVM / Solana payTo addresses permitted (denies all when non-empty and no match). */
  allowedPayTo?: readonly string[];
  /** Maximum `maxTimeoutSeconds` accepted (default 600). */
  maxTimeoutSeconds?: number;
  /** Permit `http://` requests to loopback hosts (localhost, 127.0.0.0/8, ::1). */
  allowHttpLocalhost?: boolean;
  /** Optional pre-pay audit endpoint (must be `https:` when set). */
  prepayAuditUrl?: string;
  /** Prepay audit timeout in milliseconds (default 5000). */
  prepayAuditTimeoutMs?: number;
  /** Fail closed when the prepay audit blocks or fails (default true). */
  prepayAuditFailClosed?: boolean;
  /** Observability hook called before an unsafe challenge is blocked. */
  onBlocked?: (inspection: GuardInspectionResult, context: { url: string | null }) => Promise<void>;
  /** Observability hook called after an approved challenge is passed through. */
  onApprovedChallenge?: (inspection: GuardInspectionResult, context: { url: string; response: Response }) => Promise<void>;
}

/** Guard policy = mandatory spend cap plus optional network/payTo restrictions. */
export type GuardPolicy = SpendCapInput & GuardNetworkPolicy;

/** A normalized, passed accept entry selected by the guard. */
export interface GuardSelectedAccept {
  /** x402 version: explicit from the challenge, or derived from `maxAmountRequired`. */
  readonly x402Version: 1 | 2;
  readonly scheme: "exact";
  readonly network: CanonicalNetwork | null;
  /** Circle USDC contract/mint for the network, normalized. */
  readonly asset: string | null;
  /** Normalized payTo (EVM lower-cased, Solana base58 preserved). */
  readonly payTo: string;
  /** Original `payTo` as it appeared in the accept. */
  readonly payToOriginal: string;
  /** USDC atomic units as a decimal integer string. */
  readonly amount: string;
  readonly maxTimeoutSeconds: number;
  readonly resource: string | null;
  readonly description: string | null;
}

/** Result of `inspectX402Challenge()`. Discriminated by `verdict`. */
export type GuardInspectionResult =
  | {
      readonly ok: true;
      readonly safe: true;
      readonly verdict: "allow";
      readonly reason: string;
      readonly findings: readonly GuardFinding[];
      readonly selectedAccept: GuardSelectedAccept;
      readonly riskLevel: "low";
      readonly x402Version: 1 | 2 | null;
      readonly acceptedCount?: number;
    }
  | {
      readonly ok: false;
      readonly safe: false;
      readonly verdict: "block";
      readonly reason: GuardFindingCode | string;
      readonly findings: readonly GuardFinding[];
      readonly selectedAccept: null;
      readonly riskLevel: "high" | "medium";
      readonly x402Version?: 1 | 2 | null;
      readonly acceptedCount?: number;
    };

/** Error thrown when a guard blocks a challenge or an uncapped guard is created. */
export declare class X402GuardError extends Error {
  readonly name: "X402GuardError";
  readonly code: GuardFindingCode | string;
  readonly details: Record<string, unknown>;
  /** Always `"block"` for this error. */
  readonly verdict: "block";
  constructor(code: string, message?: string, details?: Record<string, unknown>);
}

/** Inspect an x402 challenge (v2 `PAYMENT-REQUIRED` header or v1/v2 JSON body) against a
 * caller policy. Read-only and deterministic; never throws on attacker-controlled input.
 * The spend cap is mandatory: no cap means the challenge is blocked. */
export declare function inspectX402Challenge(
  challengeOrResponse:
    | Response
    | string
    | {
        accepts?: readonly unknown[];
        headers?: Record<string, string>;
        paymentRequired?: string;
        body?: string | Record<string, unknown>;
        [key: string]: unknown;
      }
    | null
    | undefined,
  policy?: GuardPolicy,
): Promise<GuardInspectionResult>;

/** A fetch-like function the wrapped guard delegates to. */
export type GuardFetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** Wrapper returned by `guardX402Fetch()`: same signature as the wrapped fetch, but
 * throws `X402GuardError` before sending when the URL is unsafe, and before allowing a
 * 402 challenge to be signed when the challenge is unsafe. */
export type GuardedFetch = (
  input: string | URL,
  init?: RequestInit,
) => Promise<Response>;

/** Wrap a fetch (or an @x402/fetch payment client) so an unsafe challenge can never
 * reach the signing path. Fails closed at construction without a spend cap. */
export declare function guardX402Fetch(fetchFn: GuardFetch, policy: GuardPolicy): GuardedFetch;
