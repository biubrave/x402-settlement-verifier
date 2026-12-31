/* Type declarations for `x402-settlement-verifier/replay` (`examples/free-api-replay.mjs`).
 * Illustrative replay against the free read-only HTTP API; not a payment executor. */

import type { FetchLike, FreeApiObservation, X402HttpVerifyRequest } from "./common.js";

/** Free read-only verify endpoint used by the replay example. */
export declare const FREE_ENDPOINT: "https://api.usebiu.com/v1/x402/verify";

/** Public historical Base Sepolia conformance fixture (bound-by-authorization case).
 * NOT a new payment or a customer order. */
export declare const SEPOLIA_SAMPLE: Readonly<{
  network: "eip155:84532";
  transaction: string;
  payTo: string;
  amount: string;
  payer: string;
  authorizationNonce: string;
}>;

/** Options for `verifyViaFreeApi()`. */
export interface VerifyViaFreeApiOptions {
  /** Custom fetch implementation (default `globalThis.fetch`). */
  fetcher?: FetchLike;
  /** Request timeout in milliseconds (default 20000). */
  timeoutMs?: number;
  /** Allow one delayed retry for an explicit BIU 429 within timeoutMs (default false). */
  retryRateLimit?: boolean;
}

/** Make a read-only HTTP call to the free verify endpoint. HTTP 200 means the check
 * ran, not that the payment settled. Never throws for transport errors. */
export declare function verifyViaFreeApi(
  request: X402HttpVerifyRequest,
  options?: VerifyViaFreeApiOptions,
): Promise<FreeApiObservation>;

/** Options for `runReplay()`. */
export interface RunReplayOptions {
  /** Custom fetch implementation (default `globalThis.fetch`). */
  fetcher?: FetchLike;
  /** Sink for one JSON line per case (default `console.log`). */
  write?: (line: string) => void;
}

/** Run the exact-amount / amount-plus-one replay cases against the free endpoint.
 * Returns `true` only for the recorded finalized transfer and its specific +1 amount rejection. */
export declare function runReplay(options?: RunReplayOptions): Promise<boolean>;
