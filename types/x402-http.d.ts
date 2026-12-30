/* Type declarations for `x402-settlement-verifier/http` (`src/x402-http.mjs`).
 * Free, read-only HTTP adapter over verifySettlement(). */

import type {
  FetchLike,
  FreeApiEnvelope,
  NormalizedX402HttpInput,
  VerifySettlementOptions,
} from "./common.js";

/** Path of the free read-only HTTP endpoint. */
export declare const X402_HTTP_PATH: "/v1/agent/verify-x402-settlement";

/** Envelope schema identifier included in every response. */
export declare const X402_HTTP_SCHEMA: "biu-x402-settlement/v1";

/** Validation error thrown by `normalizeX402HttpInput()` for malformed request bodies. */
export declare class X402HttpInputError extends Error {
  readonly name: "X402HttpInputError";
  readonly code: string;
  readonly details: Record<string, unknown>;
  constructor(code: string, message: string, details?: Record<string, unknown>);
}

/** Validate a flat HTTP request body: rejects unknown fields, non-string core fields,
 * invalid time fields, and a missing transaction/paymentResponse. */
export declare function normalizeX402HttpInput(input: unknown): NormalizedX402HttpInput;

/** Run the verifier on a flat HTTP request body and return the hosted envelope
 * (`ok`, `schema`, `service`, `apiVersion`, `checkedAt`, `fundsMoved`, plus the
 * `verifySettlement()` result fields). */
export declare function verifyX402Http(
  input: unknown,
  fetcher?: FetchLike,
  options?: Omit<VerifySettlementOptions, "fetcher" | "transport">,
): Promise<FreeApiEnvelope>;
