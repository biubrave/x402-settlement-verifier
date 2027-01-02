/* Shared type declarations for x402-settlement-verifier.
 * Zero runtime code; every declaration mirrors the behavior of the .mjs modules. */

/** The five verdicts `verifySettlement()` can return. `pending`, `unavailable` and
 * `contradictory` are normal observations, NOT proof of non-payment. */
export type SettlementVerdict = "settled" | "pending" | "rejected" | "unavailable" | "contradictory";

/** Which rule produced a `settled` verdict:
 * - `"authorization"`: `authorizationNonce` was supplied and the matching
 *   `AuthorizationUsed(authorizer, nonce)` event was found on chain.
 * - `"amount-only"`: no nonce was supplied; exact-amount matching alone produced the verdict. */
export type BoundBy = "authorization" | "amount-only";

/** Canonical CAIP-2 ids the bundled verifier can check (Base, Base Sepolia, Polygon PoS, Arbitrum One, OP Mainnet, Ethereum). */
export type VerifyNetwork =
  | "eip155:8453"
  | "eip155:84532"
  | "eip155:137"
  | "eip155:42161"
  | "eip155:10"
  | "eip155:1";

/** x402 v1 short names accepted by `networkKey()` and normalized to their CAIP-2 id. */
export type VerifyNetworkAlias =
  | "base"
  | "base-sepolia"
  | "polygon"
  | "polygon-pos"
  | "arbitrum"
  | "arbitrum-one"
  | "optimism"
  | "op-mainnet"
  | "ethereum"
  | "mainnet";

/** Any network value accepted in `expected.network`. */
export type VerifyNetworkInput = VerifyNetwork | VerifyNetworkAlias;

/** Canonical CAIP-2 ids known to the chain registry (`x402-chains.mjs`). */
export type CanonicalNetwork =
  | "eip155:8453"
  | "eip155:84532"
  | "eip155:1"
  | "eip155:42161"
  | "eip155:10"
  | "eip155:137"
  | "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";

/** x402 v1 short names / aliases understood by `canonicalNetwork()`. */
export type NetworkAlias =
  | "base"
  | "base-sepolia"
  | "ethereum"
  | "mainnet"
  | "arbitrum"
  | "arbitrum-one"
  | "optimism"
  | "op-mainnet"
  | "polygon"
  | "polygon-pos"
  | "solana"
  | "solana-mainnet";

/** Any network identifier (canonical id, alias, or unknown custom id). */
export type NetworkInput = CanonicalNetwork | NetworkAlias | (string & {});

/** Global `fetch` compatible function (Node >= 20, Workers, browsers, Deno, Bun). */
export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** Payment terms the seller asked for in its 402 response, as passed to `verifySettlement`.
 * `amount` is in USDC atomic units (6 decimals) as a decimal string: `"1000"` = $0.001. */
export interface ExpectedPaymentInput {
  /** `eip155:8453` / `eip155:84532` (or the legacy aliases `base` / `base-sepolia`). */
  network: VerifyNetworkInput | string;
  /** Recipient EVM address; case-insensitive. */
  payTo: string;
  /** USDC atomic units as a positive decimal integer string, e.g. `"1000"`. */
  amount: string;
  /** Optional payer EVM address; when supplied, only transfers from this payer match. */
  payer?: string | null;
  /** Optional unix-seconds lower bound for the block timestamp (inclusive). */
  notBefore?: number | null;
  /** Optional unix-seconds upper bound for the block timestamp (inclusive). */
  notAfter?: number | null;
  /** Optional EIP-3009 authorization nonce (0x-prefixed 32-byte hex). When supplied, the
   * transaction must contain the matching `AuthorizationUsed` event for the payer. */
  authorizationNonce?: string | null;
}

/** `ExpectedPaymentInput` after validation: addresses/network are normalized and `amount`
 * is a BigInt. Returned by `normalizeExpectation()`. */
export interface NormalizedExpectation {
  readonly network: VerifyNetwork;
  readonly payTo: string;
  readonly amount: bigint;
  readonly payer: string | null;
  readonly notBefore: bigint | null;
  readonly notAfter: bigint | null;
  readonly authorizationNonce: string | null;
}

/** Decoded `X-PAYMENT-RESPONSE` / `PAYMENT-RESPONSE` header. Returned by
 * `decodePaymentResponse()`. */
export interface DecodedPaymentResponse {
  readonly success: boolean;
  readonly transaction: string | null;
  readonly network: string | null;
  readonly payer: string | null;
  readonly errorReason: string | null;
}

/** Evidence attached to a `settled` verdict. All values are finalized-chain data.
 * `settled` proves a finalized Circle USDC transfer matched the supplied terms; it does
 * not prove invoice binding, order association or service delivery. */
export interface SettlementEvidence {
  /** Lower-case transaction hash. */
  readonly transaction: string;
  /** Decimal block height (string form of a bigint). */
  readonly blockNumber: string;
  /** Lower-case block hash. */
  readonly blockHash: string;
  /** Decimal unix block timestamp in seconds (string form of a bigint). */
  readonly blockTimestamp: string;
  /** Lower-case Circle USDC contract address. */
  readonly token: string;
  /** Lower-case transfer sender. */
  readonly from: string;
  /** Lower-case transfer recipient. */
  readonly to: string;
  /** USDC atomic units as a decimal integer string. */
  readonly amount: string;
  /** Log index: `"0x…"` hex, or `null` when the provider omitted it. */
  readonly logIndex: string | null;
  /** Lowest finalized block height observed by the quorum. */
  readonly finalizedHeight: string;
  /** The two (or more agreeing) provider URLs forming the quorum. */
  readonly providers: readonly string[];
}

/** One provider's observation captured when two nodes disagree on a verdict. */
export interface SettlementObservation {
  readonly provider: string;
  readonly verdict: SettlementVerdict;
}

/** Per-provider diagnostics written to the structured `x402_verify` log line only
 * (not present on the returned result). */
export interface ProviderDiagnostic {
  readonly host: string;
  readonly attempts: number;
  readonly outcome: "ok" | "failed" | "skipped" | "cancelled" | "timeout";
  readonly verdict: SettlementVerdict | null;
  readonly elapsedMs: number | null;
  readonly error: {
    readonly kind: string;
    readonly message: string;
    readonly status: number | null;
    readonly retryable: boolean;
  } | null;
}

/** Structured `x402_verify` log line written once per check via `options.log`. */
export interface VerifyLogEntry {
  readonly event: "x402_verify";
  readonly at: string;
  readonly transport: "library" | "http" | "mcp" | "agent-tool" | string;
  readonly network: VerifyNetwork;
  readonly transaction: string;
  readonly verdict: SettlementVerdict;
  readonly boundBy: BoundBy | null;
  readonly facilitatorClaimedSuccess: boolean | null;
  readonly facilitatorClaimContradicted: boolean;
  readonly elapsedMs: number;
  readonly attempts: number;
  readonly quorum: readonly string[];
  readonly providers: readonly ProviderDiagnostic[];
}

/** Fields shared by every `verifySettlement()` result. */
export interface SettlementResultBase {
  readonly network: VerifyNetwork;
  readonly transaction: string;
  readonly facilitatorClaimedSuccess: boolean | null;
  /** Always `true`: this check only reads chain data. */
  readonly readOnly: true;
  /** Always `false`: nothing is persisted. */
  readonly stored: false;
  readonly verdict: SettlementVerdict;
  readonly reason: string;
  /** `true` when the facilitator claimed success but the chain verdict is `rejected`. */
  readonly facilitatorClaimContradicted: boolean;
}

/** Result when the two-node quorum agreed on `settled`. */
export interface SettledResult extends SettlementResultBase {
  readonly verdict: "settled";
  readonly evidence: SettlementEvidence;
  readonly boundBy: BoundBy;
}

/** Result when independent nodes disagreed. Each observation lists a provider's verdict. */
export interface ContradictoryResult extends SettlementResultBase {
  readonly verdict: "contradictory";
  readonly observations: readonly SettlementObservation[];
}

/** Result for `pending`, `rejected` or `unavailable`: no evidence and no `boundBy`. */
export interface NonSettledResult extends SettlementResultBase {
  readonly verdict: "pending" | "rejected" | "unavailable";
}

/** Discriminated union returned by `verifySettlement()`. Narrow on `verdict` (or use
 * `"evidence" in result`) to reach `evidence` / `boundBy` / `observations`. */
export type SettlementResult = SettledResult | ContradictoryResult | NonSettledResult;

/** Options accepted by `verifySettlement()` (besides `expected`, `paymentResponse` and
 * `transaction`). Limit fields override the defaults only when finite and > 0. */
export interface VerifySettlementOptions {
  /** Custom fetch implementation (defaults to `globalThis.fetch`). */
  fetcher?: FetchLike;
  /** RPC provider URLs: at least two distinct hostnames, tried in order. */
  providers?: readonly string[];
  /** Free-form transport label written to the log line (default `"library"`). */
  transport?: string;
  /** Sink for the single structured JSON log line (default `console.log`). */
  log?: ((line: string) => void) | null;
  /** Per-RPC-call timeout in milliseconds (default 8000). */
  timeoutMs?: number;
  /** Whole-verification budget in milliseconds (default 15000). */
  budgetMs?: number;
  /** Provider attempts in flight at once (default 3). */
  concurrency?: number;
  /** Total provider attempts, including retries (default 8). */
  maxAttempts?: number;
  /** Bounded retries per provider (default 2). */
  maxAttemptsPerProvider?: number;
}

/** Input accepted by `verifySettlement()`. */
export interface VerifySettlementInput {
  expected: ExpectedPaymentInput;
  /** Raw base64 `X-PAYMENT-RESPONSE` / `PAYMENT-RESPONSE` header from the facilitator. */
  paymentResponse?: string | null;
  /** Settlement transaction hash (0x-prefixed 32-byte hex); may be omitted when the
   * payment response names it. */
  transaction?: string | null;
}

/** Flat request body accepted by the free HTTP API (`POST /v1/agent/verify-x402-settlement`)
 * and by `normalizeX402HttpInput()`. */
export interface X402HttpVerifyRequest {
  network: string;
  payTo: string;
  amount: string;
  payer?: string;
  notBefore?: number;
  notAfter?: number;
  authorizationNonce?: string;
  transaction?: string;
  paymentResponse?: string;
}

/** Normalized, validated form returned by `normalizeX402HttpInput()`. */
export interface NormalizedX402HttpInput {
  expected: {
    network: string;
    payTo: string;
    amount: string;
    payer: string | undefined;
    notBefore: number | undefined;
    notAfter: number | undefined;
    authorizationNonce: string | undefined;
  };
  paymentResponse: string | undefined;
  transaction: string | undefined;
}

/** JSON Schema object shape (used for MCP tool input schemas and agent-tool definitions).
 * `readonly` to match the frozen `Object.freeze()` exports; assignable to mutable objects
 * is NOT guaranteed, so these are plain interfaces with optional `readonly` on known keys. */
export interface JsonSchemaProperty {
  type?: "string" | "number" | "integer" | "array" | "object" | "boolean";
  description?: string;
  enum?: readonly (string | number)[];
  pattern?: string;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  maxItems?: number;
  items?: JsonSchemaProperty;
  properties?: Record<string, JsonSchemaProperty>;
  required?: readonly string[];
  additionalProperties?: boolean;
}

/** Top-level JSON Schema object for a tool input. */
export interface JsonSchemaObject extends JsonSchemaProperty {
  type: "object";
  properties: Record<string, JsonSchemaProperty>;
  required: readonly string[];
  additionalProperties: boolean;
}

/** Minimal structural type for the `z` namespace from zod, sufficient for
 * `jsonSchemaToZod()` and `toAgentKitActionProvider()`. */
export interface ZodLike {
  string(): ZodLikeType;
  number(): ZodLikeType;
  any(): ZodLikeType;
  enum(values: readonly (string | number)[]): ZodLikeType;
  array(item: ZodLikeType): ZodLikeType;
  object(shape: Record<string, ZodLikeType>): ZodLikeType;
}

/** A chainable zod schema node. Only the methods `jsonSchemaToZod` calls are named. */
export interface ZodLikeType {
  regex(pattern: RegExp): ZodLikeType;
  min(value: number): ZodLikeType;
  max(value: number): ZodLikeType;
  gt(value: number): ZodLikeType;
  int(): ZodLikeType;
  describe(text: string): ZodLikeType;
  optional(): ZodLikeType;
  strict(): ZodLikeType;
}

/** Result of `verifyViaFreeApi()`: the HTTP observation envelope around the verifier result. */
export interface FreeApiObservation {
  readonly checkedAt: string;
  readonly endpoint: string;
  readonly httpStatus: number | null;
  readonly cfRay: string | null;
  readonly retryAfter: string | null;
  /** Present only for a recognized BIU HTTP 429, otherwise null. */
  readonly scope?: "client" | "edge" | null;
  readonly status: "checked" | "http-error" | "invalid-response" | "request-error";
  readonly result: FreeApiEnvelope | null;
  readonly error?: string;
}

/** Verifier envelope returned by the hosted `/v1/x402/verify` endpoint (or `verifyX402Http`).
 * Intersection over the discriminated `SettlementResult` union: it is exactly the
 * `verifySettlement()` result plus the hosted envelope fields. */
export type FreeApiEnvelope = SettlementResult & {
  readonly ok: true;
  readonly schema: "biu-x402-settlement/v1";
  readonly checkedAt: string;
  readonly fundsMoved: false;
  readonly service?: string;
  readonly apiVersion?: string;
};
