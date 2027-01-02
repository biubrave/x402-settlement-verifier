/* Type declarations for the `x402-settlement-verifier` root export
 * (`src/x402-settlement.mjs`). Read-only two-node settlement verification. */

import type {
  DecodedPaymentResponse,
  ExpectedPaymentInput,
  NormalizedExpectation,
  SettlementResult,
  VerifyNetwork,
  VerifySettlementInput,
  VerifySettlementOptions,
} from "./common.js";

/** Topic0 of Circle USDC (FiatTokenV2) `Transfer(address,address,uint256)`. */
export declare const TRANSFER_TOPIC: string;

/** Topic0 of Circle USDC (FiatTokenV2) `AuthorizationUsed(address,bytes32)`. */
export declare const AUTHORIZATION_USED_TOPIC: string;

/** `User-Agent` header sent on every RPC request. */
export declare const USER_AGENT: "BIU.BRAVE-x402-verifier/1.0";

/** One entry of the RPC provider pool registry. */
export interface NetworkProviderPool {
  readonly name: string;
  readonly chainId: bigint;
  readonly usdc: string;
  readonly providers: readonly string[];
}

/** Registry of verified networks and their keyless RPC provider pools. */
export interface NetworkRegistry {
  readonly "eip155:8453": NetworkProviderPool & { readonly name: "Base"; readonly chainId: 8453n };
  readonly "eip155:84532": NetworkProviderPool & { readonly name: "Base Sepolia"; readonly chainId: 84532n };
  readonly "eip155:137": NetworkProviderPool & { readonly name: "Polygon PoS"; readonly chainId: 137n };
  readonly "eip155:42161": NetworkProviderPool & { readonly name: "Arbitrum One"; readonly chainId: 42161n };
  readonly "eip155:10": NetworkProviderPool & { readonly name: "OP Mainnet"; readonly chainId: 10n };
  readonly "eip155:1": NetworkProviderPool & { readonly name: "Ethereum"; readonly chainId: 1n };
}

/** Registry of verified networks and their keyless RPC provider pools. */
export declare const NETWORKS: Readonly<NetworkRegistry>;

/** Normalize a network id (CAIP-2 or x402 v1 short name) to its canonical CAIP-2 id.
 * Throws `Error` for any unsupported value. */
export declare function networkKey(value: string): VerifyNetwork;

/** Decode a base64 `X-PAYMENT-RESPONSE` / `PAYMENT-RESPONSE` header into its fields.
 * Throws `Error` for invalid input. */
export declare function decodePaymentResponse(header: string): DecodedPaymentResponse;

/** Validate and normalize payment terms for a settlement check.
 * Throws `Error` on missing/invalid fields. */
export declare function normalizeExpectation(expected: ExpectedPaymentInput): NormalizedExpectation;

/** Validate an RPC provider pool: at least two entries, valid URLs, distinct hostnames,
 * no embedded credentials. Returns the trimmed URLs in input order. Throws `Error`. */
export declare function normalizeProviderPool(providers: readonly unknown[]): string[];

/** Read-only verification of an x402 settlement: checks that a finalized Circle USDC
 * transfer on Base / Base Sepolia matches `expected`, agreed by two distinct-hostname
 * RPC providers. Never throws for chain state; throws only for invalid input.
 *
 * - `settled` also carries `evidence` and `boundBy` (`"authorization"` when
 *   `authorizationNonce` was supplied and matched, `"amount-only"` otherwise).
 * - `contradictory` carries `observations` with each completed provider's verdict.
 * - `pending` / `rejected` / `unavailable` carry neither. */
export declare function verifySettlement(
  input: VerifySettlementInput,
  options?: VerifySettlementOptions,
): Promise<SettlementResult>;
