/* Type declarations for `x402-settlement-verifier/paystage` (`examples/paystage-receipt-evidence.mjs`).
 * Optional read-only companion for PayStage receipts; never adds fields to receipt.v1. */

import type { BoundBy, FreeApiObservation } from "./common.js";

/** Unsigned chain reference for the transfer being checked. */
export interface PayStageReference {
  /** Transaction hash (0x-prefixed 32-byte hex). */
  txHash?: string | null;
  /** Optional network; when supplied must equal `expected.network`. */
  network?: string | null;
  /** Optional block number (decimal string or safe integer hex/decimal). */
  block?: string | number | null;
}

/** Independently supplied payment terms. `asset` must be the chain's native Circle USDC
 * contract address; no wallet, order or receipt is transmitted. */
export interface PayStageExpectedTerms {
  network: string;
  asset: string;
  payTo: string;
  amount: string;
  payer?: string;
  authorizationNonce?: string;
  notBefore?: number;
  notAfter?: number;
}

/** Input to `checkPayStageEvidence()`. */
export interface PayStageEvidenceInput {
  reference?: PayStageReference;
  expected?: PayStageExpectedTerms;
}

/** Trusted read-only verifier injected into `checkPayStageEvidence()`. Defaults to
 * `verifyViaFreeApi`. Only this wrapper's trusted checker should be passed. */
export type PayStageVerifier = (request: Record<string, unknown>) => Promise<FreeApiObservation>;

/** Options for `checkPayStageEvidence()`. */
export interface PayStageEvidenceOptions {
  verify?: PayStageVerifier;
  now?: () => Date;
}

/** Status of a PayStage evidence check. Only `settled` and `rejected` are terminal
 * observations; `pending` leaves payment status unknown. */
export type PayStageEvidenceStatus = "pending" | "rejected" | "settled";

/** Scope description: what the check proves and explicitly does not prove. */
export interface PayStageEvidenceScope {
  readonly proves: readonly string[];
  readonly doesNotProve: readonly string[];
}

/** Result of `checkPayStageEvidence()` (`paystage.receipt-evidence.v1`). */
export interface PayStageEvidenceResult {
  readonly schema: "paystage.receipt-evidence.v1";
  readonly v: 1;
  readonly checkedAt: string;
  readonly status: PayStageEvidenceStatus;
  readonly reason: string;
  readonly network: string | null;
  readonly txHash: string | null;
  readonly logIndex: number | null;
  readonly blockNumber: number | null;
  readonly boundBy: BoundBy | null;
  readonly evidenceKey: string | null;
  readonly orderBinding: "unbound";
  readonly scope: PayStageEvidenceScope;
}

/** Check a referenced finalized USDC transfer against independently supplied terms.
 * Returns a `pending` result (payment status unknown) on missing/invalid input or an
 * unusable verifier response; never throws for those cases. */
export declare function checkPayStageEvidence(
  input?: PayStageEvidenceInput,
  options?: PayStageEvidenceOptions,
): Promise<PayStageEvidenceResult>;
