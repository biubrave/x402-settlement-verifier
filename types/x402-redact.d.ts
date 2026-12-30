/* Type declarations for `x402-settlement-verifier/redact` (`src/x402-redact.mjs`).
 * Share-safe redacted receipt formatting. Pure, no network/keys/storage. */

/** Schema identifier of the redacted object. */
export declare const REDACTED_SCHEMA: "biu-redacted-evidence/v1";

/** Privacy notice embedded in every redacted object and summary. */
export declare const REDACTED_PRIVACY_NOTICE: string;

/** Human-readable list of fields removed from a redacted object. */
export declare const REDACTED_OMITTED_FIELDS: readonly string[];

/** Share-safe redacted evidence object (`biu-redacted-evidence/v1`). Full hashes,
 * addresses, base58 keys and second-level timestamps are removed or truncated to
 * short `prefix…suffix` fingerprints. */
export interface RedactedEvidence {
  readonly schema: "biu-redacted-evidence/v1";
  readonly verdict: string | null;
  readonly reason: string | null;
  readonly network: string | null;
  readonly boundBy: string | null;
  readonly quorumProvidersCount: number;
  readonly transactionFingerprint: string | null;
  readonly payerFingerprint: string | null;
  readonly payeeFingerprint: string | null;
  readonly amount: string | null;
  readonly blockDate: string | null;
  readonly readOnly: true;
  readonly fundsMoved: false;
  readonly privacyNotice: string;
  readonly omitted: string[];
}

/** Replace any full hash, address, base58 pubkey/signature or ISO timestamp embedded in
 * free text with its short fingerprint / UTC date. Non-strings are returned unchanged. */
export declare function scrubRedactedText<T>(value: T): T;

/** Short, non-reversible-by-truncation fingerprint for a single identifier, or `null`
 * for non-strings / empty input. */
export declare function fingerprint(value: unknown): string | null;

/** Turn a full verifier result (verifySettlement result, hosted `/v1/x402/verify`
 * envelope, Python SDK dict, or an already-redacted object) into a
 * `biu-redacted-evidence/v1` object. Never mutates its input; throws `TypeError` for
 * non-object input. */
export declare function redactEvidence(result: Record<string, unknown>): RedactedEvidence;

/** Render `redactEvidence(result)` as a copy-paste-ready plain-text proof block. */
export declare function formatRedactedSummary(result: Record<string, unknown>): string;
