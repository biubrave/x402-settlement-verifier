/* Free, read-only HTTP adapter for verifySettlement(). No keys, funds or storage. */
import { verifySettlement } from "./x402-settlement.mjs";

export const X402_HTTP_PATH = "/v1/agent/verify-x402-settlement";
export const X402_HTTP_SCHEMA = "biu-x402-settlement/v1";

const ALLOWED_FIELDS = new Set([
  "network", "payTo", "amount", "payer", "notBefore", "notAfter",
  "authorizationNonce", "transaction", "paymentResponse"
]);
const REQUIRED_STRINGS = ["network", "payTo", "amount"];
const OPTIONAL_STRINGS = ["payer", "authorizationNonce", "transaction", "paymentResponse"];
const TIME_FIELDS = ["notBefore", "notAfter"];

export class X402HttpInputError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = "X402HttpInputError";
    this.code = code;
    this.details = details;
  }
}

export function normalizeX402HttpInput(input) {
  if (!input || Array.isArray(input) || typeof input !== "object") {
    throw new X402HttpInputError("BAD_REQUEST", "x402 settlement input must be a JSON object.");
  }
  const unknown = Object.keys(input).filter(key => !ALLOWED_FIELDS.has(key));
  if (unknown.length) {
    const fields = unknown.slice(0, 8);
    throw new X402HttpInputError("UNSUPPORTED_FIELDS",
      "Unsupported fields: " + fields.join(", "), { fields });
  }
  if (REQUIRED_STRINGS.some(field => typeof input[field] !== "string") ||
      OPTIONAL_STRINGS.some(field => input[field] !== undefined && typeof input[field] !== "string")) {
    throw new X402HttpInputError("INVALID_FIELD_TYPES",
      "network, payTo and amount must be strings; payer, authorizationNonce, transaction and paymentResponse must be strings when supplied.");
  }
  if (TIME_FIELDS.some(field => input[field] !== undefined &&
      (!Number.isSafeInteger(input[field]) || input[field] < 0))) {
    throw new X402HttpInputError("INVALID_FIELD_TYPES",
      "notBefore and notAfter must be non-negative safe integers.");
  }
  if (!input.transaction && !input.paymentResponse) {
    throw new X402HttpInputError("BAD_REQUEST", "Provide a transaction hash or paymentResponse.");
  }
  return {
    expected: {
      network: input.network,
      payTo: input.payTo,
      amount: input.amount,
      payer: input.payer,
      notBefore: input.notBefore,
      notAfter: input.notAfter,
      authorizationNonce: input.authorizationNonce
    },
    paymentResponse: input.paymentResponse,
    transaction: input.transaction
  };
}

export async function verifyX402Http(input, fetcher = (...args) => globalThis.fetch(...args), options = {}) {
  const result = await verifySettlement(normalizeX402HttpInput(input), { transport: "http", ...options, fetcher });
  return {
    ok: true,
    schema: X402_HTTP_SCHEMA,
    service: "biu-agent-api",
    apiVersion: "v1",
    checkedAt: new Date().toISOString(),
    fundsMoved: false,
    ...result
  };
}
