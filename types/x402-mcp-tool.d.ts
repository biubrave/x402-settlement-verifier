/* Type declarations for `x402-settlement-verifier/mcp` (`src/x402-mcp-tool.mjs`).
 * MCP tool `verify_x402_settlement`: a read-only wrapper over verifySettlement(). */

import type {
  FetchLike,
  JsonSchemaObject,
  SettlementResult,
  VerifySettlementOptions,
} from "./common.js";

/** MCP tool name registered with the Model Context Protocol server. */
export declare const X402_TOOL_NAME: "verify_x402_settlement";

/** Read-only MCP tool metadata (title, description, annotations). */
export declare const X402_TOOL_CONFIG: Readonly<{
  title: "Verify x402 settlement";
  description: string;
  annotations: Readonly<{
    readOnlyHint: true;
    destructiveHint: false;
    idempotentHint: true;
    openWorldHint: true;
  }>;
}>;

/** Closed JSON Schema for the tool input (`network`, `payTo`, `amount` required). */
export declare const X402_TOOL_INPUT_SCHEMA: Readonly<JsonSchemaObject>;

/** Input accepted by the MCP tool handler: flat fields mirroring
 * `X402HttpVerifyRequest` (not wrapped in `{ expected }`). */
export interface X402ToolInput {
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

/** Structured payload returned in `structuredContent` (and JSON text content).
 * On valid input: `{ ok: true }` plus the `verifySettlement()` result.
 * On invalid input: `{ ok: false, code: "INVALID_INPUT", error, readOnly: true, stored: false }`. */
export type X402ToolOutput =
  | ({ ok: true } & SettlementResult)
  | {
      ok: false;
      code: "INVALID_INPUT";
      error: string;
      readOnly: true;
      stored: false;
    };

/** MCP `CallToolResult` shape returned by the handler. */
export interface X402ToolResult {
  content: Array<{ type: "text"; text: string }>;
  structuredContent: X402ToolOutput;
  isError?: true;
}

/** Build the async MCP tool handler bound to a fetch implementation. Invalid input is
 * reported as an MCP error result, never thrown. */
export declare function x402ToolHandler(
  fetcher: FetchLike,
  options?: Omit<VerifySettlementOptions, "fetcher" | "transport">,
): (input: X402ToolInput | null | undefined) => Promise<X402ToolResult>;
