/* Type declarations for `x402-settlement-verifier/agent-tools` (`src/x402-agent-tools.mjs`).
 * Framework adapters (Vercel AI SDK, LangChain JS, OpenAI function calling, Coinbase
 * AgentKit) over BIU's two read-only x402 checks. Zero dependencies: each adapter takes
 * the framework's own helper as an argument. */

import type {
  JsonSchemaObject,
  SettlementResult,
  VerifySettlementOptions,
  ZodLike,
  ZodLikeType,
} from "./common.js";
import type { GuardFinding, GuardInspectionResult } from "./x402-guard.js";
import type { X402ToolInput } from "./x402-mcp-tool.js";

/** Name of the challenge-inspection tool. */
export declare const INSPECT_TOOL_NAME: "inspect_x402_challenge";

/** Closed JSON Schema for the inspect tool input. */
export declare const INSPECT_TOOL_INPUT_SCHEMA: Readonly<JsonSchemaObject>;

/** Input accepted by the inspect tool (`maxAmountUsd` becomes the mandatory spend cap). */
export interface InspectToolInput {
  /** The x402 challenge exactly as received: base64 `PAYMENT-REQUIRED` header value, or
   * the JSON text of the 402 response body. */
  challenge: string;
  /** Hard spend cap in USD for this one payment. */
  maxAmountUsd: number;
  /** CAIP-2 networks the agent is willing to pay on (defaults to Base mainnet only). */
  allowedNetworks?: readonly string[];
  /** Optional allowlist of seller addresses. */
  allowedPayTo?: readonly string[];
}

/** Result of the verify tool: `{ ok: true }` plus the settlement result, or an
 * `INVALID_INPUT` error object (never throws). */
export type VerifyToolResult =
  | ({ ok: true } & SettlementResult)
  | { ok: false; code: "INVALID_INPUT"; error: string; readOnly: true; stored: false };

/** Result of the inspect tool: the guard inspection result (or a minimal block object
 * for non-string input) marked `readOnly: true`. */
export type InspectToolResult = (
  | GuardInspectionResult
  | { readonly ok: false; readonly safe: false; readonly verdict: "block"; readonly findings: readonly GuardFinding[] }
) & { readonly readOnly: true };

/** Options forwarded to the bundled verifier (tests inject a `fetcher`). */
export type AgentToolOptions = Omit<VerifySettlementOptions, "transport">;

/** Framework-neutral tool definition for the verify tool. */
export interface VerifyToolDefinition {
  readonly name: "verify_x402_settlement";
  readonly description: string;
  readonly inputSchema: JsonSchemaObject;
  execute(input: X402ToolInput | null | undefined): Promise<VerifyToolResult>;
}

/** Framework-neutral tool definition for the inspect tool. */
export interface InspectToolDefinition {
  readonly name: "inspect_x402_challenge";
  readonly description: string;
  readonly inputSchema: JsonSchemaObject;
  execute(input: InspectToolInput | null | undefined): Promise<InspectToolResult>;
}

/** A framework-neutral tool definition. */
export type AgentToolDefinition = VerifyToolDefinition | InspectToolDefinition;

/** Build the two framework-neutral tool definitions. */
export declare function createX402AgentTools(options?: AgentToolOptions): [VerifyToolDefinition, InspectToolDefinition];

/** Helpers injected from the `ai` package (Vercel AI SDK). */
export interface VercelAiHelpers<TTool = unknown> {
  tool: (definition: {
    description: string;
    inputSchema: unknown;
    parameters: unknown;
    execute: (input: unknown) => Promise<unknown>;
  }) => TTool;
  jsonSchema: (schema: JsonSchemaObject) => unknown;
}

// The adapter passes a structured clone, so JSON Schema arrays are mutable.
type MutableSchema<T> = { -readonly [K in keyof T]: MutableSchema<T[K]> };

// Preserve the SDK's schema brand. We call jsonSchema without a custom validator.
type InputSchema<S, I> = Omit<S, "_type" | "validate"> & { _type: I };
type VercelTool<S, I, O> = {
  description: string;
  inputSchema: InputSchema<S, I>;
  parameters: InputSchema<S, I>;
  execute: (input: I, options?: unknown) => Promise<O>;
};

/** Custom helpers may return their own tool type. */
export declare function toVercelAiTools<TTool = unknown>(
  helpers: VercelAiHelpers<TTool>,
  options?: AgentToolOptions,
): {
  verify_x402_settlement: TTool;
  inspect_x402_challenge: TTool;
};

/** Vercel AI SDK v4–v7. Infer the schema from jsonSchema because the last tool overload uses never. */
export declare function toVercelAiTools<
  J extends (schema: MutableSchema<JsonSchemaObject>) => { _type: unknown; jsonSchema: unknown }
>(
  helpers: {
    jsonSchema: J;
    tool: (definition: VercelTool<ReturnType<J>, unknown, unknown>) => { inputSchema: unknown } | { parameters: unknown };
  },
  options?: AgentToolOptions,
): {
  verify_x402_settlement: VercelTool<ReturnType<J>, X402ToolInput, VerifyToolResult>;
  inspect_x402_challenge: VercelTool<ReturnType<J>, InspectToolInput, InspectToolResult>;
};

/** Helpers injected from `@langchain/core/tools`. */
export interface LangChainHelpers<TTool = unknown> {
  tool: (
    fn: (input: Record<string, unknown>) => Promise<string>,
    meta: { name: string; description: string; schema: JsonSchemaObject },
  ) => TTool;
}

/** LangChain JS: pass `tool` from `@langchain/core/tools`. Returns an array of the
 * framework's tool objects; each invoke returns a JSON string. */
export declare function toLangChainTools<TTool = unknown>(
  helpers: LangChainHelpers<TTool>,
  options?: AgentToolOptions,
): TTool[];

/** OpenAI function-calling tool definition. */
export interface OpenAiFunctionTool {
  readonly type: "function";
  readonly function: {
    readonly name: string;
    readonly description: string;
    readonly parameters: JsonSchemaObject;
  };
}

/** OpenAI-style tool bundle: definitions plus a dispatcher. `call()` returns
 * `{ ok: false, code: "UNKNOWN_TOOL" }` for an unknown tool name. */
export interface OpenAiToolBundle {
  readonly tools: OpenAiFunctionTool[];
  call(name: string, args: string | Record<string, unknown>): Promise<VerifyToolResult | InspectToolResult | { ok: false; code: "UNKNOWN_TOOL" }>;
}

/** OpenAI-style function calling (Chat Completions / Responses): pure data plus a
 * dispatcher. */
export declare function toOpenAITools(options?: AgentToolOptions): OpenAiToolBundle;

/** Minimal JSON Schema -> zod converter for the flat tool schemas. Returns a strict
 * zod object schema. */
export declare function jsonSchemaToZod(z: ZodLike, schema: JsonSchemaObject): ZodLikeType;

/** An AgentKit custom action definition (Zod-schema'd). */
export interface AgentKitAction {
  readonly name: string;
  readonly description: string;
  readonly schema: ZodLikeType;
  invoke(...args: unknown[]): Promise<string>;
}

/** Helpers injected from `@coinbase/agentkit` and `zod`. */
export interface AgentKitHelpers<TAction = unknown, TProvider = unknown> {
  /** `customActionProvider` from `@coinbase/agentkit`. */
  customActionProvider: (actions: AgentKitAction[]) => TProvider;
  /** `z` from `zod`. */
  z: ZodLike;
}

/** Coinbase AgentKit: pass `customActionProvider` from `@coinbase/agentkit` and `z` from
 * `zod`. The actions ignore the wallet provider: they only read public chain data. */
export declare function toAgentKitActionProvider<TProvider = unknown>(
  helpers: AgentKitHelpers<unknown, TProvider>,
  options?: AgentToolOptions,
): TProvider;
