// Compile only. Model the SDK's mutable schema arrays, branded schemas and
// last tool overload without requiring consumers or offline tests to install ai.
import {
  toVercelAiTools, type InspectToolInput, type InspectToolResult, type VerifyToolResult,
} from "x402-settlement-verifier/agent-tools";
import type { X402ToolInput } from "x402-settlement-verifier/mcp";

type JsonSchema = { enum?: (string | number)[]; required?: string[]; properties?: Record<string, JsonSchema> };
declare const brand: unique symbol;
type Schema<I> = { [brand]: true; _type: I; jsonSchema: JsonSchema; validate?: (value: unknown) => I };
type Tool<I, O> = { inputSchema: Schema<I>; execute: (input: I) => Promise<O> };
declare function jsonSchema<I = unknown>(schema: JsonSchema): Schema<I>;
declare function tool<I, O>(definition: Tool<I, O>): Tool<I, O>;
declare function tool(definition: Tool<never, never>): Tool<never, never>;

const tools = toVercelAiTools({ tool, jsonSchema });
tools.verify_x402_settlement satisfies Tool<X402ToolInput, VerifyToolResult>;
tools.inspect_x402_challenge satisfies Tool<InspectToolInput, InspectToolResult>;
// @ts-expect-error An inspection requires a spend cap.
tools.inspect_x402_challenge.execute({ challenge: "example" });

// Existing custom helpers still determine their own return type.
const custom = toVercelAiTools({
  tool: definition => ({ label: definition.description, inputSchema: definition.inputSchema }),
  jsonSchema: () => ({ _type: "test", jsonSchema: {} }),
});
custom.verify_x402_settlement.label satisfies string;
