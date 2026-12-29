/* Framework adapters: expose BIU's two read-only x402 checks as agent tools for
 * Vercel AI SDK, LangChain JS, Coinbase AgentKit and OpenAI-style function calling.
 *
 * Zero dependencies: each adapter takes the framework's own helper as an argument,
 * so this package never pins or imports a framework. Both tools run locally against
 * public RPC (no BIU server, no API key, no wallet, no funds moved, nothing stored).
 *
 *   import { tool, jsonSchema } from "ai";
 *   import { toVercelAiTools } from "x402-settlement-verifier/agent-tools";
 *   const tools = toVercelAiTools({ tool, jsonSchema });
 */
import { verifySettlement } from "./x402-settlement.mjs";
import { inspectX402Challenge } from "./x402-guard.mjs";
import { X402_TOOL_NAME, X402_TOOL_CONFIG, X402_TOOL_INPUT_SCHEMA } from "./x402-mcp-tool.mjs";

export const INSPECT_TOOL_NAME = "inspect_x402_challenge";

export const INSPECT_TOOL_INPUT_SCHEMA = Object.freeze({
  type: "object",
  required: ["challenge", "maxAmountUsd"],
  additionalProperties: false,
  properties: {
    challenge: {
      type: "string", minLength: 2, maxLength: 16000,
      description: "The x402 challenge exactly as received: the base64 PAYMENT-REQUIRED header value, or the JSON text of the 402 response body."
    },
    maxAmountUsd: {
      type: "number", exclusiveMinimum: 0, maximum: 1000000,
      description: "Hard spend cap in USD for this one payment. Challenges asking more are blocked."
    },
    allowedNetworks: {
      type: "array", maxItems: 8,
      items: { type: "string", enum: ["eip155:8453", "eip155:84532", "eip155:1", "eip155:42161", "eip155:10", "eip155:137"] },
      description: "CAIP-2 networks the agent is willing to pay on. Defaults to Base mainnet only."
    },
    allowedPayTo: {
      type: "array", maxItems: 50, items: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
      description: "Optional allowlist of seller addresses."
    }
  }
});

const INSPECT_DESCRIPTION = "Read-only safety check to run BEFORE signing any x402 payment. Blocks spend over the cap, " +
  "look-alike or non-Circle USDC, unexpected networks, zero/blocked payTo, non-exact schemes and excessive timeouts. " +
  "Returns verdict allow or block (safe true/false) with findings. Never signs or pays.";

function parseChallenge(raw) {
  const text = String(raw).trim();
  if (text.startsWith("{")) {
    try { return JSON.parse(text); } catch { return text; }
  }
  return { headers: { "PAYMENT-REQUIRED": text }, status: 402 };
}

async function runVerify(input, options) {
  const { network, payTo, amount, payer, notBefore, notAfter, authorizationNonce, transaction, paymentResponse } = input || {};
  try {
    const out = await verifySettlement({
      expected: { network, payTo, amount, payer, notBefore, notAfter, authorizationNonce },
      paymentResponse, transaction
    }, { transport: "agent-tool", ...options });
    return { ok: true, ...out };
  } catch (error) {
    return { ok: false, code: "INVALID_INPUT", error: String(error?.message || "Invalid input."), readOnly: true, stored: false };
  }
}

async function runInspect(input) {
  const { challenge, maxAmountUsd, allowedNetworks, allowedPayTo } = input || {};
  const policy = { maxAmountUsd };
  if (Array.isArray(allowedNetworks) && allowedNetworks.length) policy.allowedNetworks = allowedNetworks;
  if (Array.isArray(allowedPayTo) && allowedPayTo.length) policy.allowedPayTo = allowedPayTo;
  if (typeof challenge !== "string") {
    return { ok: false, safe: false, verdict: "block", findings: [{ code: "MALFORMED_CHALLENGE", message: "challenge must be a string" }], readOnly: true };
  }
  const result = await inspectX402Challenge(parseChallenge(challenge), policy);
  return { ...result, readOnly: true };
}

/**
 * Framework-neutral tool definitions.
 * @param {{ fetcher?: Function, providers?: object }} [options] forwarded to verifySettlement (tests inject a fetcher).
 */
export function createX402AgentTools(options = {}) {
  return [
    {
      name: X402_TOOL_NAME,
      description: X402_TOOL_CONFIG.description,
      inputSchema: structuredClone(X402_TOOL_INPUT_SCHEMA),
      execute: (input) => runVerify(input, options)
    },
    {
      name: INSPECT_TOOL_NAME,
      description: INSPECT_DESCRIPTION,
      inputSchema: structuredClone(INSPECT_TOOL_INPUT_SCHEMA),
      execute: (input) => runInspect(input)
    }
  ];
}

/** Vercel AI SDK (v4/v5): pass `tool` and `jsonSchema` from "ai". Returns a ToolSet object. */
export function toVercelAiTools({ tool, jsonSchema }, options) {
  if (typeof tool !== "function" || typeof jsonSchema !== "function") {
    throw new TypeError("Pass { tool, jsonSchema } imported from the 'ai' package.");
  }
  const set = {};
  for (const def of createX402AgentTools(options)) {
    const schema = jsonSchema(def.inputSchema);
    // v5 reads inputSchema, v4 reads parameters; supplying both keeps one adapter for both majors.
    set[def.name] = tool({ description: def.description, inputSchema: schema, parameters: schema, execute: def.execute });
  }
  return set;
}

/** LangChain JS: pass `tool` from "@langchain/core/tools" (accepts JSON Schema). Returns an array. */
export function toLangChainTools({ tool }, options) {
  if (typeof tool !== "function") throw new TypeError("Pass { tool } imported from '@langchain/core/tools'.");
  return createX402AgentTools(options).map(def =>
    tool(async (input) => JSON.stringify(await def.execute(input)),
      { name: def.name, description: def.description, schema: def.inputSchema }));
}

/** OpenAI-style function calling (Chat Completions / Responses). Pure data plus a dispatcher. */
export function toOpenAITools(options) {
  const defs = createX402AgentTools(options);
  return {
    tools: defs.map(def => ({ type: "function", function: { name: def.name, description: def.description, parameters: def.inputSchema } })),
    async call(name, args) {
      const def = defs.find(d => d.name === name);
      if (!def) return { ok: false, code: "UNKNOWN_TOOL" };
      return def.execute(typeof args === "string" ? JSON.parse(args) : args);
    }
  };
}

/** Minimal JSON Schema -> zod for the flat schemas above (AgentKit actions need zod). */
export function jsonSchemaToZod(z, schema) {
  const prop = (s) => {
    let t;
    if (s.enum) t = z.enum(s.enum);
    else if (s.type === "string") {
      t = z.string();
      if (s.pattern) t = t.regex(new RegExp(s.pattern));
      if (s.minLength !== undefined) t = t.min(s.minLength);
      if (s.maxLength !== undefined) t = t.max(s.maxLength);
    } else if (s.type === "integer") {
      t = z.number().int();
      if (s.minimum !== undefined) t = t.min(s.minimum);
    } else if (s.type === "number") {
      t = z.number();
      if (s.exclusiveMinimum !== undefined) t = t.gt(s.exclusiveMinimum);
      if (s.maximum !== undefined) t = t.max(s.maximum);
    } else if (s.type === "array") {
      t = z.array(prop(s.items));
      if (s.maxItems !== undefined) t = t.max(s.maxItems);
    } else t = z.any();
    return s.description ? t.describe(s.description) : t;
  };
  const shape = {};
  for (const [key, s] of Object.entries(schema.properties)) {
    shape[key] = (schema.required || []).includes(key) ? prop(s) : prop(s).optional();
  }
  return z.object(shape).strict();
}

/**
 * Coinbase AgentKit: pass `customActionProvider` from "@coinbase/agentkit" and `z` from "zod".
 *   const agentkit = await AgentKit.from({ walletProvider, actionProviders: [toAgentKitActionProvider({ customActionProvider, z })] });
 * The actions ignore the wallet provider: they only read public chain data.
 */
export function toAgentKitActionProvider({ customActionProvider, z }, options) {
  if (typeof customActionProvider !== "function" || !z) {
    throw new TypeError("Pass { customActionProvider } from '@coinbase/agentkit' and { z } from 'zod'.");
  }
  return customActionProvider(createX402AgentTools(options).map(def => ({
    name: def.name,
    description: def.description,
    schema: jsonSchemaToZod(z, def.inputSchema),
    invoke: async (...args) => JSON.stringify(await def.execute(args.length > 1 ? args[1] : args[0]))
  })));
}
