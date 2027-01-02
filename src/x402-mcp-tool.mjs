/* MCP tool verify_x402_settlement: a thin, read-only wrapper over verifySettlement.
 * Kept in its own module so agent-api.mjs only needs to register it:
 *   server.registerTool(X402_TOOL_NAME,
 *     { ...X402_TOOL_CONFIG, inputSchema: fromJsonSchema(X402_TOOL_INPUT_SCHEMA) },
 *     x402ToolHandler(fetcher));
 */
import { verifySettlement } from "./x402-settlement.mjs";

export const X402_TOOL_NAME = "verify_x402_settlement";

export const X402_TOOL_CONFIG = Object.freeze({
  title: "Verify x402 settlement",
  description: "Read-only check that an x402 payment really settled: a finalized Circle-native USDC transfer to payTo for exactly amount on Base (eip155:8453), Base Sepolia (eip155:84532), Polygon PoS (eip155:137), Arbitrum One (eip155:42161), OP Mainnet (eip155:10) or Ethereum (eip155:1), agreed by two independent RPC nodes. Pass the base64 X-PAYMENT-RESPONSE header and/or the settlement transaction hash; optionally pass the EIP-3009 authorizationNonce to require the matching AuthorizationUsed event. Returns settled, pending, rejected, contradictory or unavailable, and flags when the facilitator claimed success but the chain disagrees; a settled result carries boundBy: authorization (nonce matched) or amount-only. Does not move funds, hold keys or store data.",
  annotations: Object.freeze({ readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true })
});

const ADDRESS = "^0x[0-9a-fA-F]{40}$";
export const X402_TOOL_INPUT_SCHEMA = Object.freeze({
  type: "object",
  required: ["network", "payTo", "amount"],
  additionalProperties: false,
  properties: {
    network: { type: "string", enum: ["eip155:8453", "eip155:84532", "eip155:137", "eip155:42161", "eip155:10", "eip155:1", "base", "base-sepolia", "polygon", "polygon-pos", "arbitrum", "arbitrum-one", "optimism", "op-mainnet", "ethereum", "mainnet"] },
    payTo: { type: "string", pattern: ADDRESS },
    amount: { type: "string", pattern: "^[1-9][0-9]{0,17}$", description: "USDC atomic units (6 decimals): \"1000\" = $0.001" },
    payer: { type: "string", pattern: ADDRESS },
    notBefore: { type: "integer", minimum: 0, description: "unix seconds" },
    notAfter: { type: "integer", minimum: 0, description: "unix seconds" },
    authorizationNonce: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$", description: "EIP-3009 authorization nonce (bytes32) from the payment payload; when supplied, the transaction must contain the matching AuthorizationUsed event" },
    transaction: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$" },
    paymentResponse: { type: "string", minLength: 1, maxLength: 3000, description: "base64 X-PAYMENT-RESPONSE header" }
  }
});

export function x402ToolHandler(fetcher, options = {}) {
  return async (input) => {
    let output;
    try {
      const { network, payTo, amount, payer, notBefore, notAfter, authorizationNonce, transaction, paymentResponse } = input || {};
      output = await verifySettlement({
        expected: { network, payTo, amount, payer, notBefore, notAfter, authorizationNonce },
        paymentResponse, transaction
      }, { transport: "mcp", ...options, fetcher });
    } catch (error) {
      output = { ok: false, code: "INVALID_INPUT", error: String(error?.message || "Invalid input."),
        readOnly: true, stored: false };
      return { content: [{ type: "text", text: JSON.stringify(output) }], structuredContent: output, isError: true };
    }
    output = { ok: true, ...output };
    return { content: [{ type: "text", text: JSON.stringify(output) }], structuredContent: output };
  };
}
