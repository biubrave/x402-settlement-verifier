import test from "node:test";
import assert from "node:assert/strict";
import { X402_TOOL_NAME, X402_TOOL_CONFIG, X402_TOOL_INPUT_SCHEMA, x402ToolHandler }
  from "../src/x402-mcp-tool.mjs";
import { NETWORKS, TRANSFER_TOPIC } from "../src/x402-settlement.mjs";

const NET = "eip155:84532";
const HASH = "0x" + "ab".repeat(32);
const BLOCK_HASH = "0x" + "cd".repeat(32);
const PAYER = "0x" + "11".repeat(20);
const PAY_TO = "0x000000000000000000000000000000000000dEaD";
const pad = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
const hex = (n) => "0x" + BigInt(n).toString(16);

function fetcher(finalized = 200) {
  const log = { address: NETWORKS[NET].usdc, topics: [TRANSFER_TOPIC, pad(PAYER), pad(PAY_TO)],
    data: "0x" + (1000).toString(16).padStart(64, "0"), transactionHash: HASH, blockHash: BLOCK_HASH, logIndex: "0x0" };
  return async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    const result = {
      eth_chainId: hex(84532),
      eth_getTransactionByHash: { hash: HASH, blockHash: BLOCK_HASH, blockNumber: hex(100) },
      eth_getTransactionReceipt: { transactionHash: HASH, blockHash: BLOCK_HASH, blockNumber: hex(100), status: "0x1", logs: [log] },
      eth_getBlockByNumber: params?.[0] === "finalized" ? { number: hex(finalized), hash: BLOCK_HASH }
        : { hash: BLOCK_HASH, number: hex(100), timestamp: hex(Math.floor(Date.now() / 1000) - 600) }
    }[method];
    return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: 1, result }) };
  };
}

const input = { network: NET, payTo: PAY_TO, amount: "1000", transaction: HASH };
const silent = () => {};

test("tool metadata is read-only and the schema is closed", () => {
  assert.equal(X402_TOOL_NAME, "verify_x402_settlement");
  assert.equal(X402_TOOL_CONFIG.annotations.readOnlyHint, true);
  assert.equal(X402_TOOL_CONFIG.annotations.destructiveHint, false);
  assert.deepEqual(X402_TOOL_INPUT_SCHEMA.required, ["network", "payTo", "amount"]);
  assert.equal(X402_TOOL_INPUT_SCHEMA.additionalProperties, false);
  assert.equal(X402_TOOL_INPUT_SCHEMA.properties.authorizationNonce.pattern, "^0x[0-9a-fA-F]{64}$");
  assert.match(X402_TOOL_CONFIG.description, /contradictory/);
});

test("handler returns settled evidence as text and structured content", async () => {
  const logs = [];
  const r = await x402ToolHandler(fetcher(), { log: line => logs.push(JSON.parse(line)) })(input);
  assert.equal(r.isError, undefined);
  assert.equal(r.structuredContent.ok, true);
  assert.equal(r.structuredContent.verdict, "settled");
  assert.equal(r.structuredContent.boundBy, "amount-only");
  assert.equal(r.structuredContent.readOnly, true);
  assert.deepEqual(JSON.parse(r.content[0].text), r.structuredContent);
  assert.equal(logs.length, 1);
  assert.equal(logs[0].transport, "mcp");
  assert.equal(logs[0].verdict, "settled");
});

test("handler accepts a payment response header alone and reports pending", async () => {
  const paymentResponse = Buffer.from(JSON.stringify({ success: true, transaction: HASH, network: NET, payer: PAYER })).toString("base64");
  const r = await x402ToolHandler(fetcher(99), { log: silent })({ network: NET, payTo: PAY_TO, amount: "1000", paymentResponse });
  assert.equal(r.structuredContent.verdict, "pending");
  assert.equal(r.structuredContent.facilitatorClaimedSuccess, true);
  assert.equal(r.structuredContent.facilitatorClaimContradicted, false);
});

test("handler turns invalid input into an MCP error result, not a throw", async () => {
  const r = await x402ToolHandler(fetcher(), { log: silent })({ ...input, network: "eip155:999999" });
  assert.equal(r.isError, true);
  assert.equal(r.structuredContent.code, "INVALID_INPUT");
  assert.match(r.structuredContent.error, /Unsupported network/);
  const none = await x402ToolHandler(fetcher(), { log: silent })({ network: NET, payTo: PAY_TO, amount: "1000" });
  assert.equal(none.isError, true);
  assert.match(none.structuredContent.error, /Missing transaction/);
});
