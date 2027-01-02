import test from "node:test";
import assert from "node:assert/strict";
import {
  createX402AgentTools, toVercelAiTools, toLangChainTools, toOpenAITools, toAgentKitActionProvider,
  jsonSchemaToZod, INSPECT_TOOL_NAME
} from "../src/x402-agent-tools.mjs";
import { NETWORKS, TRANSFER_TOPIC } from "../src/x402-settlement.mjs";

const NET = "eip155:84532";
const HASH = "0x" + "ab".repeat(32);
const BLOCK_HASH = "0x" + "cd".repeat(32);
const PAYER = "0x" + "11".repeat(20);
const PAY_TO = "0x000000000000000000000000000000000000dEaD";
const SELLER = "0x" + "77".repeat(20);
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const pad = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
const hex = (n) => "0x" + BigInt(n).toString(16);
const silent = () => {};

function fetcher() {
  const log = { address: NETWORKS[NET].usdc, topics: [TRANSFER_TOPIC, pad(PAYER), pad(PAY_TO)],
    data: "0x" + (1000).toString(16).padStart(64, "0"), transactionHash: HASH, blockHash: BLOCK_HASH, logIndex: "0x0" };
  return async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    const result = {
      eth_chainId: hex(84532),
      eth_getTransactionByHash: { hash: HASH, blockHash: BLOCK_HASH, blockNumber: hex(100) },
      eth_getTransactionReceipt: { transactionHash: HASH, blockHash: BLOCK_HASH, blockNumber: hex(100), status: "0x1", logs: [log] },
      eth_getBlockByNumber: params?.[0] === "finalized" ? { number: hex(200), hash: BLOCK_HASH }
        : { hash: BLOCK_HASH, number: hex(100), timestamp: hex(Math.floor(Date.now() / 1000) - 600) }
    }[method];
    return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: 1, result }) };
  };
}

const opts = { fetcher: fetcher(), log: silent };
const verifyInput = { network: NET, payTo: PAY_TO, amount: "1000", transaction: HASH };

function challenge(amount = "1000") {
  return {
    x402Version: 2,
    resource: { url: "https://seller.example.com/data" },
    accepts: [{ scheme: "exact", network: "eip155:8453", amount, asset: BASE_USDC, payTo: SELLER, maxTimeoutSeconds: 300,
      extra: { name: "USD Coin", version: "2" } }]
  };
}

test("two framework-neutral tools with closed JSON schemas", () => {
  const tools = createX402AgentTools(opts);
  assert.deepEqual(tools.map(t => t.name), ["verify_x402_settlement", INSPECT_TOOL_NAME]);
  for (const t of tools) {
    assert.equal(t.inputSchema.type, "object");
    assert.equal(t.inputSchema.additionalProperties, false);
    assert.equal(typeof t.execute, "function");
  }
});

test("verify tool returns settled evidence from mocked RPC", async () => {
  const [verify] = createX402AgentTools(opts);
  const out = await verify.execute(verifyInput);
  assert.equal(out.ok, true);
  assert.equal(out.verdict, "settled");
  assert.equal(out.readOnly, true);
});

test("verify tool turns bad input into a result, never a throw", async () => {
  const [verify] = createX402AgentTools(opts);
  const out = await verify.execute({ network: NET, payTo: "nope", amount: "1000", transaction: HASH });
  assert.equal(out.ok, false);
  assert.equal(out.code, "INVALID_INPUT");
});

test("inspect tool allows a capped Base USDC challenge from JSON body and base64 header", async () => {
  const inspect = createX402AgentTools(opts)[1];
  const body = await inspect.execute({ challenge: JSON.stringify(challenge()), maxAmountUsd: 0.01 });
  assert.equal(body.safe, true, JSON.stringify(body));
  assert.equal(body.verdict, "allow");
  const header = Buffer.from(JSON.stringify(challenge())).toString("base64");
  const viaHeader = await inspect.execute({ challenge: header, maxAmountUsd: 0.01 });
  assert.equal(viaHeader.safe, true, JSON.stringify(viaHeader));
});

test("inspect tool blocks over-cap and spoofed-asset challenges", async () => {
  const inspect = createX402AgentTools(opts)[1];
  const over = await inspect.execute({ challenge: JSON.stringify(challenge("5000000")), maxAmountUsd: 1 });
  assert.equal(over.safe, false);
  assert.equal(over.verdict, "block");
  const spoof = challenge();
  spoof.accepts[0].asset = "0x" + "99".repeat(20);
  const bad = await inspect.execute({ challenge: JSON.stringify(spoof), maxAmountUsd: 1 });
  assert.equal(bad.safe, false);
  assert.ok(JSON.stringify(bad.findings).includes("UNSUPPORTED_ASSET"));
});

test("Vercel AI SDK adapter wraps each tool with the injected helpers", async () => {
  const jsonSchema = (s) => ({ __json: s });
  const tool = (def) => def;
  const set = toVercelAiTools({ tool, jsonSchema }, opts);
  assert.deepEqual(Object.keys(set), ["verify_x402_settlement", INSPECT_TOOL_NAME]);
  assert.equal(set.verify_x402_settlement.inputSchema.__json.required[0], "network");
  assert.equal((await set.verify_x402_settlement.execute(verifyInput)).verdict, "settled");
  assert.throws(() => toVercelAiTools({}), TypeError);
});

test("LangChain adapter returns string results", async () => {
  const tool = (fn, meta) => ({ ...meta, invoke: fn });
  const [verify] = toLangChainTools({ tool }, opts);
  assert.equal(verify.name, "verify_x402_settlement");
  assert.equal(JSON.parse(await verify.invoke(verifyInput)).verdict, "settled");
});

test("OpenAI function-calling adapter exposes tools and a dispatcher", async () => {
  const oa = toOpenAITools(opts);
  assert.equal(oa.tools[0].type, "function");
  assert.equal(oa.tools[0].function.parameters.type, "object");
  assert.equal((await oa.call("verify_x402_settlement", JSON.stringify(verifyInput))).verdict, "settled");
  assert.equal((await oa.call("nope", {})).code, "UNKNOWN_TOOL");
});

// Tiny chainable stand-in for zod so the suite stays dependency-free.
function fakeZ() {
  const node = (kind, extra = {}) => {
    const n = { kind, ...extra, calls: [] };
    for (const m of ["regex", "min", "max", "gt", "int", "describe"]) n[m] = (...a) => { n.calls.push([m, ...a]); return n; };
    n.optional = () => ({ ...n, optional: true });
    n.strict = () => ({ ...n, strict: true });
    return n;
  };
  return {
    string: () => node("string"), number: () => node("number"), any: () => node("any"),
    enum: (v) => node("enum", { values: v }), array: (i) => node("array", { item: i }), object: (s) => node("object", { shape: s })
  };
}

test("JSON Schema to zod keeps required, optional, enum and patterns", () => {
  const [verify] = createX402AgentTools(opts);
  const zod = jsonSchemaToZod(fakeZ(), verify.inputSchema);
  assert.equal(zod.strict, true);
  assert.equal(zod.shape.network.kind, "enum");
  assert.notEqual(zod.shape.network.optional, true);
  assert.equal(zod.shape.payer.optional, true);
  assert.ok(zod.shape.payTo.calls.some(([m]) => m === "regex"));
});

test("AgentKit adapter builds custom actions whose invoke ignores the wallet provider", async () => {
  const customActionProvider = (actions) => ({ actions });
  const provider = toAgentKitActionProvider({ customActionProvider, z: fakeZ() }, opts);
  assert.deepEqual(provider.actions.map(a => a.name), ["verify_x402_settlement", INSPECT_TOOL_NAME]);
  const viaArgsOnly = JSON.parse(await provider.actions[0].invoke(verifyInput));
  const viaWallet = JSON.parse(await provider.actions[0].invoke({ wallet: true }, verifyInput));
  assert.equal(viaArgsOnly.verdict, "settled");
  assert.equal(viaWallet.verdict, "settled");
});
