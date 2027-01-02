import test from "node:test";
import assert from "node:assert/strict";
import {
  X402_HTTP_PATH,
  X402_HTTP_SCHEMA,
  X402HttpInputError,
  normalizeX402HttpInput,
  verifyX402Http
} from "../src/x402-http.mjs";
import { NETWORKS, TRANSFER_TOPIC } from "../src/x402-settlement.mjs";

const NET = "eip155:84532";
const POOL = NETWORKS[NET].providers;
const USDC = NETWORKS[NET].usdc;
const HASH = "0x" + "ab".repeat(32);
const BLOCK_HASH = "0x" + "cd".repeat(32);
const PAYER = "0x" + "11".repeat(20);
const PAY_TO = "0x" + "22".repeat(20);
const pad = a => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
const hex = n => "0x" + BigInt(n).toString(16);
const input = { network: NET, payTo: PAY_TO, amount: "1000", transaction: HASH };

function node({ fail = false } = {}) {
  return { fail };
}

function fetcherFor(nodes) {
  const calls = [];
  const fetcher = async (url, init) => {
    const { method, params } = JSON.parse(init.body);
    calls.push({ url, method });
    const n = nodes[url] || { fail: true };
    if (n.fail) return { ok: false, status: 503, json: async () => ({}) };
    const log = {
      address: USDC,
      topics: [TRANSFER_TOPIC, pad(PAYER), pad(PAY_TO)],
      data: "0x" + (1000).toString(16).padStart(64, "0"),
      transactionHash: HASH,
      blockHash: BLOCK_HASH,
      logIndex: "0x0",
      removed: false
    };
    let result;
    switch (method) {
      case "eth_chainId": result = hex(84532); break;
      case "eth_getTransactionByHash":
        result = { hash: HASH, blockHash: BLOCK_HASH, blockNumber: hex(100) }; break;
      case "eth_getTransactionReceipt":
        result = { transactionHash: HASH, blockHash: BLOCK_HASH, blockNumber: hex(100),
          status: "0x1", logs: [log] }; break;
      case "eth_getBlockByNumber":
        result = params[0] === "finalized"
          ? { number: hex(200), hash: BLOCK_HASH }
          : { hash: BLOCK_HASH, number: hex(100), timestamp: hex(Math.floor(Date.now() / 1000) - 600) };
        break;
      default: throw new Error("unexpected " + method);
    }
    return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: 1, result }) };
  };
  return { fetcher, calls };
}

const silent = () => {};

test("HTTP adapter metadata and input normalization are strict", () => {
  assert.equal(X402_HTTP_PATH, "/v1/agent/verify-x402-settlement");
  assert.equal(X402_HTTP_SCHEMA, "biu-x402-settlement/v1");
  const normalized = normalizeX402HttpInput({
    ...input, payer: PAYER, notBefore: 10, notAfter: 20, authorizationNonce: "0x" + "ab".repeat(32)
  });
  assert.equal(normalized.expected.network, NET);
  assert.equal(normalized.expected.payTo, PAY_TO);
  assert.equal(normalized.expected.amount, "1000");
  assert.equal(normalized.expected.payer, PAYER);
  assert.equal(normalized.expected.notBefore, 10);
  assert.equal(normalized.expected.notAfter, 20);
  assert.equal(normalized.expected.authorizationNonce, "0x" + "ab".repeat(32));
  assert.equal(normalized.transaction, HASH);
  assert.throws(() => normalizeX402HttpInput({ ...input, expectedNetwork: "base" }),
    error => error instanceof X402HttpInputError &&
      error.code === "UNSUPPORTED_FIELDS" && error.details.fields[0] === "expectedNetwork");
  assert.throws(() => normalizeX402HttpInput({ ...input, amount: 1000 }),
    error => error.code === "INVALID_FIELD_TYPES");
  assert.throws(() => normalizeX402HttpInput({ ...input, notBefore: 1.5 }),
    error => error.code === "INVALID_FIELD_TYPES");
  assert.throws(() => normalizeX402HttpInput({ network: NET, payTo: PAY_TO, amount: "1000" }),
    error => error.code === "BAD_REQUEST");
  assert.throws(() => normalizeX402HttpInput([]), error => error.code === "BAD_REQUEST");
  const paymentResponse = Buffer.from(JSON.stringify({
    success: true, transaction: HASH, network: NET, payer: PAYER
  })).toString("base64");
  const claimOnly = normalizeX402HttpInput({ network: NET, payTo: PAY_TO, amount: "1000", paymentResponse });
  assert.equal(claimOnly.paymentResponse, paymentResponse);
  assert.equal(claimOnly.transaction, undefined);
});

test("verifyX402Http returns settled evidence and response metadata", async () => {
  const [P1, P2] = POOL;
  const { fetcher, calls } = fetcherFor({ [P1]: node(), [P2]: node() });
  const logs = [];
  const result = await verifyX402Http(input, fetcher, {
    providers: [P1, P2], log: line => logs.push(JSON.parse(line))
  });
  assert.equal(result.ok, true);
  assert.equal(result.schema, "biu-x402-settlement/v1");
  assert.equal(result.service, "biu-agent-api");
  assert.equal(result.apiVersion, "v1");
  assert.ok(Number.isFinite(Date.parse(result.checkedAt)));
  assert.equal(new Date(result.checkedAt).toISOString(), result.checkedAt);
  assert.equal(result.fundsMoved, false);
  assert.equal(result.readOnly, true);
  assert.equal(result.stored, false);
  assert.equal(result.verdict, "settled");
  assert.equal(result.boundBy, "amount-only");
  assert.equal(result.network, NET);
  assert.equal(result.transaction, HASH);
  assert.equal(result.evidence.to, PAY_TO);
  assert.equal(result.evidence.amount, "1000");
  assert.equal(calls.length, 10);
  assert.equal(logs.length, 1);
  assert.equal(logs[0].transport, "http");
});

test("verifyX402Http accepts a payment-response header alone", async () => {
  const [P1, P2] = POOL;
  const { fetcher } = fetcherFor({ [P1]: node(), [P2]: node() });
  const paymentResponse = Buffer.from(JSON.stringify({
    success: true, transaction: HASH, network: NET, payer: PAYER
  })).toString("base64");
  const result = await verifyX402Http({ network: NET, payTo: PAY_TO, amount: "1000", paymentResponse },
    fetcher, { providers: [P1, P2], log: silent });
  assert.equal(result.verdict, "settled");
  assert.equal(result.facilitatorClaimedSuccess, true);
  assert.equal(result.facilitatorClaimContradicted, false);
});

test("verifyX402Http rejects malformed payloads before any RPC call", async () => {
  const { fetcher, calls } = fetcherFor({});
  await assert.rejects(verifyX402Http({ ...input, network: "eip155:999999" }, fetcher, { log: silent }), /Unsupported network/);
  await assert.rejects(verifyX402Http({ ...input, transaction: "0x1234" }, fetcher, { log: silent }), /transaction hash/);
  assert.equal(calls.length, 0);
});

test("verifyX402Http reports unavailable when one provider fails", async () => {
  const [P1, P2] = POOL;
  const { fetcher } = fetcherFor({ [P1]: node(), [P2]: node({ fail: true }) });
  const result = await verifyX402Http(input, fetcher, { providers: [P1, P2], log: silent });
  assert.equal(result.ok, true);
  assert.equal(result.verdict, "unavailable");
  assert.equal(result.readOnly, true);
  assert.equal(result.stored, false);
});

test("verifyX402Http fails over to the next provider when the first one fails", async () => {
  const [P1, P2, P3] = POOL;
  const { fetcher } = fetcherFor({ [P1]: node(), [P2]: node({ fail: true }), [P3]: node() });
  const result = await verifyX402Http(input, fetcher, { providers: [P1, P2, P3], log: silent });
  assert.equal(result.verdict, "settled");
  assert.deepEqual(result.evidence.providers, [P1, P3]);
});
