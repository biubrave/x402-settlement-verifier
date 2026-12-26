import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { verifySettlement } from "../src/x402-settlement.mjs";

test("offline conformance fixtures replay both settled branches (authorization & amount-only) and reject exactness/nonce mismatches", async () => {
  const pack = JSON.parse(fs.readFileSync(new URL("../fixtures/conformance-v0.1.0.json", import.meta.url), "utf8"));
  const snap = pack.rpcSnapshot;
  const fetcher = async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    let result;
    if (method === "eth_chainId") result = snap.eth_chainId;
    else if (method === "eth_getTransactionByHash") result = snap.eth_getTransactionByHash;
    else if (method === "eth_getTransactionReceipt") result = snap.eth_getTransactionReceipt;
    else if (method === "eth_getBlockByNumber") {
      result = params[0] === "finalized" ? snap.eth_getBlockByNumber_finalized : snap.eth_getBlockByNumber_tx;
    } else throw new Error("unexpected " + method);
    return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: 1, result }) };
  };

  for (const fx of pack.fixtures) {
    const logs = [];
    const res = await verifySettlement(fx.input, {
      fetcher,
      providers: snap.providers,
      log: line => logs.push(JSON.parse(line))
    });
    assert.equal(res.verdict, fx.expectedOutcome.verdict);
    assert.equal(res.boundBy, fx.expectedOutcome.boundBy);
    assert.equal(res.evidence.amount, fx.expectedOutcome.amount);
    assert.equal(res.evidence.logIndex, fx.expectedOutcome.transferLogIndex);
    assert.equal(logs[0].boundBy, fx.expectedOutcome.boundBy);
  }

  for (const patch of [{ amount: "1001" }, { amount: "999" }, { authorizationNonce: "0x" + "00".repeat(32) }]) {
    const res = await verifySettlement(
      { transaction: pack.fixtures[0].input.transaction, expected: { ...pack.fixtures[0].input.expected, ...patch } },
      { fetcher, providers: snap.providers, log: () => {} }
    );
    assert.equal(res.verdict, "rejected");
    assert.equal(res.boundBy, undefined);
  }
});
