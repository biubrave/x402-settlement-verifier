import test from "node:test";
import assert from "node:assert/strict";
import {
  verifySettlement, NETWORKS, TRANSFER_TOPIC, AUTHORIZATION_USED_TOPIC
} from "../src/x402-settlement.mjs";

// All RPC responses are synthetic and local. No fetch falls through to the network.
const CHAINS = ["eip155:8453", "eip155:84532", "eip155:137",
  "eip155:42161", "eip155:10", "eip155:1"];
const PROVIDERS = ["https://rpc-a.example", "https://rpc-b.example"];
const hash = byte => "0x" + byte.repeat(32);
const TX = hash("ab"), RECEIPT_HASH = hash("cd");
const FINALIZED_HASH = hash("ef"), LATER_HASH = hash("ac");
const OTHER_HASH = hash("de"), ZERO_HASH = hash("00"), NONCE = hash("72");
const PAYER = "0x" + "11".repeat(20), PAY_TO = "0x" + "22".repeat(20);
const TIMESTAMP = 1700000000, HEIGHT = 100n, FINALIZED = 200n, LATER = 220n;
const hex = value => "0x" + BigInt(value).toString(16);
const topicAddress = address => "0x" + "0".repeat(24) + address.slice(2);
const clone = value => structuredClone(value);
const upper = value => "0x" + value.slice(2).toUpperCase();
const header = (number, blockHash) => ({
  number: hex(number), hash: blockHash, timestamp: hex(TIMESTAMP)
});

function observer(network, {finalizedHeight = FINALIZED, finalizedHash = FINALIZED_HASH,
  receiptHash = RECEIPT_HASH, receiptHeight = HEIGHT, authorization = false} = {}) {
  const log = {
    address: NETWORKS[network].usdc,
    topics: [TRANSFER_TOPIC, topicAddress(PAYER), topicAddress(PAY_TO)],
    data: "0x" + (1000n).toString(16).padStart(64, "0"),
    transactionHash: TX, blockHash: receiptHash, blockNumber: hex(receiptHeight),
    logIndex: "0x0a", removed: false
  };
  const logs = [log];
  if (authorization) logs.unshift({
    ...log, topics: [AUTHORIZATION_USED_TOPIC, topicAddress(PAYER), NONCE],
    data: "0x", logIndex: "0x9"
  });
  return {
    chainId: hex(NETWORKS[network].chainId),
    tx: {hash: TX, blockHash: receiptHash, blockNumber: hex(receiptHeight)},
    receipt: {transactionHash: TX, blockHash: receiptHash, blockNumber: hex(receiptHeight),
      status: "0x1", logs},
    finalized: header(finalizedHeight, finalizedHash),
    blocks: {
      [hex(receiptHeight)]: header(receiptHeight, receiptHash),
      [hex(FINALIZED)]: header(FINALIZED, FINALIZED_HASH),
      [hex(LATER)]: header(LATER, LATER_HASH)
    }
  };
}

async function verify(network, nodes, {authorization = false, providers = PROVIDERS,
  maxAttempts = providers.length, maxAttemptsPerProvider = 1, concurrency = 2,
  timeoutMs = 100, budgetMs = 1000, payer = PAYER} = {}) {
  const calls = [], logs = [];
  const fetcher = async (url, init) => {
    const {method, params} = JSON.parse(init.body);
    calls.push({url, method, params, signal: init.signal});
    const node = nodes[providers.indexOf(url)];
    if (!node || node.offline) throw new Error("Synthetic RPC unavailable");
    let result;
    switch (method) {
      case "eth_chainId": result = node.chainId; break;
      case "eth_getTransactionByHash": result = node.tx; break;
      case "eth_getTransactionReceipt": result = node.receipt; break;
      case "eth_getBlockByNumber": {
        const tag = params[0];
        if (tag === "finalized") result = node.finalized;
        else {
          const key = hex(tag);
          if (node.blockErrors?.includes(key)) throw new Error("Synthetic header unavailable");
          // Deliberately ignore abort: the verifier must enforce its own time budget.
          if (node.blockHangs?.includes(key)) return new Promise(() => {});
          result = node.blocks[key] ?? null;
        }
        break;
      }
      default: throw new Error("Unexpected RPC method: " + method);
    }
    return {ok: true, status: 200, json: async () => ({jsonrpc: "2.0", id: 1, result: clone(result)})};
  };
  const result = await verifySettlement({
    expected: {network, payTo: PAY_TO, ...(payer === null ? {} : {payer}), amount: "1000",
      notBefore: TIMESTAMP - 1, notAfter: TIMESTAMP + 1,
      ...(authorization ? {authorizationNonce: NONCE} : {})},
    paymentResponse: Buffer.from(JSON.stringify({
      success: true, transaction: upper(TX), network, ...(payer === null ? {} : {payer})
    })).toString("base64")
  }, {fetcher, providers, concurrency, timeoutMs, budgetMs,
    maxAttempts, maxAttemptsPerProvider, log: line => logs.push(JSON.parse(line))});
  assert.equal(logs.length, 1, "one structured outcome per verification");
  assert.equal(logs[0].verdict, result.verdict);
  assert.equal(result.network, network);
  assert.equal(result.transaction, TX);
  assert.equal(result.readOnly, true);
  assert.equal(result.stored, false);
  assert.equal(result.facilitatorClaimedSuccess, true);
  assert.equal(result.facilitatorClaimContradicted, result.verdict === "rejected");
  assert.equal(logs[0].facilitatorClaimedSuccess, true);
  assert.equal(logs[0].facilitatorClaimContradicted, result.facilitatorClaimContradicted);
  for (const call of calls) {
    assert.ok(providers.includes(call.url));
    assert.match(call.method, /^eth_(chainId|getTransactionByHash|getTransactionReceipt|getBlockByNumber)$/);
    if (call.method === "eth_getBlockByNumber") {
      assert.equal(call.params.length, 2);
      assert.equal(call.params[1], false, "only a canonical header is requested");
      assert.ok(call.params[0] === "finalized" || /^0x[0-9a-f]+$/i.test(call.params[0]));
    }
    if (["eth_getTransactionByHash", "eth_getTransactionReceipt"].includes(call.method))
      assert.deepEqual(call.params, [TX], "transaction request must bind the claimed hash");
  }
  if (result.verdict !== "settled") {
    assert.equal(Object.hasOwn(result, "evidence"), false, "no settlement evidence without settlement");
    assert.equal(Object.hasOwn(result, "boundBy"), false);
    assert.deepEqual(logs[0].quorum, []);
    assert.deepEqual(Object.keys(result).sort(), [
      "network", "transaction", "facilitatorClaimedSuccess", "readOnly", "stored",
      "verdict", "reason", "facilitatorClaimContradicted",
      ...(result.verdict === "contradictory" ? ["observations"] : [])
    ].sort(), "non-settled results retain the public API without internal facts");
  }
  // Finality anchors remain internal; the existing public API stays unchanged.
  assert.equal(Object.hasOwn(result, "finality"), false);
  assert.equal(Object.hasOwn(result, "finalizedAnchor"), false);
  return {result, calls, logs};
}

function assertSettled(result, network, {finalizedHeight = FINALIZED,
  providers = PROVIDERS, authorization = false} = {}) {
  assert.equal(result.verdict, "settled");
  assert.equal(result.boundBy, authorization ? "authorization" : "amount-only");
  assert.deepEqual(result.evidence, {
    transaction: TX, blockNumber: HEIGHT.toString(), blockHash: RECEIPT_HASH,
    blockTimestamp: String(TIMESTAMP), token: NETWORKS[network].usdc,
    from: PAYER, to: PAY_TO, amount: "1000", logIndex: "0xa",
    finalizedHeight: finalizedHeight.toString(), providers
  }, "every public evidence field must bind the receipt and the agreed finalized height");
  assert.deepEqual(Object.keys(result).sort(), [
    "network", "transaction", "facilitatorClaimedSuccess", "readOnly", "stored",
    "verdict", "reason", "evidence", "boundBy", "facilitatorClaimContradicted"
  ].sort());
}

function assertContradictory(result) {
  assert.equal(result.verdict, "contradictory");
  assert.deepEqual(result.observations, PROVIDERS.map(provider => ({provider, verdict: "settled"})));
}

for (const network of CHAINS) {
  const run = (name, fn) => test(`${network}: finalized evidence: ${name}`, fn);
  const equalPair = () => [observer(network), observer(network)];
  const staggeredPair = () => [observer(network), observer(network, {
    finalizedHeight: LATER, finalizedHash: LATER_HASH
  })];

  run("valid same-height evidence settles with all fields bound", async () => {
    const {result, logs} = await verify(network, equalPair());
    assertSettled(result, network);
    assert.deepEqual(logs[0].quorum, PROVIDERS);
  });

  run("valid authorization-bound evidence still settles", async () => {
    const pair = [observer(network, {authorization: true}), observer(network, {authorization: true})];
    const {result} = await verify(network, pair, {authorization: true});
    assertSettled(result, network, {authorization: true});
  });

  const badHashes = [
    ["missing", undefined], ["null", null], ["short", "0x1234"],
    ["non-hex", "0x" + "gg".repeat(32)], ["zero", ZERO_HASH]
  ];
  for (const [label, value] of badHashes) {
    run(`${label} finalized hash cannot establish a quorum`, async () => {
      const pair = equalPair();
      for (const node of pair) {
        if (value === undefined) delete node.finalized.hash;
        else node.finalized.hash = value;
      }
      const {result} = await verify(network, pair);
      assert.equal(result.verdict, "unavailable");
    });

    run(`one ${label} finalized hash cannot count as the second vote`, async () => {
      const pair = equalPair();
      if (value === undefined) delete pair[1].finalized.hash;
      else pair[1].finalized.hash = value;
      const {result} = await verify(network, pair);
      assert.equal(result.verdict, "unavailable");
    });

    run(`${label} self-consistent receipt block hash cannot settle`, async () => {
      const pair = [observer(network, {receiptHash: value}), observer(network, {receiptHash: value})];
      // observer's default applies to undefined; remove all copies explicitly.
      for (const node of pair) if (value === undefined) {
        delete node.tx.blockHash;
        delete node.receipt.blockHash;
        delete node.blocks[hex(HEIGHT)].hash;
        for (const log of node.receipt.logs) delete log.blockHash;
      }
      const {result} = await verify(network, pair);
      assert.equal(result.verdict, "unavailable");
    });
  }

  run("same-height finalized hash disagreement is contradictory", async () => {
    const pair = equalPair();
    pair[1].finalized.hash = OTHER_HASH;
    const {result} = await verify(network, pair);
    assertContradictory(result);
  });

  run("same-height receipts on distinct canonical blocks are contradictory", async () => {
    const {result} = await verify(network, [observer(network), observer(network, {receiptHash: OTHER_HASH})]);
    assertContradictory(result);
  });

  for (const [label, mutate] of [
    ["missing receipt canonical header", node => { delete node.blocks[hex(HEIGHT)]; }],
    ["receipt canonical hash mismatch", node => { node.blocks[hex(HEIGHT)].hash = OTHER_HASH; }],
    ["receipt canonical number mismatch", node => { node.blocks[hex(HEIGHT)].number = hex(HEIGHT + 1n); }],
    ["transaction block number mismatch", node => { node.tx.blockNumber = hex(HEIGHT + 1n); }],
    ["transfer log block number mismatch", node => { node.receipt.logs[0].blockNumber = hex(HEIGHT + 1n); }]
  ]) run(label + " disqualifies the provider", async () => {
    const pair = equalPair();
    mutate(pair[1]);
    const {result} = await verify(network, pair);
    assert.equal(result.verdict, "unavailable");
  });

  for (const reverse of [false, true]) run(
    `different finalized heights agree at the minimum anchor (${reverse ? "higher first" : "lower first"})`,
    async () => {
      const pair = staggeredPair();
      if (reverse) pair.reverse();
      const {result, calls} = await verify(network, pair);
      assertSettled(result, network);
      const higherProvider = PROVIDERS[reverse ? 0 : 1];
      assert.ok(calls.some(call => call.url === higherProvider &&
        call.method === "eth_getBlockByNumber" && BigInt(call.params[0] === "finalized" ? -1 : call.params[0]) === FINALIZED),
      "the higher finalized node must supply a header at the lower finalized height");
    });

  run("different finalized heights with conflicting minimum anchors are contradictory", async () => {
    const pair = staggeredPair();
    pair[1].blocks[hex(FINALIZED)].hash = OTHER_HASH;
    const {result} = await verify(network, pair);
    assertContradictory(result);
  });

  for (const [label, mutate] of [
    ["missing common anchor", node => { delete node.blocks[hex(FINALIZED)]; }],
    ["wrong common anchor height", node => { node.blocks[hex(FINALIZED)].number = hex(FINALIZED + 1n); }],
    ["missing common anchor number", node => { delete node.blocks[hex(FINALIZED)].number; }],
    ["missing common anchor hash", node => { delete node.blocks[hex(FINALIZED)].hash; }],
    ["malformed common anchor hash", node => { node.blocks[hex(FINALIZED)].hash = "0x1234"; }],
    ["zero common anchor hash", node => { node.blocks[hex(FINALIZED)].hash = ZERO_HASH; }],
    ["unreachable common anchor", node => { node.blockErrors = [hex(FINALIZED)]; }]
  ]) run(label + " cannot settle", async () => {
    const pair = staggeredPair();
    mutate(pair[1]);
    const {result} = await verify(network, pair);
    assert.equal(result.verdict, "unavailable");
  });

  run("a finalized tip conflicting with the receipt canonical hash is contradictory", async () => {
    const pair = [observer(network, {finalizedHeight: HEIGHT}), observer(network, {finalizedHeight: HEIGHT})];
    const {result} = await verify(network, pair);
    assert.equal(result.verdict, "contradictory");
    assert.deepEqual(result.observations, PROVIDERS.map(provider => ({provider, verdict: "contradictory"})));
  });

  run("a valid finalized tip exactly at receipt height settles", async () => {
    const pair = [observer(network, {finalizedHeight: HEIGHT, finalizedHash: RECEIPT_HASH}),
      observer(network, {finalizedHeight: HEIGHT, finalizedHash: RECEIPT_HASH})];
    const {result} = await verify(network, pair);
    assertSettled(result, network, {finalizedHeight: HEIGHT});
  });

  run("finalized height below the receipt remains pending", async () => {
    const pair = [observer(network, {finalizedHeight: HEIGHT - 1n}),
      observer(network, {finalizedHeight: HEIGHT - 1n})];
    const {result} = await verify(network, pair);
    assert.equal(result.verdict, "pending");
  });

  run("pending versus settled is contradictory", async () => {
    const {result} = await verify(network, [observer(network, {finalizedHeight: HEIGHT - 1n}), observer(network)]);
    assert.equal(result.verdict, "contradictory");
    assert.deepEqual(result.observations, [
      {provider: PROVIDERS[0], verdict: "pending"}, {provider: PROVIDERS[1], verdict: "settled"}
    ]);
  });

  run("an unreachable node cannot provide a second vote", async () => {
    const pair = equalPair();
    pair[1].offline = true;
    const {result} = await verify(network, pair);
    assert.equal(result.verdict, "unavailable");
  });

  run("two unreachable nodes return unavailable", async () => {
    const pair = equalPair();
    pair.forEach(node => { node.offline = true; });
    const {result} = await verify(network, pair);
    assert.equal(result.verdict, "unavailable");
  });

  run("case-equivalent hashes agree and public evidence is normalized", async () => {
    const pair = equalPair();
    const node = pair[1];
    node.tx.hash = upper(node.tx.hash);
    node.tx.blockHash = upper(node.tx.blockHash);
    node.receipt.transactionHash = upper(node.receipt.transactionHash);
    node.receipt.blockHash = upper(node.receipt.blockHash);
    node.blocks[hex(HEIGHT)].hash = upper(node.blocks[hex(HEIGHT)].hash);
    node.finalized.hash = upper(node.finalized.hash);
    for (const log of node.receipt.logs) {
      log.transactionHash = upper(log.transactionHash);
      log.blockHash = upper(log.blockHash);
    }
    const {result} = await verify(network, pair);
    assertSettled(result, network);
  });

  for (const [label, number] of [["missing", undefined], ["invalid", "200"]])
    run(`${label} finalized number cannot count as a vote`, async () => {
      const pair = equalPair();
      if (number === undefined) delete pair[1].finalized.number;
      else pair[1].finalized.number = number;
      const {result} = await verify(network, pair);
      assert.equal(result.verdict, "unavailable");
    });

  run("a common finalized anchor at receipt height can settle", async () => {
    const pair = [observer(network, {finalizedHeight: HEIGHT, finalizedHash: RECEIPT_HASH}),
      observer(network, {finalizedHeight: LATER, finalizedHash: LATER_HASH})];
    const {result} = await verify(network, pair);
    assertSettled(result, network, {finalizedHeight: HEIGHT});
  });

  run("finalized heights above the safe integer limit retain exact binding", async () => {
    const lower = 9007199254740993n, higher = lower + 2n;
    const pair = [observer(network, {finalizedHeight: lower}),
      observer(network, {finalizedHeight: higher, finalizedHash: LATER_HASH})];
    pair[1].blocks[hex(lower)] = header(lower, FINALIZED_HASH);
    const {result, calls} = await verify(network, pair);
    assertSettled(result, network, {finalizedHeight: lower});
    assert.ok(calls.some(call => call.url === PROVIDERS[1] &&
      call.method === "eth_getBlockByNumber" && call.params[0] === hex(lower)),
    "common anchor requests must not round the minimum finalized height");
  });

  for (const invalid of ["offline", "missing finalized hash"])
    run(`a provider that is ${invalid} can be replaced by two valid observers`, async () => {
      const pair = [observer(network), observer(network), observer(network)];
      if (invalid === "offline") pair[0].offline = true;
      else delete pair[0].finalized.hash;
      const providers = [...PROVIDERS, "https://rpc-c.example"];
      const {result} = await verify(network, pair, {providers});
      assertSettled(result, network, {providers: providers.slice(1)});
    });

  run("a third same-batch observer with a conflicting finalized hash cannot be ignored", async () => {
    const nodes = [...equalPair(), observer(network, {finalizedHash: OTHER_HASH})];
    const providers = [...PROVIDERS, "https://rpc-c.example"];
    const {result, logs} = await verify(network, nodes, {providers, concurrency: 3});
    assert.equal(result.verdict, "contradictory");
    assert.deepEqual(result.observations, providers.map(provider => ({provider, verdict: "settled"})));
    assert.equal(logs[0].providers.filter(node => node.outcome === "ok").length, 3,
      "the conflicting third observer completed in the same batch");
  });

  run("a third same-batch observer with a conflicting common anchor cannot be ignored", async () => {
    const nodes = [...equalPair(), observer(network, {finalizedHeight: LATER, finalizedHash: LATER_HASH})];
    nodes[2].blocks[hex(FINALIZED)].hash = OTHER_HASH;
    const providers = [...PROVIDERS, "https://rpc-c.example"];
    const {result, logs} = await verify(network, nodes, {providers, concurrency: 3});
    assert.equal(result.verdict, "contradictory");
    assert.deepEqual(result.observations, providers.map(provider => ({provider, verdict: "settled"})));
    assert.equal(logs[0].providers.filter(node => node.outcome === "ok").length, 3);
  });

  run("three same-batch finalized heights agree after two common-anchor lookups", async () => {
    const nodes = [...staggeredPair(), observer(network, {finalizedHeight: 240n, finalizedHash: hash("ad")})];
    const providers = [...PROVIDERS, "https://rpc-c.example"];
    const {result, calls, logs} = await verify(network, nodes, {providers, concurrency: 3});
    assertSettled(result, network);
    assert.equal(logs[0].providers.filter(node => node.outcome === "ok").length, 3);
    const anchorCalls = calls.filter(call => call.method === "eth_getBlockByNumber" && call.params[0] === hex(FINALIZED));
    assert.deepEqual(anchorCalls.map(call => call.url).sort(), providers.slice(1).sort(),
      "both higher observers must corroborate the lowest finalized header");
  });

  for (const limit of ["budget", "timeout"])
    run(`a hanging common-anchor request is bounded by the ${limit}`, async () => {
      const nodes = staggeredPair();
      nodes[1].blockHangs = [hex(FINALIZED)];
      const limits = limit === "budget"
        ? {budgetMs: 50, timeoutMs: 5000}
        : {budgetMs: 5000, timeoutMs: 50};
      const started = performance.now();
      const {result, calls} = await verify(network, nodes, limits);
      const elapsed = performance.now() - started;
      assert.equal(result.verdict, "unavailable");
      assert.ok(elapsed < 1500, `hanging anchor exceeded its bounded wait: ${elapsed} ms`);
      const anchorCalls = calls.filter(call => call.url === PROVIDERS[1] &&
        call.method === "eth_getBlockByNumber" && call.params[0] === hex(FINALIZED));
      assert.equal(anchorCalls.length, 1, "do not retry or replace the selected common-anchor observer");
      assert.equal(anchorCalls[0].signal.aborted, true, "abort the hanging common-anchor request");
    });

  // A failure to observe execution or agree on facts is not proof of non-payment.
  const rejectedNode = (node, cause) => {
    if (cause === "reverted") {
      node.receipt.status = "0x0";
      node.receipt.logs = [];
    } else {
      node.receipt.logs[0].data = "0x" + (999n).toString(16).padStart(64, "0");
    }
    return node;
  };
  const assertRejectedConflict = result => {
    assert.equal(result.verdict, "contradictory");
    assert.equal(result.facilitatorClaimContradicted, false);
    assert.deepEqual(result.observations, PROVIDERS.map(provider => ({provider, verdict: "rejected"})));
  };

  for (const [label, value] of [
    ["missing", undefined], ["null", null], ["0x2", "0x2"],
    ["string 1", "1"], ["false", false]
  ]) for (const peer of ["unknown", "reverted", "settled"])
    run(`unknown status: ${label} with a ${peer} peer is unavailable without contradicting success`, async () => {
      const nodes = equalPair();
      for (const node of peer === "unknown" ? nodes : [nodes[0]]) {
        if (value === undefined) delete node.receipt.status;
        else node.receipt.status = value;
      }
      if (peer === "reverted") rejectedNode(nodes[1], "reverted");
      const {result, logs} = await verify(network, nodes);
      assert.equal(result.verdict, "unavailable");
      assert.equal(result.facilitatorClaimContradicted, false);
      assert.equal(logs[0].facilitatorClaimContradicted, false);
    });

  for (const staggered of [false, true]) {
    const finality = staggered ? "matching common anchor" : "same finalized header";
    const pairForRejection = cause => (staggered ? staggeredPair() : equalPair())
      .map(node => rejectedNode(node, cause));

    for (const cause of ["reverted", "wrong amount"]) {
      run(`rejected facts: matching ${cause} with ${finality} is still rejected`, async () => {
        const {result, calls} = await verify(network, pairForRejection(cause));
        assert.equal(result.verdict, "rejected");
        assert.equal(result.facilitatorClaimContradicted, true);
        assert.equal(Object.hasOwn(result, "observations"), false);
        if (staggered) assert.ok(calls.some(call => call.url === PROVIDERS[1] &&
          call.method === "eth_getBlockByNumber" && call.params[0] === hex(FINALIZED)),
        "agreeing rejected facts still require the common finalized anchor");
      });

      for (const identity of ["height", "hash", "height and hash"])
        run(`rejected facts: ${cause} receipt ${identity} conflict with ${finality} is contradictory`, async () => {
          const nodes = pairForRejection(cause);
          const second = observer(network, {
            receiptHeight: identity.includes("height") ? HEIGHT + 1n : HEIGHT,
            receiptHash: identity.includes("hash") ? OTHER_HASH : RECEIPT_HASH,
            ...(staggered ? {finalizedHeight: LATER, finalizedHash: LATER_HASH} : {})
          });
          // Each provider is internally consistent; only their receipt identities differ.
          nodes[1] = rejectedNode(second, cause);
          const {result} = await verify(network, nodes);
          assertRejectedConflict(result);
        });
    }

    for (const reverse of [false, true])
      run(`rejected facts: reverted versus wrong amount with ${finality} is contradictory (${reverse ? "amount first" : "revert first"})`, async () => {
        const nodes = pairForRejection("wrong amount");
        rejectedNode(nodes[reverse ? 1 : 0], "reverted");
        const {result} = await verify(network, nodes);
        assertRejectedConflict(result);
      });

    run(`rejected facts: different senders at the same wrong amount with ${finality} are contradictory`, async () => {
      const nodes = pairForRejection("wrong amount");
      nodes[1].receipt.logs[0].topics[1] = topicAddress("0x" + "33".repeat(20));
      // Omit payer in both the expectation and claim so both transfers actually match.
      const {result} = await verify(network, nodes, {payer: null});
      assertRejectedConflict(result);
    });

    run(`rejected facts: different matching event positions at the same wrong amount with ${finality} are contradictory`, async () => {
      const nodes = pairForRejection("wrong amount");
      nodes[1].receipt.logs[0].logIndex = "0xb";
      const {result} = await verify(network, nodes);
      assertRejectedConflict(result);
    });

    run(`rejected facts: equivalent normalized matching events with ${finality} stay rejected`, async () => {
      const nodes = pairForRejection("wrong amount");
      const log = nodes[1].receipt.logs[0];
      log.logIndex = "0x0A";
      log.transactionHash = upper(log.transactionHash);
      log.blockHash = upper(log.blockHash);
      log.data = upper(log.data);
      const {result} = await verify(network, nodes);
      assert.equal(result.verdict, "rejected");
      assert.equal(result.facilitatorClaimContradicted, true);
    });
  }

  // A lower third observer must not replace the original pair's finalized anchor.
  for (const amount of [1000n, 999n])
    for (const reverse of [false, true])
      for (const conflict of [true, false])
        for (const count of [2, 3])
          run(`original pair anchor: amount ${amount}, ${reverse ? "B220/A210" : "A210/B220"}, ${conflict ? "conflict" : "valid control"}, ${count === 3 ? "with lower C200" : "pair alone"}`, async () => {
            const pairHeight = 210n, pairHash = hash("ad");
            const a = observer(network, {finalizedHeight: pairHeight, finalizedHash: pairHash});
            const b = observer(network, {finalizedHeight: LATER, finalizedHash: LATER_HASH});
            const c = observer(network);
            a.blocks[hex(pairHeight)] = header(pairHeight, pairHash);
            b.blocks[hex(pairHeight)] = header(pairHeight, conflict ? OTHER_HASH : pairHash);
            // Every observer agrees at 200 and on the complete receipt and transfer.
            // Only A/B's canonical identities at 210 can expose the disagreement.
            const nodes = reverse ? [b, a] : [a, b];
            const providers = count === 3 ? [...PROVIDERS, "https://rpc-c.example"] : PROVIDERS;
            if (count === 3) nodes.push(c);
            for (const node of nodes)
              node.receipt.logs[0].data = "0x" + amount.toString(16).padStart(64, "0");
            const {result, calls, logs} = await verify(network, nodes, {providers, concurrency: count});
            assert.equal(logs[0].providers.filter(node => node.outcome === "ok").length, count,
              "all observers must complete in the same decision batch");
            if (conflict) {
              assert.equal(result.verdict, "contradictory",
                "adding a lower observer must preserve the original pair's contradiction");
              assert.equal(result.facilitatorClaimContradicted, false);
              assert.equal(logs[0].facilitatorClaimContradicted, false);
              assert.deepEqual(result.observations, providers.map(provider => ({
                provider, verdict: amount === 1000n ? "settled" : "rejected"
              })));
            } else if (amount === 1000n) {
              assertSettled(result, network, {finalizedHeight: pairHeight});
              assert.deepEqual(logs[0].quorum, PROVIDERS);
            } else {
              assert.equal(result.verdict, "rejected");
              assert.equal(result.facilitatorClaimContradicted, true);
              assert.equal(logs[0].facilitatorClaimContradicted, true);
            }
            const anchors = calls.filter(call => call.method === "eth_getBlockByNumber" &&
              call.params[0] !== "finalized" && call.params[0] !== hex(HEIGHT));
            assert.deepEqual(anchors[0] && {url: anchors[0].url, params: anchors[0].params}, {
              url: PROVIDERS[reverse ? 0 : 1], params: [hex(pairHeight), false]
            }, "verify the original pair at 210 before connecting any lower third observer");
            assert.equal(anchors.length, conflict || count === 2 ? 1 : 2,
              "stop on the original pair's conflict; otherwise use at most two anchor queries");
          });
}
