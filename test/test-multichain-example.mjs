import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  MULTICHAIN_NETWORKS,
  BRIDGED_USDC_E,
  MOCK_PROVIDERS,
  PAY_TO,
  PAYER,
  TX_HASH,
  hex,
  topicAddress,
  transferLog,
  mockNode,
  mockRpcResult,
  mockFetcher,
  verifyWithMock,
  settleScenario,
  bridgedScenario,
  amountMismatchScenario,
  commonAnchorScenario,
  LIVE_SAMPLES,
  runReplay,
  runLive,
} from "../examples/multichain-replay.mjs";
import { verifySettlement, NETWORKS, AUTHORIZATION_USED_TOPIC } from "../src/x402-settlement.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const BLOCK_HASH = "0x" + "cd".repeat(32);

test("registry: exactly the six supported Circle-native EVM networks, each with a distinct Circle USDC contract", () => {
  assert.deepEqual([...MULTICHAIN_NETWORKS].sort(), [
    "eip155:1", "eip155:10", "eip155:137", "eip155:42161", "eip155:8453", "eip155:84532",
  ]);
  assert.equal(MULTICHAIN_NETWORKS.length, 6);
  const native = new Set(MULTICHAIN_NETWORKS.map(n => NETWORKS[n].usdc));
  assert.equal(native.size, 6, "each network maps to its own Circle-native USDC contract");
  for (const network of MULTICHAIN_NETWORKS) {
    assert.equal(NETWORKS[network].usdc.length, 42);
    assert.match(NETWORKS[network].usdc, /^0x[0-9a-fA-F]{40}$/);
  }
  // Bridged USDC.e is only present on chains that have one.
  assert.deepEqual(Object.keys(BRIDGED_USDC_E).sort(), ["eip155:10", "eip155:137", "eip155:42161"]);
  for (const [network, bridged] of Object.entries(BRIDGED_USDC_E)) {
    assert.notEqual(bridged.toLowerCase(), NETWORKS[network].usdc.toLowerCase(),
      `${network} bridged USDC.e must differ from the native contract`);
  }
});

test("mock helpers: distinct HTTPS provider pool and synthesized topics/blocks", async () => {
  assert.equal(MOCK_PROVIDERS.length, 2);
  assert.equal(new Set(MOCK_PROVIDERS.map(u => new URL(u).hostname)).size, 2);
  assert.equal(topicAddress(PAYER), "0x" + "0".repeat(24) + PAYER.slice(2).toLowerCase());
  assert.match(transferLog({ token: NETWORKS["eip155:137"].usdc }).topics[0], /^0x[0-9a-f]{64}$/);
  const node = mockNode({ network: "eip155:137" });
  assert.equal(mockRpcResult(node, "eth_chainId", []), hex(NETWORKS["eip155:137"].chainId));
  assert.equal(mockRpcResult(node, "eth_getTransactionReceipt", []).logs.length, 1);
  assert.deepEqual(mockRpcResult(node, "eth_getBlockByNumber", ["finalized"]), {
    number: hex(200), hash: "0x" + "ef".repeat(32),
  });
  const fetcher = mockFetcher({ [MOCK_PROVIDERS[0]]: node });
  const res = await fetcher(MOCK_PROVIDERS[0], {
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
  });
  assert.equal(res.ok, true);
  assert.equal((await res.json()).result, hex(NETWORKS["eip155:137"].chainId));
});

test("verifyWithMock: two synthetic providers settle with the expected evidence", async () => {
  const node = mockNode({ network: "eip155:137" });
  const result = await verifyWithMock(node, node, {
    expected: { network: "eip155:137", payTo: PAY_TO, amount: "1000" },
    transaction: TX_HASH,
  });
  assert.equal(result.verdict, "settled");
  assert.equal(result.network, "eip155:137");
  assert.equal(result.boundBy, "amount-only");
  assert.deepEqual(result.evidence, {
    transaction: TX_HASH, blockNumber: "100", blockHash: "0x" + "cd".repeat(32),
    blockTimestamp: node.timestamp.toString(), token: NETWORKS["eip155:137"].usdc,
    from: PAYER, to: PAY_TO.toLowerCase(), amount: "1000", logIndex: "0x0",
    finalizedHeight: "200", providers: [...MOCK_PROVIDERS],
  });
});

test("settleScenario: every one of the six networks settles on its Circle-native USDC", async () => {
  for (const network of MULTICHAIN_NETWORKS) {
    const result = await settleScenario(network);
    assert.equal(result.verdict, "settled", network);
    assert.equal(result.network, network, network);
    assert.equal(result.boundBy, "amount-only", network);
    assert.equal(result.evidence.token, NETWORKS[network].usdc, network);
    assert.equal(result.evidence.amount, "1000", network);
    assert.equal(result.evidence.to, PAY_TO.toLowerCase(), network);
    assert.equal(result.evidence.from, PAYER, network);
    assert.equal(BigInt(result.evidence.finalizedHeight) >= BigInt(result.evidence.blockNumber), true, network);
    assert.deepEqual(result.evidence.providers, [...MOCK_PROVIDERS], network);
    assert.equal(result.readOnly, true, network);
  }
});

test("bridgedScenario: bridged USDC.e is rejected with observed evidence and no settled binding", async () => {
  for (const network of Object.keys(BRIDGED_USDC_E)) {
    const result = await bridgedScenario(network);
    assert.equal(result.verdict, "rejected", network);
    assert.equal(result.reason, "No Circle USDC transfer to payTo in this transaction.", network);
    assert.equal(result.evidence, undefined, network);
    assert.equal(result.boundBy, undefined, network);
    assert.equal(result.facilitatorClaimContradicted, false, network);
  }
});

test("bridgedScenario: a bridged USDC.e transfer is ignored even when the amount and recipient match", async () => {
  for (const network of Object.keys(BRIDGED_USDC_E)) {
    const node = mockNode({ network, token: BRIDGED_USDC_E[network], amount: "1000", to: PAY_TO, from: PAYER });
    const result = await verifyWithMock(node, node, {
      expected: { network, payTo: PAY_TO, amount: "1000" },
      transaction: TX_HASH,
    });
    assert.equal(result.verdict, "rejected", network);
    assert.equal(result.evidence, undefined, network);
  }
});

test("amountMismatchScenario: observed 1000 against expected 1001 is rejected with the exact evidence", async () => {
  const result = await amountMismatchScenario("eip155:8453");
  assert.equal(result.verdict, "rejected");
  assert.equal(result.reason, "Transferred 1000 units, less than the expected 1001.");
  assert.equal(result.evidence, undefined, "rejected has no settled evidence object");
  assert.equal(result.boundBy, undefined);
  assert.equal(result.readOnly, true);
});

test("commonAnchorScenario: matching common-finality anchor across two different finalized heights settles", async () => {
  const result = await commonAnchorScenario();
  assert.equal(result.verdict, "settled");
  assert.equal(result.evidence.finalizedHeight, "200", "the quorum takes the lower finalized height");
  assert.equal(result.boundBy, "amount-only");
  assert.deepEqual(result.evidence.providers, [...MOCK_PROVIDERS]);
});

test("commonAnchorScenario: a mismatching common-finality anchor returns contradictory, not settled", async () => {
  const result = await commonAnchorScenario({ mismatch: true });
  assert.equal(result.verdict, "contradictory");
  assert.equal(result.reason, "Independent nodes disagree; try again.");
  assert.equal(result.evidence, undefined);
  assert.deepEqual(result.observations, [
    { provider: MOCK_PROVIDERS[0], verdict: "settled" },
    { provider: MOCK_PROVIDERS[1], verdict: "settled" },
  ]);
});

test("live samples: three public finalized Circle-native USDC fixtures with distinct networks and transactions", () => {
  assert.equal(LIVE_SAMPLES.length, 3);
  assert.deepEqual(LIVE_SAMPLES.map(s => s.network).sort(), ["eip155:137", "eip155:42161", "eip155:84532"]);
  const txs = new Set(LIVE_SAMPLES.map(s => s.transaction));
  assert.equal(txs.size, 3, "each sample carries a distinct transaction hash");
  for (const sample of LIVE_SAMPLES) {
    assert.match(sample.transaction, /^0x[0-9a-f]{64}$/);
    assert.equal(sample.expected.network, sample.network);
    assert.equal(typeof sample.expected.amount, "string");
    assert.match(sample.expected.amount, /^[1-9][0-9]{0,17}$/, "positive USDC atomic-unit string");
  }
});

test("runReplay: offline replay passes every expected check and returns true", async () => {
  const lines = [];
  const matched = await runReplay({ write: line => lines.push(line) });
  assert.equal(matched, true);
  assert.equal(lines.length, 13, "12 checks + final summary");
  assert.equal(lines.filter(l => l.startsWith("PASS  ")).length, 12);
  assert.equal(lines.filter(l => l.startsWith("FAIL  ")).length, 0);
  assert.match(lines.at(-1), /^12\/12 checks passed$/);
});

test("runReplay: a changed verdict is reported as FAIL and flips the summary to false", async () => {
  const lines = [];
  // Inject a settleScenario where Base Sepolia's finalized head lags behind the receipt:
  // exactly one check must flip from PASS to FAIL and the runner must return false.
  const network = "eip155:84532";
  const pending = async () => verifyWithMock(
    mockNode({ network, finalizedHeight: 99 }),
    mockNode({ network, finalizedHeight: 99 }),
    { expected: { network, payTo: PAY_TO, amount: "1000" }, transaction: TX_HASH }
  );
  assert.equal((await pending()).verdict, "pending", "precondition: unfinalized transfer is pending");
  const matched = await runReplay({
    write: line => lines.push(line),
    settle: net => (net === network ? pending() : settleScenario(net)),
  });
  assert.equal(matched, false);
  assert.equal(lines.filter(l => l.startsWith("FAIL  ")).length, 1);
  assert.match(lines[1], /^FAIL\s+settle eip155:84532\s+verdict=pending/);
  assert.match(lines.at(-1), /^11\/12 checks passed$/);
});

test("runReplay: the standalone script exits 0 offline with a 12/12 summary on stdout", async () => {
  const stdout = execFileSync(process.execPath, ["examples/multichain-replay.mjs"], {
    cwd: ROOT, encoding: "utf8", timeout: 60_000, stdio: ["ignore", "pipe", "pipe"],
  });
  assert.match(stdout, /12\/12 checks passed/);
  assert.equal(stdout.split("\n").filter(l => l.startsWith("FAIL")).length, 0);
});

test("runLive: an unreachable public RPC is inconclusive, never a hard failure", async () => {
  const lines = [];
  const ok = await runLive({
    write: line => lines.push(line),
    fetcher: async () => { throw new Error("Synthetic RPC unavailable"); },
  });
  assert.equal(ok, true, "environmental unavailability is not a failed payment");
  assert.equal(lines.filter(l => l.startsWith("FAIL  ")).length, 0);
  assert.match(lines.at(-1), /^live check: 0\/3 settled, hard failures: no$/);
});

test("runLive: a settled and a rejected live sample map to PASS and FAIL via the injected fetcher", async () => {
  // Feed verifySettlement synthetic JSON-RPC responses through the injected fetcher so the
  // live runner's decision logic is exercised offline against the real default provider URLs.
  const nodesByUrl = {};
  for (const sample of LIVE_SAMPLES) {
    const node = liveNode(sample);
    for (const url of NETWORKS[sample.network].providers) nodesByUrl[url] = node;
  }
  const lines = [];
  const ok = await runLive({ write: line => lines.push(line), fetcher: mockFetcher(nodesByUrl) });
  assert.equal(ok, true, "all three synthetic live samples settle");
  assert.equal(lines.filter(l => l.startsWith("PASS  ")).length, 3);
  assert.match(lines.at(-1), /^live check: 3\/3 settled, hard failures: no$/);

  // Break one sample: a Polygon transfer of 1000 units against the expected 49360430.
  const broken = { ...nodesByUrl };
  const polygonSample = LIVE_SAMPLES.find(s => s.network === "eip155:137");
  const rejectedNode = liveNode(polygonSample, { amount: "1000" });
  for (const url of NETWORKS["eip155:137"].providers) broken[url] = rejectedNode;
  const failLines = [];
  const failed = await runLive({ write: line => failLines.push(line), fetcher: mockFetcher(broken) });
  assert.equal(failed, false, "a rejected live sample is a hard failure");
  assert.match(failLines[1],
    /^FAIL  Polygon PoS: rejected reason="Transferred 1000 units, less than the expected 49360430\."/);
  assert.match(failLines.at(-1), /^live check: 2\/3 settled, hard failures: yes$/);
});

test("runLive: the Base Sepolia live fixture replays offline with its recorded authorization binding", async () => {
  const sample = LIVE_SAMPLES[0];
  const node = liveNode(sample);
  const fetcher = mockFetcher({
    [MOCK_PROVIDERS[0]]: node,
    [MOCK_PROVIDERS[1]]: node,
  });
  const result = await verifySettlement(
    { expected: sample.expected, transaction: sample.transaction },
    { fetcher, providers: [...MOCK_PROVIDERS], log: () => {} }
  );
  assert.equal(result.verdict, "settled");
  assert.equal(result.boundBy, "authorization");
  assert.equal(result.evidence.token, NETWORKS["eip155:84532"].usdc);
  assert.equal(result.evidence.amount, "1000");
  assert.equal(result.evidence.from, PAYER);
  assert.equal(result.evidence.to, PAY_TO.toLowerCase());
});

/* Build a synthetic node matching one LIVE_SAMPLES entry (terms + tx hash + any nonce log). */
function liveNode(sample, { amount = sample.expected.amount } = {}) {
  return mockNode({
    network: sample.network,
    amount,
    from: sample.expected.payer,
    to: sample.expected.payTo,
    txHash: sample.transaction,
    extraLogs: sample.expected.authorizationNonce ? [{
      address: NETWORKS[sample.network].usdc,
      topics: [AUTHORIZATION_USED_TOPIC, topicAddress(sample.expected.payer), sample.expected.authorizationNonce],
      data: "0x",
      transactionHash: sample.transaction,
      blockHash: BLOCK_HASH,
      blockNumber: hex(100),
      logIndex: "0x1",
      removed: false,
    }] : [],
  });
}
