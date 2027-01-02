// Node.js 20+, zero dependencies, wallet, signature, registration or payment.
// Deterministic offline 6-chain Circle-native USDC x402 verification demo.
// The default run injects a synthetic two-node RPC fetcher, so it never reaches the network.
// Run: node examples/multichain-replay.mjs
// Optional read-only public-RPC check (Base Sepolia, Polygon PoS, Arbitrum One):
//   node examples/multichain-replay.mjs --live
import { pathToFileURL } from "node:url";
import { verifySettlement, NETWORKS, TRANSFER_TOPIC } from "../src/x402-settlement.mjs";

export const MULTICHAIN_NETWORKS = Object.freeze([
  "eip155:8453", "eip155:84532", "eip155:137", "eip155:42161", "eip155:10", "eip155:1",
]);

// Only the Circle-native USDC contract counts on each chain (see NETWORKS[network].usdc).
// These bridged USDC.e contracts exist on Polygon PoS, Arbitrum One and OP Mainnet; a
// transfer from them is observed on chain and then ignored, so the verdict is "rejected".
export const BRIDGED_USDC_E = Object.freeze({
  "eip155:137": "0x2791bca1f2de4661ed88a30c99a7a9449aa84174",
  "eip155:42161": "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8",
  "eip155:10": "0x7f5c764cbc14f9669b88837ca1490cca17c31607",
});

export const MOCK_PROVIDERS = Object.freeze(["https://rpc-a.example", "https://rpc-b.example"]);
export const PAY_TO = "0x000000000000000000000000000000000000dEaD";
export const PAYER = "0x5c2ff2126359b7acdd73b49b744508d4672875af";
export const TX_HASH = "0x" + "ab".repeat(32);

const BLOCK_HASH = "0x" + "cd".repeat(32);
const FINALIZED_HASH = "0x" + "ef".repeat(32);
const LATER_FINALIZED_HASH = "0x" + "42".repeat(32);
const OTHER_HASH = "0x" + "99".repeat(32);

export const hex = value => "0x" + BigInt(value).toString(16);
export const topicAddress = address => "0x" + "0".repeat(24) + address.slice(2).toLowerCase();
const short = value => (typeof value === "string" && value.length > 12
  ? `${value.slice(0, 6)}…${value.slice(-4)}` : String(value ?? "-"));

/* One synthetic Circle USDC Transfer log, shaped like the real FiatTokenV2 event. */
export function transferLog({
  token, from = PAYER, to = PAY_TO, amount = "1000",
  txHash = TX_HASH, blockHash = BLOCK_HASH, blockNumber = 100, logIndex = "0x0",
}) {
  return {
    address: token,
    topics: [TRANSFER_TOPIC, topicAddress(from), topicAddress(to)],
    data: "0x" + BigInt(amount).toString(16).padStart(64, "0"),
    transactionHash: txHash,
    blockHash,
    blockNumber: hex(blockNumber),
    logIndex,
    removed: false,
  };
}

/* One synthetic provider's view of a chain: receipt block, finalized head and any
 * canonical headers served for a common-finality anchor lookup (hex height -> hash). */
export function mockNode({
  network,
  token = NETWORKS[network].usdc,
  amount = "1000",
  from = PAYER,
  to = PAY_TO,
  txHash = TX_HASH,
  height = 100,
  blockHash = BLOCK_HASH,
  timestamp = Math.floor(Date.now() / 1000) - 600,
  finalizedHeight = 200,
  finalizedHash = FINALIZED_HASH,
  anchors = {},
  status = "0x1",
  extraLogs = [],
} = {}) {
  return {
    chainId: NETWORKS[network].chainId,
    txHash,
    height,
    blockHash,
    timestamp,
    finalizedHeight,
    finalizedHash,
    anchors,
    status,
    logs: [
      transferLog({ token, from, to, amount, txHash, blockHash, blockNumber: height }),
      ...extraLogs,
    ],
  };
}

/* Resolve one JSON-RPC request against a synthetic node. */
export function mockRpcResult(node, method, params) {
  switch (method) {
    case "eth_chainId":
      return hex(node.chainId);
    case "eth_getTransactionByHash":
      return { hash: node.txHash, blockHash: node.blockHash, blockNumber: hex(node.height) };
    case "eth_getTransactionReceipt":
      return {
        transactionHash: node.txHash, blockHash: node.blockHash, blockNumber: hex(node.height),
        status: node.status, logs: node.logs,
      };
    case "eth_getBlockByNumber": {
      const tag = params[0];
      if (tag === "finalized") return { number: hex(node.finalizedHeight), hash: node.finalizedHash };
      const height = Number(BigInt(tag));
      if (height === node.height) {
        return { number: hex(height), hash: node.blockHash, timestamp: hex(node.timestamp) };
      }
      if (Object.hasOwn(node.anchors, tag)) {
        return { number: tag, hash: node.anchors[tag], timestamp: hex(node.timestamp) };
      }
      return null;
    }
    default:
      throw new Error("Unexpected RPC method: " + method);
  }
}

/* An injected fetcher serving synthetic JSON-RPC responses for known provider URLs. */
export function mockFetcher(nodesByUrl) {
  return async (url, init) => {
    const node = nodesByUrl[url];
    if (!node) return { ok: false, status: 503, json: async () => ({}) };
    const { method, params } = JSON.parse(init.body);
    const result = mockRpcResult(node, method, params);
    return { ok: true, status: 200, json: async () => ({ jsonrpc: "2.0", id: 1, result }) };
  };
}

/* Run verifySettlement against two synthetic providers (distinct HTTPS hostnames). */
export async function verifyWithMock(nodeA, nodeB, input) {
  const fetcher = mockFetcher({ [MOCK_PROVIDERS[0]]: nodeA, [MOCK_PROVIDERS[1]]: nodeB });
  return verifySettlement(input, { fetcher, providers: [...MOCK_PROVIDERS], log: () => {} });
}

/* 1. Each of the six networks settles on its Circle-native USDC contract. */
export async function settleScenario(network) {
  const node = mockNode({ network });
  return verifyWithMock(node, node, { expected: { network, payTo: PAY_TO, amount: "1000" }, transaction: TX_HASH });
}

/* 2. A bridged USDC.e transfer on Polygon / Arbitrum / OP Mainnet is rejected. */
export async function bridgedScenario(network) {
  const node = mockNode({ network, token: BRIDGED_USDC_E[network] });
  return verifyWithMock(node, node, { expected: { network, payTo: PAY_TO, amount: "1000" }, transaction: TX_HASH });
}

/* 3. Expected 1001 atomic units, finalized transfer observed as 1000 -> rejected. */
export async function amountMismatchScenario(network = "eip155:8453") {
  const node = mockNode({ network, amount: "1000" });
  return verifyWithMock(node, node, { expected: { network, payTo: PAY_TO, amount: "1001" }, transaction: TX_HASH });
}

/* 4. Different finalized heights: the higher observer must serve the same canonical
 * block at the lower finalized height. Matching anchor -> settled, finalizedHeight is
 * the lower height; mismatching anchor -> contradictory. */
export async function commonAnchorScenario({ mismatch = false } = {}) {
  const network = "eip155:137";
  const sharedTimestamp = Math.floor(Date.now() / 1000) - 600;
  const lower = mockNode({ network, timestamp: sharedTimestamp, finalizedHeight: 200, finalizedHash: FINALIZED_HASH });
  const higher = mockNode({
    network,
    timestamp: sharedTimestamp,
    finalizedHeight: 220,
    finalizedHash: LATER_FINALIZED_HASH,
    anchors: { [hex(200)]: mismatch ? OTHER_HASH : FINALIZED_HASH },
  });
  return verifyWithMock(lower, higher, { expected: { network, payTo: PAY_TO, amount: "1000" }, transaction: TX_HASH });
}

// Public historical finalized Circle-native USDC transfers for the optional --live check.
// Third-party chain activity — NOT x402 payments, new payments or customer orders.
export const LIVE_SAMPLES = Object.freeze([
  Object.freeze({
    network: "eip155:84532",
    label: "Base Sepolia",
    transaction: "0x6bfdb4197b545999a38e90e02370c69d85d351f2e6fb558a0cc9a4e3c7336eec",
    expected: Object.freeze({
      network: "eip155:84532",
      payTo: "0x000000000000000000000000000000000000dEaD",
      amount: "1000",
      payer: "0x5c2ff2126359b7acdd73b49b744508d4672875af",
      authorizationNonce: "0x5407983eab22706a4724b8e9b1eae89225404a3fb2f39eb1b169aa2833502863",
    }),
  }),
  Object.freeze({
    network: "eip155:137",
    label: "Polygon PoS",
    transaction: "0xa292e0bcaade6b25672ff22def9b23d62dac0b4d3218138e673214071e64c4cc",
    expected: Object.freeze({
      network: "eip155:137",
      payTo: "0x708ac5be34dd9d0e664faec8241aa619e2694276",
      amount: "49360430",
      payer: "0xa4d8c89f0c20efbe54cba9e7e7a7e509056228d9",
    }),
  }),
  Object.freeze({
    network: "eip155:42161",
    label: "Arbitrum One",
    transaction: "0x34244646e2bd45b8f8af5f91973772144a8acab2174b91970aa971f7be3c0c55",
    expected: Object.freeze({
      network: "eip155:42161",
      payTo: "0x360e68faccca8ca495c1b759fd9eee466db9fb32",
      amount: "87345230",
      payer: "0x6e4e26a42ecbd387afedb986f9588f408143df45",
    }),
  }),
]);

/* Offline replay: prints one PASS/FAIL line per check and a final summary. Returns
 * true only when every expected outcome matched. `settle` is injectable for tests. */
export async function runReplay({ write = console.log, settle = settleScenario } = {}) {
  const checks = [];
  const note = (name, matched, line) => {
    checks.push(matched);
    write(`${matched ? "PASS" : "FAIL"}  ${name.padEnd(30)} ${line}`);
  };

  for (const network of MULTICHAIN_NETWORKS) {
    const result = await settle(network);
    const e = result.evidence;
    const matched = result.verdict === "settled"
      && result.network === network
      && result.boundBy === "amount-only"
      && e?.token === NETWORKS[network].usdc
      && e?.amount === "1000"
      && e?.to === PAY_TO.toLowerCase()
      && e?.from === PAYER
      && BigInt(e.finalizedHeight) >= BigInt(e.blockNumber);
    note(`settle ${network}`, matched,
      `verdict=${result.verdict} token=${short(e?.token)} finalizedHeight=${e?.finalizedHeight ?? "-"}`);
  }

  for (const network of Object.keys(BRIDGED_USDC_E)) {
    const result = await bridgedScenario(network);
    const matched = result.verdict === "rejected"
      && result.reason === "No Circle USDC transfer to payTo in this transaction."
      && result.evidence === undefined
      && result.boundBy === undefined;
    note(`bridged-usdce ${network}`, matched,
      `verdict=${result.verdict} token=${short(BRIDGED_USDC_E[network])} reason="${result.reason}"`);
  }

  const mismatch = await amountMismatchScenario();
  const mismatchMatched = mismatch.verdict === "rejected"
    && mismatch.reason === "Transferred 1000 units, less than the expected 1001."
    && mismatch.evidence === undefined
    && mismatch.boundBy === undefined;
  note("amount-mismatch", mismatchMatched,
    `verdict=${mismatch.verdict} observed=1000 expected=1001 reason="${mismatch.reason}"`);

  const anchored = await commonAnchorScenario();
  const anchorMatched = anchored.verdict === "settled"
    && anchored.evidence?.finalizedHeight === "200"
    && anchored.evidence?.providers?.[0] === MOCK_PROVIDERS[0]
    && anchored.evidence?.providers?.[1] === MOCK_PROVIDERS[1];
  note("finalized-anchor", anchorMatched,
    `verdict=${anchored.verdict} nodes=200/220 finalizedHeight=${anchored.evidence?.finalizedHeight ?? "-"}`);

  const disagreed = await commonAnchorScenario({ mismatch: true });
  const anchorMismatchMatched = disagreed.verdict === "contradictory"
    && disagreed.reason === "Independent nodes disagree; try again."
    && Array.isArray(disagreed.observations)
    && disagreed.observations.length === 2
    && disagreed.observations.every(o => o.verdict === "settled");
  note("finalized-anchor-mismatch", anchorMismatchMatched,
    `verdict=${disagreed.verdict} reason="${disagreed.reason}"`);

  const passed = checks.filter(Boolean).length;
  write(`${passed}/${checks.length} checks passed`);
  return passed === checks.length;
}

/* Optional live check: read-only public-RPC verification against the default provider
 * pools for Base Sepolia, Polygon PoS and Arbitrum One. settled = PASS; pending /
 * unavailable / contradictory are environmental (inconclusive, not failed payment);
 * rejected = FAIL. No wallet, keys, signature or payment is involved. */
export async function runLive({ fetcher = (...args) => globalThis.fetch(...args), write = console.log } = {}) {
  let failed = false;
  let settledCount = 0;
  for (const sample of LIVE_SAMPLES) {
    let result;
    try {
      result = await verifySettlement(
        { expected: sample.expected, transaction: sample.transaction },
        { fetcher, log: () => {} }
      );
    } catch (error) {
      failed = true;
      write(`FAIL  ${sample.label}: ${error?.message || "request failed"}`);
      continue;
    }
    if (result.verdict === "settled" && result.network === sample.network
        && result.evidence?.token === NETWORKS[sample.network].usdc
        && result.evidence?.amount === sample.expected.amount) {
      settledCount++;
      write(`PASS  ${sample.label}: settled finalizedHeight=${result.evidence.finalizedHeight} providers=${result.evidence.providers.length}`);
    } else if (result.verdict === "rejected") {
      failed = true;
      write(`FAIL  ${sample.label}: rejected reason="${result.reason}"`);
    } else {
      write(`INCONCLUSIVE  ${sample.label}: verdict=${result.verdict} reason="${result.reason ?? ""}"`);
    }
  }
  write(`live check: ${settledCount}/${LIVE_SAMPLES.length} settled, hard failures: ${failed ? "yes" : "no"}`);
  return !failed;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const live = process.argv.includes("--live");
  process.exitCode = await (live ? runLive() : runReplay()) ? 0 : 1;
}
