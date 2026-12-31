// Node.js 20+, no dependencies, wallet, signature, registration or payment.
// Run: node examples/free-api-replay.mjs
import { setTimeout as wait } from "node:timers/promises";
import { pathToFileURL } from "node:url";

export const FREE_ENDPOINT = "https://api.usebiu.com/v1/x402/verify";

// Public historical Base Sepolia fixture; NOT a new payment or a customer order.
// Source: fixtures/conformance-v0.1.0.json, bound-by-authorization case.
export const SEPOLIA_SAMPLE = Object.freeze({
  network: "eip155:84532",
  transaction: "0x6bfdb4197b545999a38e90e02370c69d85d351f2e6fb558a0cc9a4e3c7336eec",
  payTo: "0x000000000000000000000000000000000000dEaD",
  amount: "1000",
  payer: "0x5c2ff2126359b7acdd73b49b744508d4672875af",
  authorizationNonce: "0x5407983eab22706a4724b8e9b1eae89225404a3fb2f39eb1b169aa2833502863",
});

const VERDICTS = new Set(["settled", "rejected", "pending", "unavailable", "contradictory"]);

// An illustrative HTTP call, not a payment executor, SDK or order/replay registry.
// HTTP 200 means the CHECK ran, not that the payment settled.
export async function verifyViaFreeApi(request, { fetcher = globalThis.fetch, timeoutMs = 20_000, retryRateLimit = false } = {}) {
  const observation = {
    checkedAt: new Date().toISOString(),
    endpoint: FREE_ENDPOINT,
    httpStatus: null,
    cfRay: null,
    retryAfter: null,
    scope: null,
  };
  try {
    const signal = AbortSignal.timeout(timeoutMs);
    const deadline = performance.now() + timeoutMs;
    const body = JSON.stringify(request); // Reuse exactly the same expected terms.
    const send = async () => {
      // A transport failure on retry has no HTTP status or headers of its own.
      Object.assign(observation, { httpStatus: null, cfRay: null, retryAfter: null, scope: null });
      const response = await fetcher(FREE_ENDPOINT, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body, redirect: "error", credentials: "omit", signal,
      });
      observation.httpStatus = response.status;
      observation.cfRay = response.headers.get("cf-ray");
      observation.retryAfter = response.headers.get("retry-after");
      if (response.status === 429) {
        let data;
        try { data = await response.json(); } catch { /* Non-BIU or malformed 429. */ }
        if (data?.ok === false && data.code === "RATE_LIMITED" && ["client", "edge"].includes(data.scope)) {
          observation.scope = data.scope;
        }
      }
      return response;
    };
    let response = await send();
    // Only the free, read-only BIU verifier can opt into one delayed retry.
    if (retryRateLimit === true && observation.scope && /^[0-9]{1,9}$/.test(observation.retryAfter)) {
      const delay = Number(observation.retryAfter) * 1000 + 1 + Math.floor(Math.random() * 250);
      if (delay < deadline - performance.now()) {
        await wait(delay, undefined, { signal });
        if (performance.now() < deadline && !signal.aborted) response = await send();
      }
    }
    if (response.status !== 200) {
      return { ...observation, status: "http-error", result: null,
        error: `HTTP ${response.status}: check not completed; this does not establish payment failure.` };
    }
    const result = await response.json();
    if (result?.ok !== true || result.schema !== "biu-x402-settlement/v1"
        || result.readOnly !== true || result.fundsMoved !== false || result.stored !== false
        || !VERDICTS.has(result.verdict)
        || (result.verdict === "settled" && !["authorization", "amount-only"].includes(result.boundBy))) {
      return { ...observation, status: "invalid-response", result: null,
        error: "Unexpected verifier envelope; keep payment status unknown." };
    }
    return { ...observation, status: "checked", result };
  } catch (error) {
    return { ...observation, status: "request-error", result: null,
      error: `${error?.name || "Error"}: check not completed; do not automatically pay or resubmit settlement.` };
  }
}

// Pin the recorded transfer, not the RPC providers or the advancing finalized tip.
// Keep these values local so a downloaded copy still runs without the fixture file.
const TRANSFER = {
  blockNumber: "76304540",
  blockHash: "0x908a847a45bc1a8e3ac3c39ab28f9d434fbda37c3a4a04fc4d9874047adf9c9b",
  blockTimestamp: "1798182776",
  token: "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
};

function hasProviderPair(providers) {
  if (!Array.isArray(providers)) return false;
  const hosts = new Set();
  for (const value of providers) {
    if (typeof value !== "string" || !URL.canParse(value)) return false;
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password) return false;
    hosts.add(url.hostname.replace(/\.$/, ""));
  }
  return hosts.size >= 2;
}

function matchesControl(result, expectedVerdict) {
  if (result.verdict !== expectedVerdict || result.network !== SEPOLIA_SAMPLE.network
      || result.transaction !== SEPOLIA_SAMPLE.transaction
      // Neither request includes a paymentResponse. Only contradictory verdicts carry observations.
      || result.facilitatorClaimedSuccess !== null || result.facilitatorClaimContradicted !== false
      || result.observations !== undefined) return false;
  if (expectedVerdict === "rejected") {
    // v1 gives the mismatch in reason only. A different rejection is inconclusive.
    return result.reason === "Transferred 1000 units, less than the expected 1001."
      && result.boundBy === undefined && result.evidence === undefined;
  }
  const e = result.evidence;
  return result.boundBy === "authorization" && e?.transaction === SEPOLIA_SAMPLE.transaction
    && e.from === SEPOLIA_SAMPLE.payer && e.to === SEPOLIA_SAMPLE.payTo.toLowerCase()
    && e.amount === SEPOLIA_SAMPLE.amount && e.token === TRANSFER.token
    && e.blockHash === TRANSFER.blockHash && e.blockNumber === TRANSFER.blockNumber
    && e.blockTimestamp === TRANSFER.blockTimestamp && ["0x25", "37", 37].includes(e.logIndex)
    && typeof e.finalizedHeight === "string" && /^[1-9][0-9]{0,19}$/.test(e.finalizedHeight)
    && BigInt(e.finalizedHeight) >= BigInt(TRANSFER.blockNumber) && hasProviderPair(e.providers);
}

export async function runReplay({ fetcher = globalThis.fetch, write = console.log } = {}) {
  let allMatched = true;
  for (const [name, amount, expectedVerdict] of [
    ["exact-amount", "1000", "settled"],
    ["amount-plus-one", "1001", "rejected"],
  ]) {
    const request = { ...SEPOLIA_SAMPLE, amount };
    const observation = await verifyViaFreeApi(request, { fetcher });
    const matched = observation.status === "checked" && matchesControl(observation.result, expectedVerdict);
    write(JSON.stringify({ case: name, request, expectedVerdict, matched, ...observation }));
    allMatched &&= matched;
    // Stop on HTTP/transport/schema failure. Do not compound a rate limit or outage.
    if (observation.status !== "checked") break;
  }
  return allMatched;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await runReplay() ? 0 : 1;
}
