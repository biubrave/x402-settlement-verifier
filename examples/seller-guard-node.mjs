// Node seller-side replay guard demo — zero dependencies, fully offline.
// No RPC, no wallet, no network, no signing. `syntheticVerify` stands in for a
// real verifier: use createLocalX402Verifier() or mode: "hosted" in production.
// Run: node examples/seller-guard-node.mjs
import { pathToFileURL } from "node:url";
import { createX402SellerGuard, createMemoryReplayStore } from "../src/x402-middleware.mjs";

const NETWORK = "eip155:8453";
const PAY_TO = "0x000000000000000000000000000000000000dEaD";
const AMOUNT = "1000"; // USDC atomic units ($0.001)
const GOOD_TX = "0x" + "ab".repeat(32);
const BAD_TX = "0x" + "cd".repeat(32);

// Synthetic verifier: "settled" only for GOOD_TX, "rejected" otherwise. A real
// verifier also returns pending/unavailable/contradictory, which the guard
// maps to HTTP 503 without ever consuming the replay key.
export async function syntheticVerify(input) {
  const tx = String(input?.transaction || "").toLowerCase();
  if (tx === GOOD_TX) {
    return {
      verdict: "settled", boundBy: "tx", reason: "Synthetic settled transfer (demo only).",
      evidence: { transaction: GOOD_TX, from: "0x" + "11".repeat(20), to: PAY_TO, amount: AMOUNT, logIndex: "0x0" },
    };
  }
  return { verdict: "rejected", reason: "Synthetic mismatch (demo only)." };
}

// Express-style middleware: app.post("/paid", sellerMiddleware, handler)
export function createSellerMiddleware(options = {}) {
  const store = options.replayStore || createMemoryReplayStore();
  const guard = createX402SellerGuard({
    network: NETWORK, payTo: PAY_TO, amount: AMOUNT,
    replayStore: store, verify: options.verify || syntheticVerify,
  });
  return async function sellerMiddleware(req, res, next) {
    const tx = req?.headers?.["x-payment-tx"] || req?.transaction || null;
    const outcome = await guard(tx ? { transaction: tx } : {});
    if (outcome.ok) {
      req.x402Evidence = { verdict: outcome.verdict, key: outcome.key, boundBy: outcome.boundBy };
      return next ? next() : res.status(200).json({ ok: true, verdict: outcome.verdict });
    }
    return res.status(outcome.httpStatus).json({ verdict: outcome.verdict, reason: outcome.reason });
  };
}

export async function runDemo(write = console.log) {
  const middleware = createSellerMiddleware();
  const call = (tx) => {
    const req = { headers: { "x-payment-tx": tx } };
    let status = null, body = null;
    const res = { status: (s) => ({ json: (b) => { status = s; body = b; } }) };
    return middleware(req, res).then(() => ({ status, body, evidence: req.x402Evidence }));
  };
  let ok = true;
  for (const [name, tx, expected] of [
    ["first settlement", GOOD_TX, 200],
    ["replayed settlement", GOOD_TX, 409],
    ["rejected payment", BAD_TX, 402],
  ]) {
    const r = await call(tx);
    ok = ok && r.status === expected;
    write(`${name}: HTTP ${r.status} verdict=${r.body?.verdict} key=${r.evidence?.key ?? "-"}`);
  }
  write("Offline demo: synthetic proofs only; a settled verdict is not proof of delivery.");
  return ok;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = (await runDemo()) ? 0 : 1;
}
