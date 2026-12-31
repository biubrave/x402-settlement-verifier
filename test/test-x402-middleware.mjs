import test from "node:test";
import assert from "node:assert/strict";
import {
  createMemoryReplayStore,
  createX402SellerGuard,
  createExpressX402Guard,
  createFetchX402Guard,
  createHostedX402Verifier,
  buildReplayKey,
  normalizeStoredReplayKey,
  decodePaymentResponseProof,
  getProofFromRequest,
} from "../src/x402-middleware.mjs";

const NETWORK = "eip155:8453";
const PAY_TO = "0x" + "22".repeat(20);
const PAYER = "0x" + "aa".repeat(20);
const TX = "0x" + "bb".repeat(32);
const NONCE = "0x" + "cc".repeat(32);

const b64 = obj => Buffer.from(JSON.stringify(obj)).toString("base64");

/* A settled verifier result bound by authorization. */
function settledAuthorization(overrides = {}) {
  return {
    verdict: "settled",
    boundBy: "authorization",
    evidence: {
      transaction: TX,
      from: PAYER,
      to: PAY_TO,
      amount: "1000",
      logIndex: "0x1",
      token: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      ...(overrides.evidence || {}),
    },
    authorizationNonce: overrides.authorizationNonce ?? NONCE,
    ...overrides.top,
  };
}

function settledByAmount(overrides = {}) {
  return {
    verdict: "settled",
    boundBy: "amount-only",
    evidence: {
      transaction: TX,
      from: PAYER,
      to: PAY_TO,
      amount: "1000",
      logIndex: "0x2",
      ...(overrides.evidence || {}),
    },
    ...overrides.top,
  };
}

/* ---------- buildReplayKey ---------- */

test("buildReplayKey: authorization branch lower-cases EVM fields", () => {
  const key = buildReplayKey({
    network: NETWORK,
    boundBy: "authorization",
    authorizationNonce: NONCE.toUpperCase().replace("0X", "0x"),
    payer: PAYER.toUpperCase().replace("0X", "0x"),
  });
  assert.equal(key, `authorization:${NETWORK}:${PAYER}:${NONCE}`);
});

test("buildReplayKey: tx branch uses transaction + logIndex", () => {
  const key = buildReplayKey({ network: NETWORK, boundBy: "amount-only", transaction: TX, logIndex: "0x2" });
  assert.equal(key, `tx:${NETWORK}:${TX}:2`);
});

test("buildReplayKey: Solana preserves case", () => {
  const solNet = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
  const solTx = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnb";
  const key = buildReplayKey({ network: solNet, boundBy: "amount-only", transaction: solTx, logIndex: "3" });
  assert.equal(key, `tx:${solNet}:${solTx}:3`);
});

/* Network aliases canonicalize to one replay key, so the same payment never
 * escapes the guard by re-spelling the network (Hark P3). */
test("buildReplayKey: base alias and canonical Base id give the same key (tx + authorization)", () => {
  const txBase = buildReplayKey({ network: "base", boundBy: "amount-only", transaction: TX, logIndex: "0x2" });
  const txCanonical = buildReplayKey({ network: NETWORK, boundBy: "amount-only", transaction: TX, logIndex: "0x2" });
  assert.equal(txBase, txCanonical);
  assert.equal(txBase, `tx:${NETWORK}:${TX}:2`);

  const authBase = buildReplayKey({ network: "base", boundBy: "authorization", authorizationNonce: NONCE, payer: PAYER });
  const authCanonical = buildReplayKey({ network: NETWORK, boundBy: "authorization", authorizationNonce: NONCE, payer: PAYER });
  assert.equal(authBase, authCanonical);
  assert.equal(authBase, `authorization:${NETWORK}:${PAYER}:${NONCE}`);
});

test("buildReplayKey: solana / solana-mainnet / Solana CAIP-2 give the same key, Base58 case preserved", () => {
  const SOL = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
  const solTx = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnb";
  const keys = ["solana", "solana-mainnet", SOL].map(network =>
    buildReplayKey({ network, boundBy: "amount-only", transaction: solTx, logIndex: "3" }));
  assert.equal(keys[0], `tx:${SOL}:${solTx}:3`);
  assert.equal(keys[0], keys[1]);
  assert.equal(keys[1], keys[2]);

  const authKeys = ["solana", "solana-mainnet", SOL].map(network =>
    buildReplayKey({ network, boundBy: "authorization", authorizationNonce: NONCE, payer: PAYER }));
  assert.equal(authKeys[0], authKeys[1]);
  assert.equal(authKeys[1], authKeys[2]);
  // Base58 authorization nonce/payer keep their case on Solana.
  assert.equal(authKeys[0], `authorization:${SOL}:${PAYER}:${NONCE}`);
});

test("buildReplayKey: unknown custom network stays verbatim with Base58 case preserved", () => {
  const devnet = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
  const solTx = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnb";
  const key = buildReplayKey({ network: devnet, boundBy: "amount-only", transaction: solTx, logIndex: "3" });
  assert.equal(key, `tx:${devnet}:${solTx}:3`);
  assert.ok(key.includes(solTx), "unknown-network Base58 transaction must not be lower-cased");
});

test("buildReplayKey: returns null when settled result lacks fields", () => {
  assert.equal(buildReplayKey({ network: NETWORK, boundBy: "amount-only", transaction: TX, logIndex: null }), null);
  assert.equal(buildReplayKey({ network: NETWORK, boundBy: "authorization", authorizationNonce: null, payer: PAYER }), null);
  assert.equal(buildReplayKey({ network: null, boundBy: "authorization", authorizationNonce: NONCE, payer: PAYER }), null);
  // Empty / undefined network never yields a key in either branch.
  assert.equal(buildReplayKey({ network: "", boundBy: "amount-only", transaction: TX, logIndex: "1" }), null);
  assert.equal(buildReplayKey({ network: "", boundBy: "authorization", authorizationNonce: NONCE, payer: PAYER }), null);
  assert.equal(buildReplayKey({ network: undefined, boundBy: "amount-only", transaction: TX, logIndex: "1" }), null);
  assert.equal(buildReplayKey({ network: null, boundBy: "amount-only", transaction: TX, logIndex: "1" }), null);
});

test("buildReplayKey: mixed/uppercase aliases stay verbatim (no silent case folding)", () => {
  // JS canonicalNetwork is exact-match; same as Python. Unknown spelling keeps its
  // own case (a distinct key, not a silently-collided one).
  for (const net of ["Base", "BASE", "SOLANA", "Solana", " base "]) {
    const key = buildReplayKey({ network: net, boundBy: "tx", transaction: TX, logIndex: "1" });
    assert.equal(key, `tx:${net}:${TX}:1`);
  }
});

test("buildReplayKey: logIndex 0 and numeric 0 are valid keys (not dropped as falsy)", () => {
  const k0 = buildReplayKey({ network: NETWORK, boundBy: "tx", transaction: TX, logIndex: 0 });
  assert.equal(k0, `tx:${NETWORK}:${TX}:0`);
  const ks = buildReplayKey({ network: NETWORK, boundBy: "tx", transaction: TX, logIndex: "0" });
  assert.equal(ks, `tx:${NETWORK}:${TX}:0`);
});

test("tx keys: decimal, hex and zero-padded indices agree without rounding", () => {
  const key = logIndex => buildReplayKey({ network: "base", transaction: TX, logIndex });
  for (const index of [37, "37", "0037", "0x25", "0X00025"]) {
    assert.equal(key(index), `tx:${NETWORK}:${TX}:37`);
  }
  assert.equal(key("0x0"), key(0));
  assert.notEqual(key(37), key(38));
  assert.equal(key("0x1FFFFFFFFFFFFF"), `tx:${NETWORK}:${TX}:9007199254740991`);
});

test("invalid tx indices fail closed and never consume a key", async () => {
  for (const logIndex of [null, undefined, "", " 1", "1\n", "-1", "+1", "0x", "0xg", "1.5", "1e2",
    "0".repeat(81), "９", true, {}, [1], -1, 1.5, NaN, Infinity, 2 ** 53, "9007199254740992", "0x20000000000000"]) {
    assert.equal(buildReplayKey({ network: NETWORK, transaction: TX, logIndex }), null);
    const guard = createX402SellerGuard({ network: NETWORK, payTo: PAY_TO, amount: "1000",
      verify: async () => settledByAmount({ evidence: { logIndex } }) });
    const result = await guard({});
    assert.equal(result.httpStatus, 503);
    assert.equal(result.verdict, "unavailable");
    assert.equal(guard.store.size(), 0);
  }
});

test("stored tx migration preserves the prefix, authorization and one claim per event", () => {
  const prefix = "tx:solana:DevNet:AbCd:";
  const auth = "authorization:eip155:8453:abc:0x25";
  assert.equal(normalizeStoredReplayKey(auth), auth);
  for (const bad of ["custom", "tx::abc:1", "tx:base::1", "tx:base:abc:0x", "tx:base:abc:-1"]) {
    assert.equal(normalizeStoredReplayKey(bad), null);
  }
  let now = 0;
  const store = createMemoryReplayStore({ ttlMs: 10, clock: () => now });
  assert.equal(normalizeStoredReplayKey(prefix + "0X0025"), prefix + "37");
  assert.equal(store.claim(prefix + "0X0025", { order: 1 }).claimed, true);
  assert.deepEqual(store.claim(prefix + "37"), { claimed: false, existing: { order: 1 } });
  assert.equal(store.has(prefix + "0037"), true);
  assert.equal(store.size(), 1);
  now = 10;
  assert.equal(store.claim(prefix + "37").claimed, true);
  store.release(prefix + "0x25");
  assert.equal(store.has(prefix + "37"), false);
});

/* ---------- replay store ---------- */

test("memory replay store: first claim wins, second is rejected with existing metadata", () => {
  const store = createMemoryReplayStore();
  const first = store.claim("k1", { transaction: TX });
  assert.equal(first.claimed, true);
  const second = store.claim("k1", { transaction: TX });
  assert.equal(second.claimed, false);
  assert.deepEqual(second.existing, { transaction: TX });
  assert.equal(store.has("k1"), true);
});

test("memory replay store: concurrent same-key claims are atomic (only one wins)", async () => {
  const store = createMemoryReplayStore();
  // Fire many claims for the same key in one synchronous burst; exactly one must win.
  const results = await Promise.all(
    Array.from({ length: 25 }, (_, i) =>
      Promise.resolve().then(() => store.claim("race", { i }))
    )
  );
  const winners = results.filter(r => r.claimed);
  assert.equal(winners.length, 1);
  assert.equal(store.size(), 1);
});

test("memory replay store: release allows a later claim to win", () => {
  const store = createMemoryReplayStore();
  assert.equal(store.claim("k").claimed, true);
  store.release("k");
  assert.equal(store.has("k"), false);
  assert.equal(store.claim("k").claimed, true);
});

test("memory replay store: bounded eviction drops oldest entries beyond maxEntries", () => {
  const store = createMemoryReplayStore({ maxEntries: 3 });
  store.claim("a");
  store.claim("b");
  store.claim("c");
  store.claim("d"); // exceeds 3 -> "a" evicted
  assert.equal(store.size(), 3);
  assert.equal(store.has("a"), false);
  assert.equal(store.has("d"), true);
});

test("memory replay store: TTL expiry frees the key once expired", () => {
  // Injected clock: deterministic, no dependence on how fast the runner is.
  let t = 1000;
  const store = createMemoryReplayStore({ ttlMs: 5, clock: () => t });
  store.claim("k");
  assert.equal(store.has("k"), true);
  t += 4;
  assert.equal(store.has("k"), true);
  assert.equal(store.claim("k").claimed, false);
  t += 1;
  assert.equal(store.has("k"), false);
  assert.equal(store.claim("k").claimed, true);
});

/* ---------- core seller guard ---------- */

test("seller guard: settled (authorization) first call -> 200, replay -> 409 replayed", async () => {
  const store = createMemoryReplayStore();
  const guard = createX402SellerGuard({
    verify: async () => settledAuthorization(),
    replayStore: store,
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
    authorizationNonce: NONCE,
  });

  const first = await guard({ transaction: TX, authorizationNonce: NONCE });
  assert.equal(first.ok, true);
  assert.equal(first.httpStatus, 200);
  assert.equal(first.verdict, "settled");
  assert.equal(first.key, `authorization:${NETWORK}:${PAYER}:${NONCE}`);

  const second = await guard({ transaction: TX, authorizationNonce: NONCE });
  assert.equal(second.ok, false);
  assert.equal(second.httpStatus, 409);
  assert.equal(second.verdict, "replayed");
  assert.equal(second.key, first.key);
});

test("seller guard: settled by amount uses tx:<network>:<tx>:<logIndex> key", async () => {
  const guard = createX402SellerGuard({
    verify: async () => settledByAmount(),
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
  });
  const first = await guard({ transaction: TX });
  assert.equal(first.ok, true);
  assert.equal(first.key, `tx:${NETWORK}:${TX}:2`);
  const second = await guard({ transaction: TX });
  assert.equal(second.httpStatus, 409);
  assert.equal(second.verdict, "replayed");
});

test("seller guard: mixed encodings on a shared store claim one event exactly once", async () => {
  const replayStore = createMemoryReplayStore();
  const run = (logIndex, network) => createX402SellerGuard({ replayStore, network, payTo: PAY_TO, amount: "1000",
    verify: async () => settledByAmount({ evidence: { logIndex } }) })({});
  const outcomes = await Promise.all([37, "0x25", "37", "0X0025"].map((x, i) => run(x, i % 2 ? "base" : NETWORK)));
  assert.equal(outcomes.filter(o => o.ok).length, 1);
  assert.equal(outcomes.filter(o => o.httpStatus === 409).length, 3);
  assert.ok(outcomes.every(o => o.key === `tx:${NETWORK}:${TX}:37`));
  assert.equal((await run(38, NETWORK)).ok, true);
  assert.equal(replayStore.size(), 2);
});

test("seller guard: an external legacy hex claim blocks decimal without a second write", async () => {
  let writes = 0;
  const replayStore = {
    has: key => key === `tx:${NETWORK}:${TX}:0x25`,
    claim: () => { writes++; return { claimed: true }; },
  };
  const guard = createX402SellerGuard({ replayStore, network: NETWORK, payTo: PAY_TO, amount: "1000",
    verify: async () => settledByAmount({ evidence: { logIndex: 37 } }) });
  const result = await guard({});
  assert.equal(result.httpStatus, 409);
  assert.equal(guard.has(result.key), true);
  assert.equal(guard.settled(result.key), true);
  replayStore.has = () => { throw new Error("lookup failure"); };
  assert.equal((await guard({})).httpStatus, 503);
  assert.equal(writes, 0);
});

test("seller guard: concurrent duplicate submissions release only one resource", async () => {
  const store = createMemoryReplayStore();
  const guard = createX402SellerGuard({
    verify: async () => settledAuthorization(),
    replayStore: store,
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
    authorizationNonce: NONCE,
  });
  const outcomes = await Promise.all(
    Array.from({ length: 10 }, () => guard({ transaction: TX, authorizationNonce: NONCE }))
  );
  assert.equal(outcomes.filter(o => o.ok).length, 1, "exactly one request releases the resource");
  assert.equal(outcomes.filter(o => o.verdict === "replayed").length, 9);
  assert.equal(outcomes.filter(o => o.httpStatus === 409).length, 9);
});

test("seller guard: pending / unavailable / contradictory verdicts never consume a replay key", async () => {
  for (const verdict of ["pending", "unavailable", "contradictory"]) {
    const store = createMemoryReplayStore();
    let current = { verdict, reason: "not settled yet" };
    const guard = createX402SellerGuard({
      verify: async () => current,
      replayStore: store,
      network: NETWORK,
      payTo: PAY_TO,
      amount: "1000",
    });
    const pending = await guard({ transaction: TX });
    assert.equal(pending.ok, false, verdict);
    assert.equal(pending.httpStatus, 503, verdict);
    assert.equal(pending.verdict, verdict, verdict);
    assert.equal(store.size(), 0, `${verdict} must not claim a key`);

    // A later settled verdict on the same proof still succeeds (key was not burned).
    current = settledByAmount();
    const later = await guard({ transaction: TX });
    assert.equal(later.ok, true, `${verdict} -> later settled must succeed`);
    assert.equal(later.httpStatus, 200);
  }
});

test("seller guard: rejected -> 402 and does not claim", async () => {
  const store = createMemoryReplayStore();
  const guard = createX402SellerGuard({
    verify: async () => ({ verdict: "rejected", reason: "amount mismatch" }),
    replayStore: store,
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
  });
  const res = await guard({ transaction: TX });
  assert.equal(res.ok, false);
  assert.equal(res.httpStatus, 402);
  assert.equal(res.verdict, "rejected");
  assert.equal(store.size(), 0);
});

test("seller guard: verifier throw -> 503 unavailable (never 200)", async () => {
  const guard = createX402SellerGuard({
    verify: async () => { throw new Error("rpc down"); },
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
  });
  const res = await guard({ transaction: TX });
  assert.equal(res.ok, false);
  assert.equal(res.httpStatus, 503);
  assert.equal(res.verdict, "unavailable");
});

test("seller guard: settled evidence without replay-key fields -> 503 (fail closed)", async () => {
  const guard = createX402SellerGuard({
    verify: async () => ({ verdict: "settled", boundBy: "amount-only", evidence: { transaction: TX, from: PAYER, logIndex: null } }),
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
  });
  const res = await guard({ transaction: TX });
  assert.equal(res.ok, false);
  assert.equal(res.httpStatus, 503);
  assert.equal(res.verdict, "unavailable");
});

test("seller guard: requires network, payTo and amount", () => {
  assert.throws(() => createX402SellerGuard({ verify: async () => ({}) }), /network, payTo and amount/);
});

test("seller guard: guard.release frees a claimed key so a retry can settle", async () => {
  const guard = createX402SellerGuard({
    verify: async () => settledByAmount(),
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
  });
  const first = await guard({ transaction: TX });
  assert.equal(first.ok, true);
  // Handler failed to deliver -> release and retry.
  guard.release(first.key);
  assert.equal(guard.has(first.key), false);
  const retry = await guard({ transaction: TX });
  assert.equal(retry.ok, true);
});

/* ---------- proof extraction ---------- */

test("getProofFromRequest: reads PAYMENT-RESPONSE header (Web Headers and plain object)", () => {
  const headerVal = b64({ success: true, transaction: TX, network: NETWORK, payer: PAYER });
  const webReq = new Request("https://seller.example/paid", { headers: { "PAYMENT-RESPONSE": headerVal } });
  const proof = getProofFromRequest(webReq);
  assert.equal(proof.paymentResponse, headerVal);
  assert.equal(proof.transaction, TX);

  const expressReq = { headers: { "x-payment-response": headerVal } };
  const proof2 = getProofFromRequest(expressReq);
  assert.equal(proof2.transaction, TX);

  // Absent / malformed -> null, no throw.
  assert.equal(getProofFromRequest({ headers: {} }), null);
  assert.equal(getProofFromRequest({ headers: { "PAYMENT-RESPONSE": "!!!notbase64!!!" } }), null);
  assert.equal(decodePaymentResponseProof(undefined), null);
});

/* ---------- Express middleware ---------- */

function makeExpressReqRes(headers = {}) {
  const req = { headers };
  const res = {
    statusCode: 200,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; return this; },
  };
  return { req, res };
}

test("Express middleware: settled -> next() + req.x402Evidence; replay -> 409 JSON, no next", async () => {
  const middleware = createExpressX402Guard({
    verify: async () => settledAuthorization(),
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
    authorizationNonce: NONCE,
  });
  const header = b64({ success: true, transaction: TX, network: NETWORK });

  let nextCalled = 0;
  const { req, res } = makeExpressReqRes({ "payment-response": header });
  await middleware(req, res, () => { nextCalled++; });
  assert.equal(nextCalled, 1);
  assert.equal(req.x402Evidence.verdict, "settled");
  assert.equal(req.x402Evidence.evidence.transaction, TX);

  // Replayed submission (same nonce) -> 409, next not called.
  let nextCalled2 = 0;
  const { req: req2, res: res2 } = makeExpressReqRes({ "payment-response": header });
  await middleware(req2, res2, () => { nextCalled2++; });
  assert.equal(nextCalled2, 0);
  assert.equal(res2.statusCode, 409);
  assert.equal(res2.body.verdict, "replayed");
});

test("Express middleware: rejected -> 402, unavailable -> 503, next never called", async () => {
  let verdict = "rejected";
  const middleware = createExpressX402Guard({
    verify: async () => ({ verdict, reason: "nope" }),
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
  });

  let nextCalled = 0;
  const { req, res } = makeExpressReqRes({});
  await middleware(req, res, () => { nextCalled++; });
  assert.equal(nextCalled, 0);
  assert.equal(res.statusCode, 402);
  assert.equal(res.body.verdict, "rejected");

  verdict = "unavailable";
  const { req: req2, res: res2 } = makeExpressReqRes({});
  await middleware(req2, res2, () => { nextCalled++; });
  assert.equal(nextCalled, 0);
  assert.equal(res2.statusCode, 503);
  assert.equal(res2.body.verdict, "unavailable");
});

/* ---------- Web Fetch middleware (Hono / Workers / Next / Bun / Deno) ---------- */

test("Fetch middleware: settled calls handler once; replay returns 409 Response", async () => {
  const guard = createFetchX402Guard({
    verify: async () => settledAuthorization(),
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
    authorizationNonce: NONCE,
  });
  const header = b64({ success: true, transaction: TX, network: NETWORK });
  const req = () => new Request("https://seller.example/paid", { headers: { "PAYMENT-RESPONSE": header } });

  let handled = 0;
  const okRes = await guard(req(), async (_request, ctx) => {
    handled++;
    assert.equal(ctx.verdict, "settled");
    return new Response("paid content", { status: 200 });
  });
  assert.equal(handled, 1);
  assert.equal(okRes.status, 200);
  assert.equal(await okRes.text(), "paid content");

  // Replay -> 409, handler not called.
  let handled2 = 0;
  const replayRes = await guard(req(), async () => { handled2++; return new Response("x"); });
  assert.equal(handled2, 0);
  assert.equal(replayRes.status, 409);
  const body = await replayRes.json();
  assert.equal(body.verdict, "replayed");
});

test("Fetch middleware: rejected -> 402, unavailable -> 503 (handler never runs)", async () => {
  let verdict = "rejected";
  const guard = createFetchX402Guard({
    verify: async () => ({ verdict, reason: "bad" }),
    network: NETWORK,
    payTo: PAY_TO,
    amount: "1000",
  });
  const req = () => new Request("https://seller.example/paid", { headers: {} });
  const r1 = await guard(req(), async () => { throw new Error("handler must not run"); });
  assert.equal(r1.status, 402);
  assert.equal((await r1.json()).verdict, "rejected");

  verdict = "unavailable";
  const r2 = await guard(req(), async () => { throw new Error("handler must not run"); });
  assert.equal(r2.status, 503);
  assert.equal((await r2.json()).verdict, "unavailable");
});

/* ---------- hosted verifier adapter ---------- */

const hostedSettlement = {
  ok: true, schema: "biu-x402-settlement/v1", readOnly: true, stored: false, fundsMoved: false,
  ...settledByAmount(),
};

test("hosted seller guard: require a read-only settlement with the requested binding before claim", async () => {
  for (const authorizationNonce of [undefined, NONCE]) {
    const boundBy = authorizationNonce ? "authorization" : "amount-only";
    const valid = { ...hostedSettlement, boundBy };
    let reply;
    const guard = createX402SellerGuard({
      mode: "hosted", network: NETWORK, payTo: PAY_TO, amount: "1000", authorizationNonce,
      fetcher: async () => Response.json(reply),
    });
    const invalid = [
      { ok: false }, { schema: "other" }, { readOnly: false }, { stored: true }, { fundsMoved: true },
      { boundBy: undefined }, { boundBy: authorizationNonce ? "amount-only" : "authorization" },
      { evidence: null }, { evidence: { logIndex: "0x2" } },
    ];
    if (authorizationNonce) invalid.push({ evidence: { transaction: TX } });
    for (const override of invalid) {
      reply = { ...valid, ...override };
      const result = await guard({ transaction: TX });
      assert.equal(result.httpStatus, 503);
      assert.equal(result.verdict, "unavailable");
      assert.equal(guard.store.size(), 0);
    }
    reply = { ...valid, verdict: "pending", evidence: null, boundBy: undefined };
    assert.equal((await guard({ transaction: TX })).verdict, "pending");
    reply = valid;
    assert.equal((await guard({ transaction: TX })).httpStatus, 200);
    assert.equal((await guard({ transaction: TX })).httpStatus, 409);
  }
});

test("hosted verifier: HTTP 202 cannot settle or claim a replay key", async () => {
  const guard = createX402SellerGuard({
    mode: "hosted", network: NETWORK, payTo: PAY_TO, amount: "1000",
    fetcher: async () => Response.json(hostedSettlement, { status: 202 }),
  });
  const result = await guard({ transaction: TX });
  assert.equal(result.httpStatus, 503);
  assert.equal(result.verdict, "unavailable");
  assert.equal(guard.store.size(), 0);
});

test("hosted verifier: maps envelope, treats non-200 / bad schema as unavailable (never rejected)", async () => {
  const okFetcher = async () => new Response(JSON.stringify({
    ...hostedSettlement, boundBy: "authorization",
    evidence: { transaction: TX, from: PAYER, to: PAY_TO, amount: "1000", logIndex: "0x1" },
  }), { status: 200, headers: { "content-type": "application/json" } });
  const verifyOk = createHostedX402Verifier({ fetcher: okFetcher });
  const r = await verifyOk({ expected: { network: NETWORK, payTo: PAY_TO, amount: "1000", authorizationNonce: NONCE }, transaction: TX });
  assert.equal(r.verdict, "settled");

  const http503 = async () => new Response("nope", { status: 503 });
  const v503 = await createHostedX402Verifier({ fetcher: http503 })({ expected: { network: NETWORK, payTo: PAY_TO, amount: "1000" }, transaction: TX });
  assert.equal(v503.verdict, "unavailable");

  const badSchema = async () => new Response(JSON.stringify({ ok: true, schema: "wrong", verdict: "settled" }), { status: 200 });
  const vBad = await createHostedX402Verifier({ fetcher: badSchema })({ expected: { network: NETWORK, payTo: PAY_TO, amount: "1000" }, transaction: TX });
  assert.equal(vBad.verdict, "unavailable");

  const throws = async () => { throw new Error("network down"); };
  const vThrow = await createHostedX402Verifier({ fetcher: throws })({ expected: { network: NETWORK, payTo: PAY_TO, amount: "1000" }, transaction: TX });
  assert.equal(vThrow.verdict, "unavailable");
});
