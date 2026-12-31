import test from "node:test";
import assert from "node:assert/strict";
import {
  CIRCLE_USDC_BY_NETWORK,
  X402GuardError,
  inspectX402Challenge,
  guardX402Fetch
} from "../src/x402-guard.mjs";

const USDC_8453 = CIRCLE_USDC_BY_NETWORK["eip155:8453"];
const USDC_84532 = CIRCLE_USDC_BY_NETWORK["eip155:84532"];
const USDC_ARB = CIRCLE_USDC_BY_NETWORK["eip155:42161"];
const USDC_OP = CIRCLE_USDC_BY_NETWORK["eip155:10"];
const USDC_POLYGON = CIRCLE_USDC_BY_NETWORK["eip155:137"];
const SOLANA_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const USDC_SOLANA = CIRCLE_USDC_BY_NETWORK[SOLANA_NETWORK];
// A deterministic, valid non-zero Solana 32-byte base58 pubkey (computed from a fixed
// byte buffer rather than a magic string, so it is not mistaken for a secret).
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function solanaPubkeyFromBuffer(bytes) {
  let n = BigInt("0x" + Buffer.from(bytes).toString("hex"));
  let out = "";
  while (n > 0n) { out = BASE58_ALPHABET[Number(n % 58n)] + out; n /= 58n; }
  return out;
}
const PAY_TO_SOLANA = solanaPubkeyFromBuffer([0x11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]);
const ZERO_SOLANA = "11111111111111111111111111111111"; // System Program (all-zero key)
const PAY_TO = "0x" + "22".repeat(20);
const b64 = obj => Buffer.from(JSON.stringify(obj)).toString("base64");
const headerChallenge = obj => new Response(null, {
  status: 402,
  headers: { "PAYMENT-REQUIRED": b64(obj) }
});

/* Aliases must resolve to the same canonical contract addresses. */
test("CIRCLE_USDC_BY_NETWORK exposes Base and Base Sepolia with aliases", () => {
  assert.equal(CIRCLE_USDC_BY_NETWORK["base"], CIRCLE_USDC_BY_NETWORK["eip155:8453"]);
  assert.equal(CIRCLE_USDC_BY_NETWORK["base-sepolia"], CIRCLE_USDC_BY_NETWORK["eip155:84532"]);
  assert.equal(typeof CIRCLE_USDC_BY_NETWORK["eip155:8453"], "string");
  assert.equal(CIRCLE_USDC_BY_NETWORK["eip155:8453"].startsWith("0x"), true);
});

/* Solana v1 short-name aliases resolve to the same canonical CAIP-2 id and mint. */
test("CIRCLE_USDC_BY_NETWORK resolves solana / solana-mainnet aliases to the real CAIP-2 mint", () => {
  const real = CIRCLE_USDC_BY_NETWORK["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"];
  assert.equal(real, USDC_SOLANA);
  assert.equal(CIRCLE_USDC_BY_NETWORK["solana"], real, "solana alias -> real mint");
  assert.equal(CIRCLE_USDC_BY_NETWORK["solana-mainnet"], real, "solana-mainnet alias -> real mint");
});

/* Guard accepts solana-mainnet alias as an allowed network (canonicalizes to CAIP-2). */
test("Guard accepts solana-mainnet alias when opted in", async () => {
  const solanaChallenge = {
    x402Version: 2,
    accepts: [{
      amount: "1000",
      scheme: "exact",
      network: "solana-mainnet",
      asset: USDC_SOLANA,
      payTo: PAY_TO_SOLANA,
      maxTimeoutSeconds: 60
    }]
  };
  const policy = { ...POLICY, allowedNetworks: ["solana-mainnet"] };
  const ok = await inspectX402Challenge(headerChallenge(solanaChallenge), policy);
  assert.equal(ok.safe, true);
  assert.equal(ok.selectedAccept.network, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "alias canonicalized to CAIP-2 id");
});

function baseChallenge(overrides = {}) {
  return {
    x402Version: 2,
    accepts: [
      {
        amount: "1000",   // $0.001 in 6-decimal USDC atomic units
        scheme: "exact",
        network: "eip155:8453",
        asset: USDC_8453,
        payTo: PAY_TO,
        maxTimeoutSeconds: 60
      }
    ],
    ...overrides
  };
}

const POLICY = { maxAmountAtomic: "1000000" }; // $1 cap

test("valid Base USDC v2 header (PAYMENT-REQUIRED) -> allow, low risk", async () => {
  const res = await inspectX402Challenge(headerChallenge(baseChallenge()), POLICY);
  assert.equal(res.safe, true);
  assert.equal(res.verdict, "allow");
  assert.equal(res.riskLevel, "low");
  assert.equal(res.selectedAccept.payTo, PAY_TO.toLowerCase());
  assert.equal(res.selectedAccept.amount, "1000");
  assert.equal(res.selectedAccept.network, "eip155:8453");
  assert.equal(res.selectedAccept.x402Version, 2);
});

test("valid Base USDC v1 JSON body (accepts with maxAmountRequired + short network) -> allow", async () => {
  const challenge = {
    x402Version: 1,
    accepts: [{
      maxAmountRequired: "25000",
      scheme: "exact",
      network: "base",
      asset: USDC_8453,
      payTo: PAY_TO,
      maxTimeoutSeconds: 30
    }]
  };
  const res = await inspectX402Challenge(new Response(JSON.stringify(challenge), { status: 402 }), POLICY);
  assert.equal(res.safe, true);
  assert.equal(res.verdict, "allow");
  assert.equal(res.selectedAccept.x402Version, 1);
  assert.equal(res.selectedAccept.amount, "25000");
  assert.equal(res.selectedAccept.network, "eip155:8453");
});

test("alias network from the challenge (base-sepolia) is normalized and allowed when permitted", async () => {
  const challenge = baseChallenge({
    x402Version: 1,
    accepts: [{ ...baseChallenge().accepts[0], network: "base-sepolia", asset: USDC_84532 }]
  });
  const res = await inspectX402Challenge(challenge, { ...POLICY, allowedNetworks: ["eip155:84532"] });
  assert.equal(res.safe, true);
  assert.equal(res.selectedAccept.network, "eip155:84532");
});

test("fail closed: no spend cap -> MISSING_SPEND_CAP and cannot allow", async () => {
  const res = await inspectX402Challenge(headerChallenge(baseChallenge()), {});
  assert.equal(res.safe, false);
  assert.equal(res.verdict, "block");
  assert.equal(res.reason, "MISSING_SPEND_CAP");
  assert.equal(res.riskLevel, "high");
});

test("fail closed: invalid spend cap -> INVALID_SPEND_CAP", async () => {
  for (const bad of [{ maxAmountUsd: -1 }, { maxAmountUsd: "1e3" }, { maxAmountUsd: "0.0000001" }, { maxAmountUsd: NaN }, { maxAmountUsd: "abc" }, { maxAmountAtomic: "-5" }, { maxAmountAtomic: "1.5" }]) {
    const res = await inspectX402Challenge(headerChallenge(baseChallenge()), bad);
    assert.equal(res.safe, false, JSON.stringify(bad));
    assert.equal(res.reason, "INVALID_SPEND_CAP", JSON.stringify(bad));
  }
});

test("USD cap conversion is float-safe (no 0.1-style drift)", async () => {
  // $0.001 cap with a $0.001001 challenge must block; a $0.001000 challenge must pass.
  const under = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], amount: "1000" }] })),
    { maxAmountUsd: 0.001 }
  );
  assert.equal(under.safe, true);
  const over = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], amount: "1001" }] })),
    { maxAmountUsd: 0.001 }
  );
  assert.equal(over.safe, false);
  assert.equal(over.reason, "MAX_AMOUNT_EXCEEDED");
});

test("amount above atomic cap -> MAX_AMOUNT_EXCEEDED", async () => {
  const res = await inspectX402Challenge(headerChallenge(baseChallenge()), { maxAmountAtomic: "999" });
  assert.equal(res.safe, false);
  assert.equal(res.reason, "MAX_AMOUNT_EXCEEDED");
});

test("spoofed / look-alike USDC contract -> UNSUPPORTED_ASSET", async () => {
  const fake = "0x" + "44".repeat(20);
  const address = "0xdeadbeef" + "00".repeat(16); // not a real contract, but look-alike length
  for (const asset of [fake, "0x" + "55".repeat(20), address]) {
    const res = await inspectX402Challenge(
      headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], asset }] })),
      POLICY
    );
    assert.equal(res.safe, false, asset);
    assert.equal(res.reason, "UNSUPPORTED_ASSET", asset);
  }
});

test("blocked payTo and non-allowlisted payTo are blocked", async () => {
  const blocked = "0x" + "33".repeat(20);
  const res1 = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], payTo: blocked }] })),
    { ...POLICY, blockedPayTo: [blocked] }
  );
  assert.equal(res1.safe, false);
  assert.equal(res1.reason, "BLOCKED_PAY_TO");

  const allowlist = "0x" + "44".repeat(20);
  const res2 = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], payTo: allowlist }] })),
    { ...POLICY, allowedPayTo: ["0x" + "55".repeat(20)] }
  );
  assert.equal(res2.safe, false);
  assert.equal(res2.reason, "PAY_TO_NOT_ALLOWED");
});

test("zero payTo / invalid payTo are blocked", async () => {
  const zero = "0x" + "0".repeat(40);
  const res1 = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], payTo: zero }] })),
    POLICY
  );
  assert.equal(res1.safe, false);
  assert.equal(res1.reason, "INVALID_PAY_TO");

  const res2 = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], payTo: "0x1234" }] })),
    POLICY
  );
  assert.equal(res2.safe, false);
  assert.equal(res2.reason, "INVALID_PAY_TO");
});

test("non-exact scheme -> UNSUPPORTED_SCHEME", async () => {
  const res = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], scheme: "upto" }] })),
    POLICY
  );
  assert.equal(res.safe, false);
  assert.equal(res.reason, "UNSUPPORTED_SCHEME");
});

test("timeout bound is enforced", async () => {
  const res = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], maxTimeoutSeconds: 601 }] })),
    { ...POLICY, maxTimeoutSeconds: 600 }
  );
  assert.equal(res.safe, false);
  assert.equal(res.reason, "TIMEOUT_EXCEEDED");
});

test("malformed base64 / oversized / empty-accepts / unknown version fail closed", async () => {
  // Malformed base64 header.
  const badHeaders = new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": "!!!not-base64!!!" } });
  const r1 = await inspectX402Challenge(badHeaders, POLICY);
  assert.equal(r1.safe, false);
  assert.equal(r1.reason, "MALFORMED_CHALLENGE");

  // Huge header.
  const huge = new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": "A".repeat(20000) } });
  const r2 = await inspectX402Challenge(huge, POLICY);
  assert.equal(r2.safe, false);
  assert.equal(r2.reason, "CHALLENGE_TOO_LARGE");

  // Body with no accepts.
  const r3 = await inspectX402Challenge({ x402Version: 2, accepts: [] }, POLICY);
  assert.equal(r3.safe, false);
  assert.equal(r3.reason, "EMPTY_ACCEPTS");

  // Unknown version.
  const r4 = await inspectX402Challenge(baseChallenge({ x402Version: 99 }), POLICY);
  assert.equal(r4.safe, false);
  assert.equal(r4.reason, "UNSUPPORTED_X402_VERSION");

  // Non-object.
  const r5 = await inspectX402Challenge("not-a-json-object", POLICY);
  assert.equal(r5.safe, false);
  assert.equal(r5.reason, "MALFORMED_CHALLENGE");
});

test("multi-accept: rejects all and picks the lowest passing amount deterministically", async () => {
  const low = { ...baseChallenge().accepts[0], amount: "500" };
  const high = { ...baseChallenge().accepts[0], amount: "5000" };
  const res = await inspectX402Challenge(
    headerChallenge(baseChallenge({ accepts: [high, low] })),
    POLICY
  );
  assert.equal(res.safe, true);
  assert.equal(res.selectedAccept.amount, "500");

  const expensive = headerChallenge(baseChallenge({ accepts: [
    { ...baseChallenge().accepts[0], amount: "2000000" }
  ] }));
  const res2 = await inspectX402Challenge(expensive, POLICY);
  assert.equal(res2.safe, false);
  assert.equal(res2.reason, "MAX_AMOUNT_EXCEEDED");
});

/* ---------- guardX402Fetch ---------- */

function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

test("guardX402Fetch passes through non-402 responses unchanged", async () => {
  const stub = async () => jsonResponse(200, { hello: "world" });
  const guarded = guardX402Fetch(stub, POLICY);
  const res = await guarded("https://example.com/resource");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.hello, "world");
});

test("guardX402Fetch refuses to be created uncapped (fail closed at construction)", async () => {
  const stub = async () => headerChallenge(baseChallenge());
  assert.throws(() => guardX402Fetch(stub, {}),
    err => err instanceof X402GuardError && err.code === "MISSING_SPEND_CAP");
  assert.throws(() => guardX402Fetch(stub, { maxAmountUsd: -1 }),
    err => err instanceof X402GuardError && err.code === "INVALID_SPEND_CAP");
  assert.throws(() => guardX402Fetch("not a function", POLICY),
    err => err instanceof X402GuardError && err.code === "INVALID_ARGUMENT");
});

test("guardX402Fetch blocks an unsafe 402 before the wallet can sign", async () => {
  const spoofed = headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], asset: "0x" + "44".repeat(20) }] }));
  const stub = async () => spoofed;
  const guarded = guardX402Fetch(stub, POLICY);
  await assert.rejects(
    () => guarded("https://example.com/pay"),
    err => err instanceof X402GuardError && err.code === "UNSUPPORTED_ASSET" && err.verdict === "block"
  );
});

test("an explicit empty allowedNetworks denies every network (fail closed)", async () => {
  const res = await inspectX402Challenge(headerChallenge(baseChallenge()), { ...POLICY, allowedNetworks: [] });
  assert.equal(res.safe, false);
  assert.equal(res.reason, "UNSUPPORTED_NETWORK");
});

test("guardX402Fetch calls onBlocked then still throws on an unsafe 402", async () => {
  const seen = [];
  const fake = "0x" + "44".repeat(20);
  const spoofed = headerChallenge(baseChallenge({ accepts: [{ ...baseChallenge().accepts[0], asset: fake }] }));
  const stub = async () => spoofed;
  const guarded = guardX402Fetch(stub, {
    ...POLICY,
    onBlocked(result, ctx) {
      seen.push({ reason: result.reason, url: ctx.url });
    }
  });
  // Spoofed asset is blocked even though the spend cap is valid.
  await assert.rejects(
    () => guarded("https://example.com/pay"),
    err => err instanceof X402GuardError && err.code === "UNSUPPORTED_ASSET"
  );
  assert.equal(seen.length, 1);
  assert.equal(seen[0].reason, "UNSUPPORTED_ASSET");
});

test("guardX402Fetch calls onApprovedChallenge only after a safe 402", async () => {
  let approved = null;
  const stub = async () => headerChallenge(baseChallenge());
  const guarded = guardX402Fetch(stub, {
    ...POLICY,
    onApprovedChallenge(result) { approved = result; }
  });
  const res = await guarded("https://example.com/pay");
  assert.equal(res.status, 402);
  assert.ok(approved, "onApprovedChallenge should fire");
  assert.equal(approved.verdict, "allow");
  assert.equal(approved.selectedAccept.amount, "1000");
});

test("guardX402Fetch blocks non-HTTPS and SSRF hosts", async () => {
  const httpPolicy = { ...POLICY, allowHttpLocalhost: false };
  const guarded = guardX402Fetch(async () => jsonResponse(200, {}), httpPolicy);

  assert.ok((await guarded("https://example.com/ok")).status === 200);

  const badUrls = [
    "http://example.com/x",
    "http://127.0.0.1:8545",
    "http://localhost:3000",
    "https://192.168.1.1/x",
    "https://10.0.0.1/x",
    "https://169.254.169.254/latest/meta-data",
    "https://example.internal/x",
    "https://foo.local/x",
    "https://0.0.0.0/x",
    "https://100.64.0.1/x",
    "https://[::1]:8080/x"
  ];
  for (const url of badUrls) {
    await assert.rejects(() => guarded(url), err => {
      assert.ok(err instanceof X402GuardError, url);
      assert.equal(err.code, "UNSAFE_URL", url);
      return true;
    }, url);
  }
});

test("guardX402Fetch honours allowHttpLocalhost for loopback tests only", async () => {
  const guarded = guardX402Fetch(async () => jsonResponse(200, {}), { ...POLICY, allowHttpLocalhost: true });
  assert.ok((await guarded("http://localhost:3000/")).status === 200);
  // But a non-loopback http URL stays blocked even with allowHttpLocalhost.
  await assert.rejects(() => guarded("http://example.com/x"),
    err => err instanceof X402GuardError && err.code === "UNSAFE_URL");
});

test("guardX402Fetch passes a safe 402 through after audit allow", async () => {
  let auditedBody = null;
  const stub = async (input, init) => {
    if (typeof input === "string" && input.includes("audit")) {
      auditedBody = JSON.parse(init.body);
      return jsonResponse(200, { ok: true, safe: true });
    }
    return headerChallenge(baseChallenge());
  };
  const guarded = guardX402Fetch(stub, { ...POLICY, prepayAuditUrl: "https://audit.example.com/v1" });
  const res = await guarded("https://example.com/pay");
  assert.equal(res.status, 402);
  assert.deepEqual(auditedBody.payTo, PAY_TO.toLowerCase());
  assert.equal(auditedBody.amount, "1000");
});

test("guardX402Fetch treats an HTTP 202 audit as unavailable by default", async () => {
  let approved = 0;
  const stub = async input => String(input).includes("audit")
    ? jsonResponse(202, { ok: true, safe: true }) : headerChallenge(baseChallenge());
  const policy = { ...POLICY, prepayAuditUrl: "https://audit.example.com/v1",
    onApprovedChallenge: () => { approved++; } };
  await assert.rejects(() => guardX402Fetch(stub, policy)("https://example.com/pay"),
    err => err instanceof X402GuardError && err.code === "PREPAY_AUDIT_UNAVAILABLE");
  assert.equal(approved, 0);
  const tolerant = guardX402Fetch(stub, { ...policy, prepayAuditFailClosed: false });
  assert.equal((await tolerant("https://example.com/pay")).status, 402);
});

test("guardX402Fetch audit can block a remotely-tagged payTo", async () => {
  const stub = async (input, init) => {
    if (String(input).includes("audit")) return jsonResponse(200, { ok: false, safe: false, reason: "OFAC watchlist" });
    return headerChallenge(baseChallenge());
  };
  const guarded = guardX402Fetch(stub, { ...POLICY, prepayAuditUrl: "https://audit.example.com/v1", prepayAuditFailClosed: true });
  await assert.rejects(
    () => guarded("https://example.com/pay"),
    err => err instanceof X402GuardError && err.code === "PREPAY_AUDIT_BLOCKED"
  );
});

test("guardX402Fetch fail-closed on audit unreachable unless opted out", async () => {
  const stub = async (input, init) => {
    if (String(input).includes("audit")) {
      throw new Error("network down");
    }
    return headerChallenge(baseChallenge());
  };
  const guardedFail = guardX402Fetch(stub, { ...POLICY, prepayAuditUrl: "https://audit.example.com/v1" });
  await assert.rejects(
    () => guardedFail("https://example.com/pay"),
    err => err instanceof X402GuardError && err.code === "PREPAY_AUDIT_UNAVAILABLE"
  );

  const guardedTolerant = guardX402Fetch(stub, { ...POLICY, prepayAuditUrl: "https://audit.example.com/v1", prepayAuditFailClosed: false });
  const res = await guardedTolerant("https://example.com/pay");
  assert.equal(res.status, 402);
});
/* ---------- multi-chain Circle USDC ---------- */

function evmChallenge(network, asset, overrides = {}) {
  return {
    x402Version: 2,
    accepts: [{
      amount: "1000",
      scheme: "exact",
      network,
      asset,
      payTo: PAY_TO,
      maxTimeoutSeconds: 60,
      ...overrides
    }]
  };
}

test("multi-chain table: Arbitrum / Optimism / Polygon / Ethereum USDC and Solana mint are present", () => {
  assert.equal(CIRCLE_USDC_BY_NETWORK["eip155:42161"].toLowerCase(), "0xaf88d065e77c8cc2239327c5edb3a432268e5831");
  assert.equal(CIRCLE_USDC_BY_NETWORK["eip155:10"].toLowerCase(), "0x0b2c639c533813f4aa9d7837caf62653d097ff85");
  assert.equal(CIRCLE_USDC_BY_NETWORK["eip155:137"].toLowerCase(), "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359");
  assert.equal(CIRCLE_USDC_BY_NETWORK["eip155:1"].toLowerCase(), "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
  assert.equal(CIRCLE_USDC_BY_NETWORK["arbitrum"], CIRCLE_USDC_BY_NETWORK["eip155:42161"]);
  assert.equal(CIRCLE_USDC_BY_NETWORK["optimism"], CIRCLE_USDC_BY_NETWORK["eip155:10"]);
  assert.equal(CIRCLE_USDC_BY_NETWORK["polygon"], CIRCLE_USDC_BY_NETWORK["eip155:137"]);
  assert.equal(CIRCLE_USDC_BY_NETWORK["ethereum"], CIRCLE_USDC_BY_NETWORK["eip155:1"]);
  assert.equal(CIRCLE_USDC_BY_NETWORK["solana"], CIRCLE_USDC_BY_NETWORK[SOLANA_NETWORK]);
  assert.equal(USDC_SOLANA.startsWith("0x"), false, "Solana mint is base58, not hex");
});

test("L2 USDC allows only when the policy opts into that network", async () => {
  for (const [network, asset] of [["eip155:42161", USDC_ARB], ["eip155:10", USDC_OP], ["eip155:137", USDC_POLYGON]]) {
    // Default policy is Base-only: an L2 challenge is NOT allowed by default.
    const blocked = await inspectX402Challenge(headerChallenge(evmChallenge(network, asset)), POLICY);
    assert.equal(blocked.safe, false, network);
    assert.equal(blocked.reason, "UNSUPPORTED_NETWORK", network);

    // Opting into the network allows it.
    const ok = await inspectX402Challenge(
      headerChallenge(evmChallenge(network, asset)),
      { ...POLICY, allowedNetworks: [network] }
    );
    assert.equal(ok.safe, true, network);
    assert.equal(ok.selectedAccept.network, network, network);
    assert.equal(ok.selectedAccept.asset, asset.toLowerCase(), network);
  }
});

test("L2 network with a look-alike asset is rejected as UNSUPPORTED_ASSET", async () => {
  const res = await inspectX402Challenge(
    headerChallenge(evmChallenge("eip155:42161", USDC_8453)),
    { ...POLICY, allowedNetworks: ["eip155:42161"] }
  );
  assert.equal(res.safe, false);
  assert.equal(res.reason, "UNSUPPORTED_ASSET");
});

test("Solana USDC: base58 mint + payTo validated case-sensitively when opted in", async () => {
  const solanaChallenge = {
    x402Version: 2,
    accepts: [{
      amount: "1000",
      scheme: "exact",
      network: SOLANA_NETWORK,
      asset: USDC_SOLANA,
      payTo: PAY_TO_SOLANA,
      maxTimeoutSeconds: 60
    }]
  };
  const policy = { ...POLICY, allowedNetworks: [SOLANA_NETWORK] };

  // Default policy (Base only) must NOT allow Solana.
  const blocked = await inspectX402Challenge(headerChallenge(solanaChallenge), POLICY);
  assert.equal(blocked.safe, false);
  assert.equal(blocked.reason, "UNSUPPORTED_NETWORK");

  // Opted in: valid Solana mint + valid base58 payTo -> allow, preserving case.
  const ok = await inspectX402Challenge(headerChallenge(solanaChallenge), policy);
  assert.equal(ok.safe, true);
  assert.equal(ok.selectedAccept.network, SOLANA_NETWORK);
  assert.equal(ok.selectedAccept.asset, USDC_SOLANA);
  assert.equal(ok.selectedAccept.payTo, PAY_TO_SOLANA, "Solana payTo must keep its case");

  // Wrong-case mint is rejected (base58 is case-sensitive).
  const badCase = await inspectX402Challenge(
    headerChallenge({ ...solanaChallenge, accepts: [{ ...solanaChallenge.accepts[0], asset: USDC_SOLANA.toLowerCase() }] }),
    policy
  );
  assert.equal(badCase.safe, false);
  assert.equal(badCase.reason, "UNSUPPORTED_ASSET");

  // A 0x EVM address is not a valid Solana payTo.
  const evmPayTo = await inspectX402Challenge(
    headerChallenge({ ...solanaChallenge, accepts: [{ ...solanaChallenge.accepts[0], payTo: PAY_TO }] }),
    policy
  );
  assert.equal(evmPayTo.safe, false);
  assert.equal(evmPayTo.reason, "INVALID_PAY_TO");

  // All-zero (111...1) key is rejected.
  const zeroKey = await inspectX402Challenge(
    headerChallenge({ ...solanaChallenge, accepts: [{ ...solanaChallenge.accepts[0], payTo: ZERO_SOLANA }] }),
    policy
  );
  assert.equal(zeroKey.safe, false);
  assert.equal(zeroKey.reason, "INVALID_PAY_TO");

  // Garbage base58 is rejected.
  const garbage = await inspectX402Challenge(
    headerChallenge({ ...solanaChallenge, accepts: [{ ...solanaChallenge.accepts[0], payTo: "not-a-solana-key" }] }),
    policy
  );
  assert.equal(garbage.safe, false);
  assert.equal(garbage.reason, "INVALID_PAY_TO");
});

test("multi-chain policy can allow Base + Solana together and picks the cheapest passing accept", async () => {
  const challenge = {
    x402Version: 2,
    accepts: [
      { amount: "2000", scheme: "exact", network: "eip155:8453", asset: USDC_8453, payTo: PAY_TO, maxTimeoutSeconds: 60 },
      { amount: "1000", scheme: "exact", network: SOLANA_NETWORK, asset: USDC_SOLANA, payTo: PAY_TO_SOLANA, maxTimeoutSeconds: 60 }
    ]
  };
  const res = await inspectX402Challenge(
    headerChallenge(challenge),
    { ...POLICY, allowedNetworks: ["eip155:8453", SOLANA_NETWORK] }
  );
  assert.equal(res.safe, true);
  assert.equal(res.selectedAccept.network, SOLANA_NETWORK);
  assert.equal(res.selectedAccept.amount, "1000");
});

test("Solana payTo allow/block lists compare case-sensitively", async () => {
  const challenge = {
    x402Version: 2,
    accepts: [{
      amount: "1000", scheme: "exact", network: SOLANA_NETWORK,
      asset: USDC_SOLANA, payTo: PAY_TO_SOLANA, maxTimeoutSeconds: 60
    }]
  };
  const policy = { ...POLICY, allowedNetworks: [SOLANA_NETWORK] };

  const blocked = await inspectX402Challenge(headerChallenge(challenge), { ...policy, blockedPayTo: [PAY_TO_SOLANA] });
  assert.equal(blocked.safe, false);
  assert.equal(blocked.reason, "BLOCKED_PAY_TO");

  const otherSolana = solanaPubkeyFromBuffer([0x22, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const notAllowed = await inspectX402Challenge(headerChallenge(challenge), {
    ...policy,
    allowedPayTo: [otherSolana]
  });
  assert.equal(notAllowed.safe, false);
  assert.equal(notAllowed.reason, "PAY_TO_NOT_ALLOWED");

  const allowed = await inspectX402Challenge(headerChallenge(challenge), { ...policy, allowedPayTo: [PAY_TO_SOLANA] });
  assert.equal(allowed.safe, true);
});
