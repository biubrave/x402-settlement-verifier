import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  REDACTED_SCHEMA,
  REDACTED_PRIVACY_NOTICE,
  redactEvidence,
  formatRedactedSummary,
  scrubRedactedText,
  fingerprint
} from "../src/x402-redact.mjs";

const json = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
const sample = json("../fixtures/conformance-v0.1.0.json");
const TX = "0x6bfdb4197b545999a38e90e02370c69d85d351f2e6fb558a0cc9a4e3c7336eec";
const PAYER = "0x5c2ff2126359b7acdd73b49b744508d4672875af";
const PAYTO = "0x000000000000000000000000000000000000dEaD";
const BLOCKHASH = "0x908a847a45bc1a8e3ac3c39ab28f9d434fbda37c3a4a04fc4d9874047adf9c9b";
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913";
const NONCE = "0x5407983eab22706a4724b8e9b1eae89225404a3fb2f39eb1b169aa2833502863";
// Public example keys/signatures (not secrets) standing in for Solana evidence.
const SOL_PUBKEY = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
const SOL_PAYEE = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const SOL_SIG = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW";
const SOL_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const ELL = "\u2026";

const SETTLED = {
  ok: true,
  schema: "biu-x402-settlement/v1",
  checkedAt: "2026-12-26T12:34:56.789Z",
  fundsMoved: false,
  stored: false,
  readOnly: true,
  network: "eip155:84532",
  transaction: TX,
  facilitatorClaimedSuccess: true,
  verdict: "settled",
  reason: "Finalized Circle USDC transfer matches the expected payment.",
  evidence: {
    transaction: TX,
    blockNumber: "76304540",
    blockHash: BLOCKHASH,
    blockTimestamp: "1798182776", // 2026-12-25T04:32:56Z
    token: USDC,
    from: PAYER,
    to: PAYTO,
    amount: "1000",
    logIndex: "37",
    finalizedHeight: "76305407",
    providers: ["https://mainnet.base.org", "https://base-rpc.publicnode.com"]
  },
  boundBy: "authorization",
  facilitatorClaimContradicted: false
};

const FULL_HEX64 = /0x[0-9a-fA-F]{64}/;
const FULL_HEX40 = /0x[0-9a-fA-F]{40}/;
const ISO_SECONDS = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;

function assertNoSecrets(text, label) {
  assert.ok(!FULL_HEX64.test(text), `${label}: full 66-char hex hash leaked`);
  assert.ok(!FULL_HEX40.test(text), `${label}: full 42-char address leaked`);
  assert.ok(!ISO_SECONDS.test(text), `${label}: exact ISO timestamp seconds leaked`);
}

test("redactEvidence: strips full hashes/addresses and keeps the useful verdict fields", () => {
  const before = JSON.stringify(SETTLED);
  const r = redactEvidence(SETTLED);
  assert.equal(JSON.stringify(SETTLED), before, "input must not be mutated");
  assert.equal(r.schema, REDACTED_SCHEMA);
  assert.equal(r.verdict, "settled");
  assert.equal(r.reason, SETTLED.reason);
  assert.equal(r.network, "eip155:84532");
  assert.equal(r.boundBy, "authorization");
  assert.equal(r.quorumProvidersCount, 2);
  assert.equal(r.transactionFingerprint, "0x6bfdb419" + ELL + "336eec");
  assert.equal(r.payerFingerprint, "0x5c2f" + ELL + "75af");
  assert.equal(r.payeeFingerprint, "0x0000" + ELL + "dead");
  assert.equal(r.amount, "1000");
  assert.equal("blockNumber" in r, false, "blockNumber must be omitted to prevent exact tx lookup");
  assert.equal("logIndex" in r, false, "logIndex must be omitted to prevent exact tx lookup");
  assert.equal(r.blockDate, "2026-12-25");
  assert.equal(r.readOnly, true);
  assert.equal(r.fundsMoved, false);
  assert.equal(r.privacyNotice, REDACTED_PRIVACY_NOTICE);
  assert.ok(Array.isArray(r.omitted) && r.omitted.length > 0);
});

test("redactEvidence: neither the JSON nor the text output contains any full hash, address or ISO seconds", () => {
  const jsonText = JSON.stringify(redactEvidence(SETTLED));
  const text = formatRedactedSummary(SETTLED);
  assertNoSecrets(jsonText, "json");
  assertNoSecrets(text, "text");
  const forbidden = [TX, PAYER, PAYTO, BLOCKHASH, USDC, NONCE, "mainnet.base.org", "publicnode",
    "2026-12-26T12:34:56", "2026-12-25T04:32:56", "1798182776", "76305407", "76304540"];
  for (const secret of forbidden) {
    assert.ok(!jsonText.toLowerCase().includes(secret.toLowerCase()), "json leaked " + secret);
    assert.ok(!text.toLowerCase().includes(secret.toLowerCase()), "text leaked " + secret);
  }
  assert.match(text, /^BIU x402 — redacted settlement proof/);
  assert.match(text, /verdict: settled/);
  assert.match(text, /transactionFingerprint: 0x6bfdb419\u2026336eec/);
  assert.match(text, /blockDate: 2026-12-25/);
  assert.match(text, /readOnly: true/);
  assert.match(text, /fundsMoved: false/);
  assert.match(text, /biu-redacted-evidence\/v1/);
  assert.ok(text.includes(REDACTED_PRIVACY_NOTICE));
});

test("redactEvidence: redaction is idempotent and JSON round-trip safe", () => {
  const r = redactEvidence(SETTLED);
  const round = redactEvidence(JSON.parse(JSON.stringify(r)));
  assert.deepEqual(round, r);
});

test("redactEvidence: pending/unavailable/contradictory/rejected are preserved, not turned into failure", () => {
  for (const verdict of ["pending", "unavailable", "contradictory", "rejected"]) {
    const r = redactEvidence({ verdict, reason: "try again", network: "eip155:8453", transaction: TX });
    assert.equal(r.verdict, verdict);
    assert.equal(r.boundBy, null);
    assert.equal(r.quorumProvidersCount, 0);
    assert.equal(r.transactionFingerprint, "0x6bfdb419" + ELL + "336eec");
    assert.equal(r.readOnly, true);
    assert.equal(r.fundsMoved, false);
    assertNoSecrets(JSON.stringify(r), verdict);
  }
});

test("redactEvidence: free-text fields that embed a full hash or address are scrubbed", () => {
  const r = redactEvidence({
    verdict: "rejected",
    reason: `Transferred 999 units to ${PAYTO} for tx ${TX} from ${PAYER} at 2026-12-26T00:01:02Z`,
    network: "eip155:84532"
  });
  const text = JSON.stringify(r);
  assertNoSecrets(text, "free-text");
  assert.ok(text.includes("0x0000" + ELL + "dead"));
  assert.ok(text.includes("0x6bfdb419" + ELL + "336eec"));
  assert.ok(text.includes("0x5c2f" + ELL + "75af"));
  assert.ok(text.includes("2026-12-26"));
});

test("base58 Solana pubkeys and signatures are truncated to short fingerprints", () => {
  const r = redactEvidence({
    verdict: "settled",
    reason: "Solana SPL transfer matched",
    network: SOL_NETWORK,
    transaction: SOL_SIG,
    evidence: { from: SOL_PUBKEY, to: SOL_PAYEE, amount: "1000", slot: "281234567", blockTimestamp: "2026-12-26T03:04:05Z" }
  });
  assert.equal(r.network, SOL_NETWORK, "CAIP-2 chain id stays intact");
  assert.equal(r.transactionFingerprint, SOL_SIG.slice(0, 4) + ELL + SOL_SIG.slice(-4));
  assert.equal(r.payerFingerprint, SOL_PUBKEY.slice(0, 4) + ELL + SOL_PUBKEY.slice(-4));
  assert.equal(r.payeeFingerprint, SOL_PAYEE.slice(0, 4) + ELL + SOL_PAYEE.slice(-4));
  assert.equal("blockNumber" in r, false);
  assert.equal(r.blockDate, "2026-12-26");
  const out = JSON.stringify(r) + "\n" + formatRedactedSummary({
    verdict: "settled", network: SOL_NETWORK, transaction: SOL_SIG,
    evidence: { from: SOL_PUBKEY }
  });
  assert.ok(!out.includes(SOL_PUBKEY));
  assert.ok(!out.includes(SOL_PAYEE));
  assert.ok(!out.includes(SOL_SIG));
  assert.ok(!ISO_SECONDS.test(out));
  const residual = out.replace(/solana:[1-9A-HJ-NP-Za-km-z]{20,}/g, "");
  assert.ok(!/[1-9A-HJ-NP-Za-km-z]{32,}/.test(residual), "no long base58 token remains outside the chain id");
});

test("unknown extra fields are dropped, not copied through", () => {
  const r = redactEvidence({
    ...SETTLED,
    apiKey: "should-not-leak",
    authorizationNonce: NONCE,
    paymentResponse: "base64-" + TX,
    evidence: { ...SETTLED.evidence, rawLogs: [{ data: TX }] }
  });
  const text = JSON.stringify(r);
  for (const secret of [TX, NONCE, "should-not-leak", "rawLogs", "base64-", "apiKey"]) {
    assert.ok(!text.includes(secret), "leaked " + secret);
  }
  const keys = Object.keys(r);
  for (const dropped of ["authorizationNonce", "paymentResponse", "rawLogs", "apiKey"]) {
    assert.ok(!keys.includes(dropped), "kept unknown key " + dropped);
  }
});

test("fingerprint + scrubRedactedText helpers", () => {
  assert.equal(fingerprint(TX), "0x6bfdb419" + ELL + "336eec");
  assert.equal(fingerprint(PAYER), "0x5c2f" + ELL + "75af");
  assert.equal(fingerprint(SOL_PUBKEY), SOL_PUBKEY.slice(0, 4) + ELL + SOL_PUBKEY.slice(-4));
  assert.equal(fingerprint(null), null);
  assert.equal(fingerprint(""), null);
  const scrubbed = scrubRedactedText(`see ${TX} and ${PAYER} at 2026-12-26T00:00:00Z`);
  assertNoSecrets(scrubbed, "scrub");
  assert.ok(scrubbed.includes("0x6bfdb419" + ELL + "336eec"));
  assert.ok(scrubbed.includes("0x5c2f" + ELL + "75af"));
  assert.ok(scrubbed.includes("2026-12-26"));
});

test("fixture control: real recorded transaction from conformance fixture redacts cleanly", () => {
  const { transaction, expected } = sample.fixtures[0].input;
  const r = redactEvidence({
    verdict: "settled", network: expected.network, transaction,
    reason: "Finalized Circle USDC transfer matches the expected payment.", boundBy: "authorization",
    evidence: { transaction, from: expected.payer, to: expected.payTo, amount: expected.amount, blockNumber: "76304540", logIndex: "37" }
  });
  const text = formatRedactedSummary(r);
  assertNoSecrets(JSON.stringify(r), "fixture-json");
  assertNoSecrets(text, "fixture-text");
  for (const s of [transaction, expected.payer, expected.payTo, expected.authorizationNonce]) {
    assert.ok(!JSON.stringify(r).toLowerCase().includes(s.toLowerCase()));
    assert.ok(!text.toLowerCase().includes(s.toLowerCase()));
  }
  assert.equal(r.transactionFingerprint, transaction.slice(0, 10) + ELL + transaction.slice(-6));
});

test("redactEvidence rejects non-object input", () => {
  for (const bad of [null, undefined, "x", 42, []]) assert.throws(() => redactEvidence(bad), TypeError);
});

test("redacted receipt network accepts public chain IDs and drops misplaced identifiers", () => {
  for (const network of [PAYER, TX, SOL_PUBKEY, "solana:" + SOL_PUBKEY, "base:" + PAYER]) {
    assert.equal(redactEvidence({ network }).network, "");
  }
  for (const network of ["base-sepolia", "solana", SOL_NETWORK, "eip155:8453", "eip155:10"]) {
    assert.equal(redactEvidence({ network }).network, network);
  }
});
