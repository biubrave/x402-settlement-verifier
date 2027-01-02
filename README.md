# x402 settlement verifier

Independent, read-only check that an x402 payment really settled on chain, instead of trusting the facilitator's `success: true`. [Official BIU website](https://usebiu.com/).
[Vercel AI SDK integration](https://usebiu.com/vercel-ai-sdk.html) · [Python agents integration](https://usebiu.com/python-agents.html).

[![npm](https://img.shields.io/npm/v/x402-settlement-verifier.svg)](https://www.npmjs.com/package/x402-settlement-verifier)
[![PyPI](https://img.shields.io/pypi/v/biu-x402.svg)](https://pypi.org/project/biu-x402/)
[![Live Conformance](https://github.com/biubrave/x402-settlement-verifier/actions/workflows/live-conformance-monitor.yml/badge.svg)](https://github.com/biubrave/x402-settlement-verifier/actions/workflows/live-conformance-monitor.yml)
[![A2A Agent Card](https://a2acards.com/badges/biu-brave-usdc-evidence-agent.svg)](https://a2acards.com/cards/biu-brave-usdc-evidence-agent/)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-biubrave-x402-settlement-verifier-32201d62/badge.svg)](https://www.tensorblock.co/mcp/servers/github-biubrave-x402-settlement-verifier-32201d62)

An x402 facilitator tells the seller "verified" or "settled"; a merchant that releases the paid resource on that word alone can hand out service before any money moved. Research on 15 major x402 facilitators reported rule violations at all of them, and over 93% of observed merchant servers were bound to a single facilitator (Wang et al., "When HTTP 402 Meets the Blockchain", arXiv:2607.19545, USENIX Security 2026).

This tool answers one question instead: **is there a finalized Circle-native USDC transfer on Base, Base Sepolia, Polygon PoS, Arbitrum One, OP Mainnet, or Ethereum that matches what the seller expected?** It does not hold keys, connect wallets, move funds, act as a facilitator or store requests.

### MPP API billing and ERC-8183 escrow trials

Run the [read-only integration trial](docs/mpp-erc8183-integration.md) with public Tempo and escrow release/refund examples, then compare one record you are authorized to use. Keep settlement, order linkage and delivery separate. No wallet, payment or private credentials required.


## Agent framework tools (`x402-settlement-verifier/agent-tools`)

Drop BIU's two read-only checks into any agent as tools: `verify_x402_settlement` (did the payment really settle?) and `inspect_x402_challenge` (is this 402 safe to sign, under my cap?). Zero dependencies: you pass in your framework's own helper. Runs locally against public RPC, no API key, no BIU server, no wallet access.

```js
// Vercel AI SDK
import { tool, jsonSchema } from "ai";
import { toVercelAiTools } from "x402-settlement-verifier/agent-tools";
const tools = toVercelAiTools({ tool, jsonSchema });

// LangChain JS
import { tool as lcTool } from "@langchain/core/tools";
import { toLangChainTools } from "x402-settlement-verifier/agent-tools";
const lcTools = toLangChainTools({ tool: lcTool });

// Coinbase AgentKit
import { customActionProvider } from "@coinbase/agentkit";
import { z } from "zod";
import { toAgentKitActionProvider } from "x402-settlement-verifier/agent-tools";
const biu = toAgentKitActionProvider({ customActionProvider, z });

// OpenAI function calling (Chat Completions / Responses)
import { toOpenAITools } from "x402-settlement-verifier/agent-tools";
const { tools: openaiTools, call } = toOpenAITools();
```

## 1-Line Buyer Protection (`guardX402Fetch`)

The #1 high-demand buyer-side safeguard for an x402 agent: **don't let an untrusted 402 challenge reach your signing wallet unless it is safe.** Wrap any standard fetch (or an `@x402/fetch` payment client) in one line and the guard inspects every 402 challenge *before* the buyer signs — blocking wallet drain, spoofed-USDC traps, SSRF callbacks and over-priced gates.

Zero external dependencies, pure ESM, runs in Node >= 20 and Cloudflare Workers.

```js
import { guardX402Fetch, X402GuardError } from "./src/x402-guard.mjs";

// Spend caps are MANDATORY — the guard fails CLOSED without one, so an agent
// can never run uncapped. Cap in USDC atomic units (6 decimals) …
const fetchGuard = guardX402Fetch(fetch, {
  maxAmountAtomic: "1000000",   // hard cap: $1.00 of USDC, no exceptions
  // … or as a USD float, converted with string decimal shifting (no drift):
  // maxAmountUsd: 1.0,
});

// … then just swap your fetch calls. A safe 402 passes through for payment.
try {
  const res = await fetchGuard("https://gate.example.com/paid-content", {
    headers: { accept: "application/x-402+json" },
  });
  if (res.status === 402) { /* safe — proceed to pay */ }
} catch (err) {
  if (err instanceof X402GuardError) {
    console.warn("guard blocked:", err.code, err.details); // e.g. UNSUPPORTED_ASSET
  } else {
    throw err;
  }
}
```

What it checks, fail-closed, before your wallet ever signs:

- **No cap = no payment.** `inspectX402Challenge` blocks with `MISSING_SPEND_CAP` unless you set `maxAmountAtomic` (BigInt / numeric string) or `maxAmountUsd` (converted safely to 6-decimal USDC atomic units, no float drift).
- **Only real Circle USDC.** Address or mint is matched exactly per network (`CIRCLE_USDC_BY_NETWORK`: Base `eip155:8453`, Base Sepolia `eip155:84532`, and, when you opt in via `allowedNetworks`, Ethereum `eip155:1`, Arbitrum `eip155:42161`, Optimism `eip155:10`, Polygon `eip155:137`, and Solana `solana:…`). EVM addresses are compared case-insensitively; Solana base58 mint and `payTo` are compared case-sensitively and base58-decoded to exactly 32 bytes. Spoofed or look-alike tokens are `UNSUPPORTED_ASSET`.
- **Known recipient or none.** Valid 42-char EVM `payTo`, never the zero address, checked against `blockedPayTo` and optional `allowedPayTo`.
- **Exact scheme, bounded amount & timeout.** `scheme === "exact"`, allowed networks (default `["eip155:8453"]`; opt into L2s / Solana explicitly), a hard `maxTimeoutSeconds` bound (default 600 s), and zero/negative/NaN amounts are rejected.
- **No SSRF / exfil.** Blocks non-HTTPS URLs (unless `allowHttpLocalhost: true` for local tests) and loopback, RFC1918, link-local/cloud-metadata (`169.254.169.254`), `.internal` and `.local` hosts (also blocks hex/decimal-encoded 127.0.0.1, which `new URL` normalizes).

Failed assumptions block with structured `{ code, message, details }` via `X402GuardError` (`err.verdict === "block"`); `policy.onBlocked?.(result, ctx)` gets the same result for observability but can never turn a block into an allow. Optional `policy.prepayAuditUrl` (e.g. a `POST /v1/x402/audit` or Pre-Pay Guard‑style `POST /v1/prepay-check` endpoint) runs a server-side reputation/OFAC check on the approved challenge and blocks (`PREPAY_AUDIT_BLOCKED`) or fails closed (`PREPAY_AUDIT_UNAVAILABLE`) unless you opt out with `prepayAuditFailClosed: false`. The audit body never contains wallet keys or private data. Use it alone or inspect a challenge directly:

```js
import { inspectX402Challenge } from "./src/x402-guard.mjs";
const check = await inspectX402Challenge(their402Response, { maxAmountUsd: 5.0 });
// { safe, verdict: "allow" | "block", reason, findings, selectedAccept, riskLevel }
```

This guard is read-only: it never holds keys, connects a wallet, or moves funds. DNS rebinding and HTTP redirects are residual limitations of any hostname-based URL check — pin hosts you trust. It blocks the *signing of an unsafe challenge*; it is not a replacement for the verifier's post-payment settlement check.

## Seller-Side Replay Guard (`./middleware`)

The #1 seller-side x402 pain point is concurrency: two `/settle` requests for the same payment arriving at once, or a replayed transaction hash / EIP-3009 authorization nonce settling the same resource twice. This zero-dependency middleware verifies the settlement **and** atomically claims the verified finalized on-chain transfer event — `tx:<network>:<transaction>:<canonical decimal logIndex>` — immediately after a `settled` verdict, so a duplicate or concurrent submission answers `verdict: "replayed"` (HTTP `409`) instead of re-releasing the paid resource.

The chain event is the single replay identity. An optional `authorizationNonce` is an **additional verification requirement** for that transfer, not a separate replay namespace: a shared store cannot claim the same event once `authorization`-bound and again amount-only in either direction. The key is built only from the verified result's `evidence.transaction` and `evidence.logIndex`, never from caller input; a settled result missing either, with a malformed index, or (on EVM networks) with a transaction id that is not a non-zero 32-byte hex hash fails closed with HTTP `503` and claims nothing. Different log indices in the same transaction are separate events.

**Merchant-configured nonce wins.** When the guard is created with `authorizationNonce`, that value is validated as a `0x`-prefixed 32-byte hex string and always used; a caller-supplied `proof.authorizationNonce` is validated the same way. If both are present and differ (case-insensitively), the guard answers HTTP `402` with `verdict: "rejected"`, `evidence: null` and reason `"Authorization nonce conflicts with configured payment terms."` **before** calling any verifier or touching the replay store (no verification request, no claim). The same nonce differing only by hex case is accepted, and a caller nonce can never silently replace the configured one.

**Hosted mode binds the response to the request.** Before accepting a hosted `settled` response, the adapter re-checks the response against the exact terms it requested: `boundBy` must match the requested rule (`"authorization"` when an `authorizationNonce` was requested, otherwise `"amount-only"`); `evidence.transaction` must be a non-zero 32-byte hex hash equal to the requested `transaction` (or the transaction decoded from `paymentResponse` when no `transaction` was sent); a top-level `transaction`, when present, must match `evidence.transaction`; a top-level `network`, when present, must canonicalize to the requested network; `evidence.to` must match `payTo` (case-insensitive for EVM) and `evidence.amount` must be a positive integer string equal to `amount`; `evidence.from` must match `payer` when one was requested, and is required for authorization-bound settlements; a top-level `authorizationNonce`, when present, must match the requested nonce (the hosted schema does not emit it, so its absence is accepted). Any mismatch or malformed field is returned as `unavailable` (HTTP `503`) and claims nothing.

```js
import { createX402SellerGuard } from "x402-settlement-verifier/middleware";

const guard = createX402SellerGuard({
  network: "eip155:8453",
  payTo: "0x…",             // your wallet from the 402 requirements
  amount: "1000",           // USDC atomic units the gate expects
  authorizationNonce: "0x…", // optional EIP-3009 nonce: extra requirement, never a separate replay key
  // mode: "hosted"          // use POST https://api.usebiu.com/v1/x402/verify (default is the local two-node verifier)
});

const result = await guard({ transaction: "0x…" });
if (result.ok) { /* settled + claimed once. Check order association and fulfillment separately. */ }
else if (result.verdict === "replayed") { /* HTTP 409: already settled, ignore */ }
else if (result.verdict === "rejected") { /* HTTP 402: not a valid payment */ }
else { /* pending / unavailable / contradictory: HTTP 503, never release */ }
```

The core guard never marks `pending` / `unavailable` / `contradictory` / `rejected` as consumed, so a retry can still legitimately settle. `verdict: "replayed"` never lies about the transaction — it means a previous identical key was claimed. `guard.release(key)` is exposed for handlers that accept a claim and later want to let a retry through (e.g. when downstream delivery fails).

### Upgrading a replay store

`normalizeStoredReplayKey(key)` is the reviewed migration helper for stored keys written by earlier SDKs. For `tx:<network>:<transaction>:<hex|decimal logIndex>` it returns the canonical event key `tx:<network>:<transaction>:<decimal logIndex>`:

- known network aliases are matched after trimming and lower-casing and collapse to their CAIP-2 id (`base` → `eip155:8453`, `base-sepolia` → `eip155:84532`, `ethereum`, `arbitrum`, `optimism`, `polygon`, `solana` / `solana-mainnet` → their canonical id); unknown or custom networks keep their spelling and case;
- EVM 32-byte hex transaction hashes are lower-cased; non-EVM transaction ids (e.g. Solana base58) keep their case;
- hex and decimal log indices both become canonical decimal (`0x2d` → `45`); negative or invalid indices return `null`;
- legacy `authorization:<network>:<payer>:<nonce>` keys return `null` — they carry no transaction or log index and cannot be mapped to a chain event;
- unknown prefixes and any other non-canonical encodings also return `null`: nothing here rewrites custom key schemes automatically, so audit every stored key explicitly with your own rules before migrating.

Replay keys identify the verified chain event; distinct indices identify separate events, without proving order binding or delivery. Use nonnegative safe integers through `9007199254740991` or decimal / `0x` strings up to 80 characters. Missing or invalid indices yield HTTP 503. Authorization-bound settlements claim the same event key as amount-only settlements.

For a shared or persistent store, the guard performs synchronous read-only `has` checks for retired namespaces (old lowercase unpadded hex transaction indices, and `authorization:<network>:<payer>:<nonce>` claims written by SDK 0.5.4 / Python 0.1.3 — the latter only when the proof carries a nonce) and then makes one atomic decimal `claim` on the event key. It never writes two keys, and it assumes legacy writers have stopped.

**Cutover is a hard stop, not a background migration.** A requested-binding (no-nonce) request carries no nonce, so it cannot match a legacy `authorization:<network>:<payer>:<nonce>` key at all. Operators migrating an existing shared fulfillment store MUST therefore freeze/pause **all** fulfillment writers sharing that store or tenant for the duration of the cutover (or isolate the new store and wait for every active legacy TTL to expire) — an un-paused old-SDK writer can still double-deliver during or after the switch. Then:

1. With all writers paused, snapshot the live records and run `normalizeStoredReplayKey(key)` from `x402-settlement-verifier/middleware` over a copy. Review every unmapped key (`null`) and every collision before resuming, including every legacy `authorization:` key and any custom encodings.
2. Migrate active legacy claims to the canonical event key, preserving metadata and the remaining/latest TTL. Map each legacy `authorization:` claim to its settled event (`tx:<network>:<transaction>:<decimal logIndex>`) from your order records and store that event claim with at least the same expiry; if it cannot be mapped, keep it until expiry and block event-key writes for that authorization — never delete it to free an event. Keep non-expiring (permanent) claims indefinitely. Verify that every active record maps to a blocked event, including padded and mixed-case indices.
3. Switch all writers together using a durable store with a unique constraint / atomic insert. Keep the old data for audit. Before rollback, reconcile claims made since cutover: restoring an older snapshot alone could allow a second delivery.

`createMemoryReplayStore()` (JS) / `MemoryReplayStore` (Python) is for a single process only. Defaults: **24 h TTL** (`ttlMs` / `ttl_seconds`), bounded capacity (10,000 entries by default) with oldest-first eviction, and **all claims are lost on restart** — it is not durable across restarts or instances. Production deployments require a durable store with an atomic unique constraint (e.g. a database unique key or conditional insert).

### Express

```js
import express from "express";
import { createExpressX402Guard } from "x402-settlement-verifier/middleware";

const app = express();
app.post("/settle", createExpressX402Guard({
  network: "eip155:8453",
  payTo: "0x…",
  amount: "1000",
  // mode: "hosted"           // optional hosted verifier
}), (req, res) => {
  // Keep the transfer observation separate from order association and fulfillment.
  res.json({ ok: true, tx: req.x402Evidence.evidence.transaction });
});
// The guard writes 402 / 409 / 503 JSON itself on non-settled proofs.
```

### Hono / Cloudflare Workers / Next.js App Router / Deno / Bun

```js
import { Hono } from "hono";
import { createFetchX402Guard } from "x402-settlement-verifier/middleware";

const paid = createFetchX402Guard({
  network: "eip155:8453",
  payTo: "0x…",
  amount: "1000",
  // mode: "hosted"
});
const app = new Hono();
app.post("/settle", (c) =>
  paid(c.req.raw, async (_request, ctx) => {
    // ctx.verdict === "settled" && ctx.key claimed exactly once
    return c.json({ ok: true, tx: ctx.evidence.transaction });
  })
);
```

The Fetch wrapper is a standard `(request, handler)` function, so it works with any Web-Fetch runtime (Cloudflare Workers, Next.js Route Handlers, Deno, Bun) without binding to a framework.

### Multi-chain buyer guard (Base + Solana)

```js
import { guardX402Fetch } from "x402-settlement-verifier/guard";

const fetchGuard = guardX402Fetch(fetch, {
  maxAmountUsd: 5.0,
  allowedNetworks: ["eip155:8453", "solana:…"], // opt into Solana alongside Base
});
const res = await fetchGuard("https://gate.example.com/pay", { headers: { accept: "application/x-402+json" } });
if (res.status === 402) { /* safe challenge — proceed to pay on Base or Solana */ }
```

Only networks you explicitly allow are inspected; the default stays fail-closed Base-only, so existing callers are unaffected.

## Status

Staging, read-only, no SLA, not audited. Not a production or mainnet payment component.

- Settlement verification covers **six Circle-native EVM USDC networks**: **Base (`eip155:8453`)**, **Base Sepolia (`eip155:84532`)**, **Polygon PoS (`eip155:137`)**, **Arbitrum One (`eip155:42161`)**, **OP Mainnet (`eip155:10`)**, and **Ethereum (`eip155:1`)** — rejecting bridged `USDC.e` and look-alike contracts on every chain. The buyer guard (`./guard`) also inspects Solana challenges, and the hosted `/v1/verify` endpoint additionally verifies Solana/MPP/L402 evidence.
- Six-chain guide and runnable replay: [`docs/multichain-x402.md`](docs/multichain-x402.md) (CAIP-2 IDs, aliases, Circle USDC contracts, copy-paste local / hosted / seller-guard checks) and [`examples/multichain-replay.mjs`](examples/multichain-replay.mjs) (`node examples/multichain-replay.mjs` offline; add `--live` for a read-only public-RPC check on Base Sepolia, Polygon PoS and Arbitrum One).
- `exact`-scheme single transfers only (EIP-3009 `transferWithAuthorization` produces exactly one `Transfer` log). It does not cover `upto`, `batch-settlement`, `clearing`, `auth-capture`, or look-alike tokens. When you pass the optional `authorizationNonce` from the payment payload, it also requires the matching Circle USDC `AuthorizationUsed(authorizer, nonce)` event in the same transaction. The seller middleware is the **replay/idempotency** layer on top; the verifier itself keeps no nonce or replay registry.
- `settled` requires the transaction to be at or below the `finalized` block, about 13 minutes after inclusion on Base. It is for asynchronous confirmation, reconciliation and post-incident evidence, **not** a synchronous release gate.
- A public read-only endpoint is available at `POST https://api.usebiu.com/v1/x402/verify` (free, rate-limited, server-to-server, no SLA).
- Paid Base Mainnet x402 endpoints (`$0.001` settlement verifier and `$0.005` Pre-Pay Guard, Base Circle USDC, HTTP `503` without settling if RPC quorum is unavailable): `POST https://pay.usebiu.com/v1/verify` and `POST https://pay.usebiu.com/v1/prepay-check` (discovery: `GET https://pay.usebiu.com/.well-known/x402`).
- On-chain ERC-8004 identity (Base Mainnet): **BIU** (`agentId: 1242407`, `eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`, metadata: `https://api.usebiu.com/.well-known/agent-registration.json`, [8004scan](https://8004scan.io/agents/base/1242407)).
- Replayable conformance fixtures (both `settled[boundBy=authorization]` and `settled[boundBy=amount-only]` branches): [`fixtures/conformance-v0.1.0.json`](fixtures/conformance-v0.1.0.json). You can also run the code locally with your own RPC URLs.

### PayStage receipt evidence (BIU-maintained reference example)

BIU maintains this optional adapter independently of PayStage. The npm package `x402-settlement-verifier@0.6.2` exports `checkPayStageEvidence` and TypeScript declarations at `x402-settlement-verifier/paystage`. See the [integration guide](docs/paystage-readonly-integration.md) for an offline example and the inputs for a live check. [Report adapter issues to BIU](https://github.com/biubrave/x402-settlement-verifier/issues).

**Call BIU directly (optional):** Use the [free, no-wallet HTTP example](#try-it-read-only-no-payment) at `POST https://api.usebiu.com/v1/x402/verify`, or use `verify_x402_settlement` over Streamable HTTP at `https://api.usebiu.com/mcp`. Both entry points are read-only. Keep the original expected payment terms on your side; invoice, order, and delivery decisions remain with your application.

[The adapter](examples/paystage-receipt-evidence.mjs) returns a separate, unsigned observation following [PayStage's receipt-evidence specification](https://github.com/base-buzz/paystage/blob/2f0b88bcf6a9525b11af2d1481a3cb4704246f1b/docs/specs/receipt-evidence-v1.md). It leaves the signed receipt and invoice intact. It never retries a payment or proves order binding or delivery. A missing transaction hash returns `pending` without an API call. An evidence key requires an observed transfer log index.

From a repository checkout, `npm test` includes the offline PayStage checks. To run just those checks with Node.js 20+, use `node --test test/paystage-receipt-evidence.test.mjs`. The [PayStage fixture](https://github.com/base-buzz/paystage/blob/0c301fe5872057e8ac2b7cddab4cf119d6f9fab1/packages/receipt-verify/tests/fixtures/live-receipt.json) is reproduced unmodified under its [MIT notice](fixtures/paystage-live-receipt.LICENSE.txt). It and the historical Base Sepolia control represent separate examples.

## Share-safe redacted receipt (`./redact`)

Pasting a full verifier result into a public issue, support ticket or chat leaks the counterparty wallet, the full transaction hash and exact timestamps. `redactEvidence(result)` returns a `biu-redacted-evidence/v1` object with no full 66-char hash, no full 42-char address, no base58 Solana key and no second-level timestamp — only `verdict`, `reason`, `network`, `boundBy`, `quorumProvidersCount`, short `prefix…suffix` fingerprints, amount, block number / log index / UTC block date, `readOnly: true`, `fundsMoved: false` and an explicit privacy notice. `formatRedactedSummary(result)` renders the same thing as a copy-paste-ready text block. Pure ESM, zero dependencies (Node 20+ and Cloudflare Workers); the Python SDK mirrors it as `redact_evidence` / `format_redacted_summary`.

```js
import { redactEvidence, formatRedactedSummary } from "x402-settlement-verifier/redact";

const safe = redactEvidence(result);           // plain object -> JSON.stringify / attach to a ticket
console.log(formatRedactedSummary(result));    // ready-to-paste proof block
// BIU x402 — redacted settlement proof
// verdict: settled
// transactionFingerprint: 0x6bfdb419…336eec
// ...
// readOnly: true
// fundsMoved: false
```

Fingerprints are pseudonymous, not anonymous: anyone who already has the full hash can confirm a guess, so omit them too if the transfer itself should not be recognisable. Redaction says nothing about invoice/order binding or delivery.

## CLI (1-command check)

Zero-dependency CLI (Node 20+, also `biu-x402` after install; Python parity: `python -m biu_x402`). Free read-only API calls only; `redact` is fully offline.

```bash
npx x402-settlement-verifier audit https://seller.example.com/paid --markdown  # x402 hygiene -> issue-ready table
npx x402-settlement-verifier prepay https://seller.example.com/paid            # decision allow/warn/block + grade/score/reasons
npx x402-settlement-verifier verify --tx 0x… --pay-to 0x… --amount 1000 --network eip155:84532  # share-safe summary
npx x402-settlement-verifier redact < result.json                              # offline: no network, no keys
```

Flags: `--method GET|POST`, `--api-base URL`, `--json` (raw envelope), `--protocol auto|x402|solana|usdc` (verify; default `auto` = unified `/v1/verify`), `--redact` (verify; requests a `biu-redacted-evidence/v1` envelope), `--agent-id ID` (prepay), `--file PATH` (redact). `verify` prints `formatRedactedSummary` by default — no full hash or address in terminal output. Exit `0` = check ran, `2` = invalid input / HTTP error. HTTP 200 means the check ran, not that payment settled; `pending` / `unavailable` / `contradictory` are not proof of non-payment.

### CI check (GitHub Actions)

[`examples/github-action-x402-audit.yml`](examples/github-action-x402-audit.yml) is a copy-paste, read-only workflow that runs the pinned CLI (`npx x402-settlement-verifier@ audit --method "$X402_METHOD" --markdown -- "$X402_ENDPOINT_URL"`) and writes the report to `$GITHUB_STEP_SUMMARY`.

- `workflow_dispatch` inputs: `endpoint_url` and `method` (`GET`/`POST`); both are passed through `env:` (never interpolated into `run:`), the URL follows `--`, and permissions are `contents: read` only.
- The gate fails closed: it fails when the audit did not run (`ok !== true`), the endpoint was unreachable (`reachable === false`), `paymentChallengeFindings.fail` is not a non-negative integer, the fail count is `> 0`, or the grade is missing / unknown / `F`. `not-assessed` optional-discovery checks stay informational.
- No secrets, no wallet signing, no `curl | sh` — endpoint hygiene only, not proof of payment, settlement or delivery.

## Usage

```js
import { verifySettlement } from "./src/x402-settlement.mjs";

const result = await verifySettlement({
  expected: {
    network: "eip155:84532",          // or eip155:8453; aliases base / base-sepolia
    payTo: "0x…",                     // from the 402 payment requirements
    amount: "1000",                   // USDC atomic units (6 decimals): 1000 = $0.001
    payer: "0x…",                     // optional
    notBefore: 1767000000,            // optional, unix seconds
    notAfter: 1767000600,             // optional, unix seconds
    authorizationNonce: "0x…"         // optional, EIP-3009 authorization nonce (bytes32) from the payment payload
  },
  paymentResponse: "<base64 X-PAYMENT-RESPONSE header>", // and/or
  transaction: "0x…"                                     // the settlement tx hash
});
```

`result.verdict` is one of:

| verdict | meaning |
|---|---|
| `settled` | finalized Circle USDC transfer to `payTo` for exactly `amount`, agreed by two independent providers; `evidence` holds block, hash, from, to, amount; `boundBy` tells which rule produced it |
| `pending` | not mined yet, or mined but not L1-finalized (about 13 minutes on Base) |
| `rejected` | reverted, wrong token, wrong recipient or payer, amount not exactly the expected value, missing matching `AuthorizationUsed` event when `authorizationNonce` is supplied, outside the time window, or the payment response contradicts the expectation |
| `contradictory` | two or more providers completed successfully but disagreed on verdict or transfer data; `observations` lists each completed provider and its verdict; hold and retry later |
| `unavailable` | fewer than two providers returned a usable result, or a node was on the wrong chain; try again |

A `settled` result carries `boundBy` so the rule that produced the verdict is legible in the record: `"authorization"` when `authorizationNonce` was supplied and the matching `AuthorizationUsed(authorizer, nonce)` event was found (amount exact **and** the authorization is the one the caller named), or `"amount-only"` when no nonce was supplied (amount exact, but two identical-amount transfers to the same `payTo` cannot be told apart). `boundBy` is absent on other verdicts. It is also written on every `x402_verify` log line (`null` when not settled).

`facilitatorClaimContradicted` is `true` when the payment response said `success: true` but the verdict is `rejected`. Every result carries `readOnly: true` and `stored: false`.

**Why can a settled transfer have `fundsMoved: false`?** The HTTP verifier reports two separate facts. `verdict: "settled"` means it observed a finalized transfer matching the supplied terms; `evidence` holds the block, transaction hash, `from`, `to` and amount of that on-chain transfer. `fundsMoved: false` (with `readOnly: true` on the same response envelope) describes **the verification call only**: the call is read-only and moved no caller funds. It does **not** mean no on-chain transfer occurred. Use `verdict`, `boundBy` and `evidence` to assess the transfer. Never use `fundsMoved` to decide whether to pay again.

### Caller disambiguation: unknown ≠ failed, observation ≠ delivery

- **Unknown is not payment failure.** `pending`, `unavailable`, `contradictory`, HTTP `429`/`503`, or a missing entry in a merchant ledger/indexer never proves that no payment was made. Hold fulfillment, preserve the reference, and retry the read-only check later — **never auto-repay** on an inconclusive result.
- **RPC disagreement is not payment failure.** `contradictory` means two providers answered and disagreed (e.g., stale node, fork, or mismatched log). Treat it as hold-and-investigate, not as a refund or repayment trigger.
- **Keep entry point, chain observation, and customer fulfillment separate.** Whether a caller enters via REST (`POST /v1/x402/verify`), remote MCP (`verify_x402_settlement`), the local SDK, or an adapter such as the PayStage receipt example, all entry points report the same narrow fact — whether a finalized Circle-native USDC transfer matched the supplied terms (`boundBy: "authorization"` vs `"amount-only"`). Invoice correlation, duplicate-order prevention, and verified customer delivery remain the application's responsibility.

| Layer | What it establishes | What it does **not** establish |
|---|---|---|
| **Entry point** (REST / MCP / SDK / PayStage adapter) | Valid request accepted (`HTTP 200` / structured response, `readOnly: true`, `fundsMoved: false`) | Payment settlement, invoice validity, or permission to retry payment |
| **Observed chain result** (`verdict`, `boundBy`, `evidence`) | Two-node finalized Circle USDC transfer matching supplied `network`, `payTo`, `amount` (and optional `authorizationNonce`) | Off-chain invoice binding, unique order attribution, or service delivery |
| **Verified customer / fulfillment** (merchant app layer) | Application-owned order binding, durable replay claim, and confirmed resource delivery | Substituted by a facilitator `success: true` or an `amount-only` transfer match alone |

## What it checks

- **Provider pool.** Each network lists several keyless public RPC providers (Base: `mainnet.base.org`, PublicNode, dRPC, Tenderly Gateway, Pocket Network, thirdweb; Base Sepolia: `sepolia.base.org`, PublicNode, Tenderly Gateway, thirdweb, Pocket Network). At least two distinct hostnames are required and duplicates are rejected before any network call.
- **Finalized block evidence.** Receipt and finalized headers need valid, nonzero hashes. Conflicting hashes at the same height return `contradictory`. If finalized heights differ, the higher observer must return the same canonical block at the lower finalized height. Missing, malformed or timed-out common-height evidence returns `unavailable`; it never proves non-payment. The output pair is checked at its own common height before any additional completed observer is connected; a lower third head cannot replace that check. Lookups retain the original observers and time budget. Finality timing depends on the network.
- **Quorum of two.** Up to three providers are contacted concurrently. The first two that complete successfully form the quorum and must agree on verdict and evidence fingerprint. A disagreement returns `contradictory` at once, with `observations` (`provider`, `verdict`) for each completed provider, and no further providers are consulted (no majority vote, no searching for a pair that agrees). Fewer than two successes is `unavailable`.
- **Bounded retry and budget.** A failed provider is retried at most once, only if a second success is still needed, inside a 15-second overall budget. Each RPC call has an 8-second timeout. At most 8 provider attempts (at most 40 observation RPC calls plus up to two common-finality lookups) are made per check.
- **Per-provider checks.** `eth_chainId` must match the network (a wrong-chain provider is disqualified). Transaction, receipt and block must agree on hash, block hash and height; a matching Transfer log must carry the same transaction hash and receipt block hash; block not in the future. Only explicit receipt status `0x0` proves a revert; absent or invalid status is unusable evidence. Two rejected observations must also agree on receipt block identity and the observed rejection facts.
- **Finality.** The block must be at or below the `finalized` tag. Only `Transfer` logs from Circle USDC (Base `0x8335…2913`, Base Sepolia `0x036c…cf7e`) count; look-alike tokens are ignored. Exactly one matching transfer to `payTo` (and from the payer when known) for **exactly** `amount` — the `exact` scheme has no over- or under-payment tolerance. When `authorizationNonce` is supplied, the same transaction must contain a unique Circle USDC `AuthorizationUsed(authorizer, nonce)` event whose authorizer is the transfer sender, which binds the transfer to that EIP-3009 authorization rather than to a same-price transfer from another buyer.
- **Payment response.** Network, payer and transaction in the payment response are checked against the expectation before any RPC call.
- Requests send an explicit `User-Agent: BIU.BRAVE-x402-verifier/1.0`, `redirect: "error"` and `credentials: "omit"`.

## HTTP adapter

`src/x402-http.mjs` wraps the verifier for a JSON endpoint (`POST /v1/agent/verify-x402-settlement`):

```json
{
  "network": "eip155:84532",
  "payTo": "0x…",
  "amount": "1000",
  "payer": "0x…",
  "notBefore": 1767000000,
  "notAfter": 1767000600,
  "authorizationNonce": "0x…",
  "transaction": "0x…",
  "paymentResponse": "<base64 X-PAYMENT-RESPONSE header>"
}
```

`network`, `payTo` and `amount` are required; supply `transaction`, `paymentResponse`, or both. Optional: `payer`, `notBefore`, `notAfter`, `authorizationNonce`. Unknown fields are rejected. A valid request returns HTTP 200 with `ok: true`, `schema: "biu-x402-settlement/v1"`, `readOnly: true`, `stored: false`, `fundsMoved: false` and the verifier result.

The request body is **flat**: `network`, `payTo` and `amount` sit at the top level next to `transaction` / `paymentResponse`, and the hosted `POST https://api.usebiu.com/v1/x402/verify` endpoint takes the same flat JSON shape. The local JS library is different — `verifySettlement({ expected: { network, payTo, amount, ... }, transaction })` nests the expected terms under `expected`. To reuse a library example over HTTP, flatten `expected` into the top level and keep `transaction` (and optional `paymentResponse`) beside it.

In the response envelope, `readOnly: true` and `fundsMoved: false` describe the verification call itself: it is read-only and moved no caller funds. They do **not** mean no on-chain transfer occurred — `verdict: "settled"` together with `evidence` reports the observed finalized Circle USDC transfer.

## MCP tool

`src/x402-mcp-tool.mjs` exposes the same check as the MCP tool `verify_x402_settlement` (input schema: `network`, `payTo`, `amount`, optional `payer`, `notBefore`, `notAfter`, `authorizationNonce`, `transaction`, `paymentResponse`). The official public endpoint serves it at `POST https://api.usebiu.com/mcp` (Streamable HTTP, stateless JSON responses; [Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.biubrave%2Fbiu/versions/latest) `io.github.biubrave/biu` `v0.1.3`).

## Structured logs

Each completed check writes one JSON line to `console.log`:

```json
{"event":"x402_verify","at":"…","transport":"http|mcp|library","network":"eip155:84532","transaction":"0x…","verdict":"settled","boundBy":"amount-only","facilitatorClaimedSuccess":null,"facilitatorClaimContradicted":false,"elapsedMs":1234,"attempts":3,"quorum":["https://…","https://…"],"providers":[{"host":"sepolia.base.org","attempts":1,"outcome":"ok","verdict":"settled","elapsedMs":812,"error":null}]}
```

The line never contains request bodies, the `paymentResponse` header, payer addresses or any caller-supplied field other than the transaction hash.

## Try it (read-only, no payment)

`POST https://api.usebiu.com/v1/x402/verify` takes a **flat JSON body**: `network`, `payTo`, `amount` and `transaction` (plus optional `payer`, `notBefore`, `notAfter`, `authorizationNonce`, `paymentResponse`) are all top-level keys, exactly as in the `curl` calls below. This differs from the local JS library, where `verifySettlement({ expected: { network, payTo, amount, ... }, transaction })` nests the expected terms under `expected` (see [Usage](#usage)). `readOnly: true` and `fundsMoved: false` in the response describe the verification call — read-only, no caller funds moved — not the absence of an on-chain transfer; `verdict: "settled"` and `evidence` report the observed transfer.

```bash
# Base Sepolia: a real finalized USDC transfer (expect "verdict":"settled")
curl -sS -X POST https://api.usebiu.com/v1/x402/verify \
  -H 'content-type: application/json' \
  -d '{"network":"eip155:84532","payTo":"0x000000000000000000000000000000000000dEaD","amount":"1000","payer":"0x5c2ff2126359b7acdd73b49b744508d4672875af","transaction":"0x6bfdb4197b545999a38e90e02370c69d85d351f2e6fb558a0cc9a4e3c7336eec"}'

# Base mainnet: any public finalized USDC transfer (third-party, not an x402 payment)
curl -sS -X POST https://api.usebiu.com/v1/x402/verify \
  -H 'content-type: application/json' \
  -d '{"network":"eip155:8453","payTo":"0x8b29dabd6fbb5a09dacbc7978eaed66a8540721d","amount":"20000","transaction":"0xfaee835594fd2ae738013eaae42295147ba0c1941e2ff6b78b9e987d8c27c8f7"}'

# Negative check: same transaction, expected amount one unit higher (expect "verdict":"rejected")
curl -sS -X POST https://api.usebiu.com/v1/x402/verify \
  -H 'content-type: application/json' \
  -d '{"network":"eip155:8453","payTo":"0x8b29dabd6fbb5a09dacbc7978eaed66a8540721d","amount":"20001","transaction":"0xfaee835594fd2ae738013eaae42295147ba0c1941e2ff6b78b9e987d8c27c8f7"}'
```

Run from a terminal or your server: POST without a query string or browser `Origin` header. HTTP 200 means the check ran; inspect the top-level `verdict`. `settled` confirms a transfer, not invoice binding or service delivery. HTTP 429 or 503 is not proof of failed payment. Limits: 4 KB body, 5 requests/60 s per IP and 30 requests/60 s per Cloudflare edge location.

### Node.js: reproduce a positive and a negative (no wallet)

Node 20+, no dependencies or installation:

```bash
node examples/free-api-replay.mjs
```

[`examples/free-api-replay.mjs`](examples/free-api-replay.mjs) is standalone. Save this revision and run it from any directory. It makes up to two serial POST requests to the **free** `https://api.usebiu.com/v1/x402/verify` endpoint, using the existing public Base Sepolia fixture with its authorization nonce. Only the second request's expected amount changes (`1000` → `1001` atomic USDC).

With `x402-settlement-verifier@0.6.2` (or from a repository checkout), run the same checks from an ES module. This prints only a pass/fail summary for the public fixture.

```js
import { runReplay } from "x402-settlement-verifier/replay";
const matched = await runReplay({ write: () => {} });
console.log({ matched });
process.exitCode = matched ? 0 : 1;
```

Both checks must identify the same network and transaction. Neither request supplies a facilitator claim. The expected responses have `facilitatorClaimedSuccess: null`, `facilitatorClaimContradicted: false` and no disagreement observations. The positive must match the recorded parties, token, amount, authorization binding, block and transfer log 37 (`0x25`), with two distinct HTTPS provider hosts and a finalized height covering that block. The negative must report the exact 1000 versus 1001 amount mismatch (`reasonCode: "amount_mismatch"`) with the matching observed 1000-unit transfer evidence and no `boundBy` settlement binding. The v1 API reports this in English. A changed message, missing/tampered evidence, or a different rejection fails the comparison.

Expected fields in the standalone script's output

```text
case=exact-amount     httpStatus=200 status=checked verdict=settled  boundBy=authorization matched=true
case=amount-plus-one httpStatus=200 status=checked verdict=rejected                        matched=true
```

The hosted `verifyViaFreeApi` helper returns `httpStatus`, `scope` (BIU `client` or `edge`), and the raw `retryAfter` header. Default calls make one attempt. For one optional read-only retry, use `verifyViaFreeApi(terms, { retryRateLimit: true, timeoutMs: 75000 })`. Only a BIU 429 with code `RATE_LIMITED`, recognized scope and integer delay in seconds qualifies. The entire delay plus jitter must fit the remaining budget. A 60 s wait exceeds the default 20 s, so queue the check for later. Never retry payment. The direct RPC verifier has a separate provider policy.

Actual output is newline-delimited JSON containing the request, check time, HTTP status, Cloudflare Ray if present, and full verifier response. Exit code 0 means both expected outcomes matched; any other outcome exits 1. A 20-second timeout, redirects, malformed response or HTTP error stops the replay without a retry or payment. `pending`, `unavailable` and `contradictory` remain inconclusive. This is our historical fixture, not an external customer transaction, order association or delivery proof.

To reuse just the HTTP call with an **already-known** transaction:

```js
import { verifyViaFreeApi } from "x402-settlement-verifier/replay";

// Obtain these terms from your original quote, not by copying the observed transfer.
const observation = await verifyViaFreeApi({
  network: "eip155:8453",
  transaction: existingTransactionHash,
  payTo: originalQuote.payTo,
  amount: originalQuote.amountAtomic, // exact integer string; Circle native USDC only
  payer: knownPayer,
  // authorizationNonce: originalAuthorizationNonce, // only if actually known
});
if (observation.status !== "checked") {
  // Preserve an unresolved check. Respect Retry-After for later manual checks.
} else if (observation.result.verdict === "settled") {
  // "checked" validates the envelope only. Compare the reference, original terms,
  // finality and log index before recording an event. Keep order and delivery separate.
} else {
  // Preserve the actual verdict. Do NOT automatically repay, resubmit or fulfill.
}
```

For an example that checks those fields before returning an event key, see the [read-only receipt adapter](docs/paystage-readonly-integration.md). The client does not discover a missing transaction hash, correlate invoices, deduplicate fulfillment or authorize retries. An `amount-only` result does not become an authorization-bound result merely because a quote ID is retained elsewhere. Finalized checks are asynchronous (~13 minutes on Base), not a synchronous release gate. Public RPC history and rate limits may prevent a live replay; the existing conformance-fixture tests remain offline, distinct from a live API call.

## Runnable examples

Three copy-paste, zero-dependency scripts run **100% offline** (no network, no wallet, no signing; synthetic proofs only). See also the [Vercel AI SDK](https://usebiu.com/vercel-ai-sdk.html) and [Python agents](https://usebiu.com/python-agents.html) integration pages.

```bash
node examples/seller-guard-node.mjs                                   # Node seller guard: settled 200, replayed 409, rejected 402
PYTHONPATH=python python3 examples/seller-guard-asgi.py               # Python ASGI middleware demo: 200 / 409 / 402
PYTHONPATH=python python3 examples/python-agent-tools.py              # inspect_x402_challenge + redacted summary + agent tool schemas
```

- [`examples/seller-guard-node.mjs`](examples/seller-guard-node.mjs) — `createX402SellerGuard` + `createMemoryReplayStore`, Express-style middleware, replay rejection demo.
- [`examples/seller-guard-asgi.py`](examples/seller-guard-asgi.py) — `ASGIReplayGuardMiddleware` for FastAPI / Starlette (zero third-party deps).
- [`examples/python-agent-tools.py`](examples/python-agent-tools.py) — `inspect_x402_challenge`, `format_redacted_summary`, and `create_agent_tools()` schemas for CrewAI / OpenAI Agents SDK / PydanticAI.

Each exits `0` when the expected outcomes match. A `settled` verdict proves a finalized transfer, not invoice binding or service delivery.

## Python SDK (`python/biu_x402`)

For Python AI agents (LangChain, CrewAI, FastAPI, OpenAI Agents SDK, PydanticAI) a zero-dependency Python 3.10+ port lives in [`python/biu_x402`](python/README.md). Same unified model, pure standard library, no keys and no funds:

```python
from biu_x402 import biu_prepay_check, biu_audit_x402, biu_verify_payment, X402SellerGuard

decision = biu_prepay_check("https://seller.example.com/paid")     # POST /v1/prepay/check -> biu-prepay-decision/v1
# decision["decision"] in ("allow", "caution", "block"); method is GET or POST only (HEAD rejected client-side)
audit = biu_audit_x402("https://seller.example.com/paid")          # legacy POST /v1/x402/audit -> biu-x402-audit/v1
res = biu_verify_payment({"network": "eip155:8453", "payTo": "0x…", "amount": "1000",
                          "transaction": "0x…"}, protocol="x402")   # free settlement check
# protocol="auto" routes to the unified multi-protocol POST /v1/verify (x402 / Solana / Tempo MPP / L402)
```

Every request sends `User-Agent: biu-x402-python/0.1.6 (+https://usebiu.com)` and JSON `Accept`/`Content-Type` headers, never a browser `Origin`.

It also ships the buyer-side `inspect_x402_challenge` guard, the seller-side `X402SellerGuard` / `MemoryReplayStore` replay guard, a zero-dependency ASGI middleware (`ASGIReplayGuardMiddleware`, works with FastAPI/Starlette) and `create_agent_tools()` for the two super-tools. Tests: `python3 -m unittest discover -s python/tests -v`. See [`python/README.md`](python/README.md).

## Tests

No dependencies. Node 20+.

```bash
npm test
```

The tests use mock fetchers (no network) and cover the quorum, failover, retry, time budget, wrong-chain disqualification, `contradictory` with per-provider observations, exact-amount matching, optional `authorizationNonce` binding, `boundBy` on settled results and log lines, pool validation, the structured log line, the HTTP/MCP adapters, the multi-chain buyer guard (EVM L2s + Solana base58) and the seller replay/idempotency middleware (Express + Web Fetch, concurrent claim races, 402/409/503 mapping).

## Limits worth knowing

- Public RPC providers prune history: most serve only recent blocks (for example the last ~30 days on Pocket Network). Very old transactions may come back `unavailable` because too few providers can serve them.
- Some official RPC endpoints rate-limit datacenter egress heavily (observed: `mainnet.base.org` returning HTTP 429 to Cloudflare Workers); the pool is designed to route around such failures.
- `unavailable` is a normal verdict. It means the check could not be completed, not that payment failed.
- `contradictory` is also a normal verdict: the providers answered and disagreed. Hold as you would on `unavailable`, but the disagreement is itself a signal to investigate (fork, lying provider, or a bad observation).
- This is not a security audit and not a guarantee against a compromised RPC provider. Two agreeing providers are a consistency check, not proof of independent operators: independence is checked by hostname only, and two public endpoints can front the same backend. `evidence.providers` prints which two providers formed the quorum.

## Feedback

Open an issue with a reproducible call or a concrete question. Useful feedback: the x402 network and scheme you use, the facilitator, whether a payment actually settled on chain, and what verdict you expected versus what you got. Do not include private keys, API keys or personal data.

## License

MIT. See [LICENSE](LICENSE).
