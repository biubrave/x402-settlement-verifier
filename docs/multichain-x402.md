# 6-Chain Circle-Native USDC x402 Verification Guide

Read-only check that an x402 payment really settled as a finalized Circle-native USDC transfer
on Base, Base Sepolia, Polygon PoS, Arbitrum One, OP Mainnet or Ethereum. Holds no keys,
connects no wallet, moves no funds, stores nothing. Works in Node >= 20 and Cloudflare Workers
with zero dependencies (`src/x402-settlement.mjs`).

## Supported networks

| CAIP-2 id | Accepted aliases | Circle-native USDC contract | Explicitly rejected bridged USDC.e | Default public RPC pool |
| --- | --- | --- | --- | --- |
| `eip155:8453` | `base` | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | n/a | 6 providers |
| `eip155:84532` | `base-sepolia` | `0x036CbD53842c5426634e7929541ec2318f3dcf7e` | n/a | 5 providers |
| `eip155:137` | `polygon`, `polygon-pos` | `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` | `0x2791bca1f2de4661ed88a30c99a7a9449aa84174` | 4 providers |
| `eip155:42161` | `arbitrum`, `arbitrum-one` | `0xaf88d065e77c8cc2239327c5edb3a432268e5831` | `0xff970a61a04b1ca14834a43f5de4533ebddb5cc8` | 5 providers |
| `eip155:10` | `optimism`, `op-mainnet` | `0x0b2c639c533813f4aa9d7837caf62653d097ff85` | `0x7f5c764cbc14f9669b88837ca1490cca17c31607` | 4 providers |
| `eip155:1` | `ethereum`, `mainnet` | `0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48` | n/a | 4 providers |

- Bridged `USDC.e` is rejected by **exact native-contract matching** (`net.usdc` must equal the
  Circle address above), not by a denylist. A transfer from any other ERC-20 contract — including
  `USDC.e` on Polygon / Arbitrum / OP Mainnet — returns `verdict: "rejected"`.
- Network input accepts the exact CAIP-2 id or lowercase x402 v1 short-name alias from the table
  above (no automatic trimming or case-folding in `verifySettlement` — callers should normalize
  external input with `.trim().toLowerCase()` first); unknown networks fail closed before any RPC call.
- Each network has its own pool of keyless public RPC providers. A verdict needs a quorum of **two
  distinct-hostname providers** that complete successfully and agree. Pool sizes above are the
  defaults shipped with the library; callers may pass `providers` to override.

## Copy-paste examples

### 1. Local two-node verification (`verifySettlement`)

Nested `{ expected, transaction }` input. By default `verifySettlement` calls the live public RPC
providers below (replace `transaction` with a real finalized hash); pass an injected `fetcher`
option for offline tests (see `examples/multichain-replay.mjs` for a fully self-contained offline
demo).

```js
import { verifySettlement } from "x402-settlement-verifier";

const expected = {
  network: "eip155:137",        // Polygon PoS; aliases "polygon" / "polygon-pos" also work
  payTo: "0x000000000000000000000000000000000000dEaD",
  amount: "1000",               // USDC atomic units, 6 decimals
  payer: "0x5c2ff2126359b7acdd73b49b744508d4672875af", // optional; omit to skip payer check
};
const transaction = "0x" + "ab".repeat(32); // replace with your finalized transaction hash

const result = await verifySettlement({ expected, transaction }, {
  // Two distinct-hostname HTTPS providers minimum; never credentials in URLs.
  providers: [
    "https://polygon-bor-rpc.publicnode.com",
    "https://polygon.drpc.org",
  ],
  log: () => {}, // suppress the one structured JSON log line per check
});

switch (result.verdict) {
  case "settled":
    // result.boundBy is "authorization" (authorizationNonce matched) or "amount-only" (exact amount only)
    console.log("settled", result.evidence.transaction, result.evidence.finalizedHeight);
    break;
  case "rejected":
    console.log("rejected:", result.reason); // e.g. amount mismatch, wrong token, reverted
    break;
  case "pending":
  case "unavailable":
  case "contradictory":
    console.log("inconclusive:", result.verdict, result.reason); // hold, never auto-retry
    break;
}
```

`amount` is USDC atomic units as a string (`"1000"` = $0.001). `evidence` binds the receipt:
`transaction`, `blockNumber`, `blockHash`, `blockTimestamp`, `token`, `from`, `to`, `amount`,
`logIndex`, `finalizedHeight` and the two `providers` that formed the quorum. A `settled` result
proves a finalized transfer matched the expected terms — it does not bind the transfer to an
invoice or prove service delivery.

### 2. Hosted free read-only API

Flat JSON body (all top-level keys), `POST https://api.usebiu.com/v1/x402/verify`. Rate limited:
5 requests/60 s per IP, 30/60 s per Cloudflare edge location. Read-only — no caller funds moved.

```bash
# Polygon PoS: expected terms only; the API returns verdict + evidence, never executes a payment.
curl -sS -X POST https://api.usebiu.com/v1/x402/verify \
  -H 'content-type: application/json' \
  -d '{"network":"eip155:137","payTo":"0x000000000000000000000000000000000000dEaD","amount":"1000","payer":"0x5c2ff2126359b7acdd73b49b744508d4672875af","transaction":"0x00000000000000000000000000000000000000000000000000000000000000ab"}'
```

HTTP 200 means the check ran; inspect the top-level `verdict`. A `settled` response carries
`boundBy`, `evidence.token` (the observed Circle-native USDC contract — bridged `USDC.e` transfers
return `verdict: "rejected"` without `evidence`, and checking `evidence.token` on a hosted
`settled` response provides client defense-in-depth), `evidence.finalizedHeight` and
`evidence.providers`. Non-200 or an unexpected envelope means "check not completed" — preserve the
unknown state, do not repay. `pending` / `unavailable` / `contradictory` are observed verdicts,
not failed payments.

### 3. Seller middleware across multiple chains

Use `createX402SellerGuard` (or the Express / Web Fetch wrappers) with the local two-node
verifier or the hosted endpoint (`mode: "hosted"`). The replay key is the verified finalized
on-chain transfer event: `tx:<network>:<transaction>:<canonical decimal logIndex>`. Network
aliases collapse to their CAIP-2 id, so the same payment yields one key however the network was
spelled — that is the cross-alias replay canonicalization.

```js
import { createFetchX402Guard, buildReplayKey } from "x402-settlement-verifier/middleware";

const TERMS = [
  { network: "eip155:8453",   payTo: "0x…base…", amount: "1000" },   // Base
  { network: "eip155:137",    payTo: "0x…poly…", amount: "5000" },   // Polygon PoS
  { network: "eip155:42161",  payTo: "0x…arb…",  amount: "2000" },   // Arbitrum One
];

const guards = TERMS.map(terms =>
  createFetchX402Guard({
    ...terms,
    // mode: "hosted",   // uncomment to use POST https://api.usebiu.com/v1/x402/verify
  })
);

// Cross-alias canonicalization: same payment, same event key regardless of alias spelling.
const a = buildReplayKey({ network: "polygon", transaction: "0x" + "ab".repeat(32), logIndex: "0x0a" });
const b = buildReplayKey({ network: "eip155:137", transaction: "0x" + "ab".repeat(32), logIndex: "0x0a" });
// a === b === "tx:eip155:137:0xab...:10"
```

Each guard enforces its own `network`/`payTo`/`amount`; within a replay store's lifetime and
scope, a duplicate submission of the same finalized event answers `verdict: "replayed"` (HTTP 409)
instead of releasing twice. When `replayStore` is omitted (as in the minimal snippet above), each
guard uses an independent single-process in-memory store (default 24-hour TTL, lost on process
restart and subject to capacity eviction) — multi-instance or persistent production sellers MUST
pass a shared durable `replayStore` with atomic claims. Non-settled verdicts (`pending` /
`unavailable` / `contradictory` / `rejected`) are HTTP 503/402 and never consume the replay key,
so a later retry can still settle.

## Finality and safety boundaries

**Two-node distinct-hostname quorum.** The first two providers that complete successfully form the
quorum and must agree on verdict and evidence fingerprint. Duplicate hostnames are rejected before
any RPC call. A disagreement returns `contradictory` at once, with each completed provider's
verdict in `observations`; no majority vote, no provider shopping. Fewer than two successes is
`unavailable`.

**Common-anchor finalized-height check.** When the quorum's finalized heights differ, the higher
observer is asked for the canonical block at the lower finalized height and its hash must match the
lower observer's finalized hash — mismatched anchor hashes return `contradictory`, height mismatch
returns `unavailable`. The transfer itself must be at or below the `finalized` block; mined-but-not-finalized
is `pending` (about 13 minutes on Base).

**`fundsMoved: false`.** On the HTTP response envelope (`POST /v1/x402/verify`; local
`verifySettlement()` emits `readOnly: true, stored: false`), `fundsMoved: false` describes **the
verification call itself** — read-only, no caller funds moved, no keys held, nothing stored. It
does **not** mean no on-chain transfer occurred (which is reported by `verdict: "settled"` and
`evidence`). It is not a payment and not an authorization to spend.

**Unknown is not failure.** `unknown` / `pending` / `unavailable` / `contradictory` are not
payment failures — never auto-retry or re-submit settlement on these verdicts. Preserve the
unresolved state and check again later (respecting any `Retry-After` on the hosted API). A settled
verdict proves a finalized Circle-native USDC transfer matched the expected terms; it does not
prove invoice binding, order association, or service delivery. Keep settlement, reconciliation and
fulfilment as separate states.

## Runnable example

`examples/multichain-replay.mjs` is a zero-dependency, fully offline multi-chain demo (synthetic
two-node fetcher; optional `--live` for read-only public-RPC checks). Offline tests live in
`test/test-multichain-example.mjs`.
