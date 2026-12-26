# Independent settlement verification for x402: a technical note

*2026-12-25. Author: biubrave. Disclosure: written with AI assistance and reviewed before publication. Updated 2026-12-26 after public feedback: exact-amount matching, `contradictory` verdict, optional `authorizationNonce` binding, `boundBy` rule marker on settled results.*

## The gap

In x402, the seller hands payment verification and settlement to a facilitator and releases the paid resource on the facilitator's response. A `SettleResponse` with `success: true` is a claim by that intermediary, not a fact the seller checked.

- Wang et al., "When HTTP 402 Meets the Blockchain" (arXiv:2607.19545, USENIX Security 2026) tested 15 major facilitators and reported at least one rule violation at every one; over 93% of the merchant servers they observed were bound to a single facilitator. Service released before settlement actually landed was demonstrated end to end.
- Protocol threads keep hitting the same edge from the other side: a settle call that times out while the transaction is still pending (x402-foundation/x402#4900), settle responses that cannot say "not yet" (#3208), paid-but-undelivered recovery (#4774), and `SettleResponse.transaction` meaning different things per scheme (#4891).

An independent check does not fix a facilitator. It answers one narrower question the seller can act on: **is there a finalized Circle USDC transfer on chain that matches what I asked for?**

## What "independent" means here

The check takes the seller's own expectation — `network`, `payTo`, `amount` (USDC atomic units), optionally `payer`, `notBefore`, `notAfter`, `authorizationNonce` — plus either the settlement transaction hash or the base64 `PAYMENT-RESPONSE` header, and returns:

| verdict | meaning |
|---|---|
| `settled` | finalized Circle USDC transfer to `payTo` for exactly `amount`, agreed by two independent RPC providers; carries `boundBy` (`authorization` when `authorizationNonce` was supplied and matched, `amount-only` otherwise) |
| `pending` | not mined yet, or mined but not at or below the `finalized` block |
| `rejected` | reverted, wrong token, wrong recipient or payer, amount not exactly the expected value, missing matching `AuthorizationUsed` event when `authorizationNonce` is supplied, outside the time window, or the payment response contradicts the expectation |
| `contradictory` | two or more providers answered and disagreed on verdict or transfer data; `observations` lists each provider and its verdict |
| `unavailable` | fewer than two providers returned a usable result, or a node was on the wrong chain |

Design choices that follow from "don't trust the intermediary":

- **Two agreeing providers.** The first two distinct-hostname providers that complete successfully form the quorum and must agree on verdict and evidence fingerprint. A disagreement returns `contradictory` at once, with each completed provider's verdict in `observations`, and no further providers are consulted: no majority vote, no searching for a pair that agrees. `contradictory` and `unavailable` call for the same action (hold), but only `contradictory` means the nodes actually answered and differed.
- **Finality, not inclusion.** The transfer must be at or below the `finalized` tag. On Base that is about 13 minutes after inclusion. This makes the check useful for reconciliation and post-incident evidence, and unsuitable as a synchronous release gate.
- **Only Circle USDC, only real transfers, exact amount.** A matching `Transfer` log must come from the Circle USDC contract on that chain, must be the only matching transfer, must carry the same transaction and block hash as the receipt, and must equal the expected `amount` exactly — "at least" would let a different buyer's same-price payment stand in for this purchase. Look-alike tokens are ignored. When `authorizationNonce` (the EIP-3009 nonce from the payment payload) is supplied, the same transaction must also contain a unique Circle USDC `AuthorizationUsed(authorizer, nonce)` event with the authorizer equal to the transfer sender, binding the transfer to that authorization. Every `settled` result states which rule produced it: `boundBy: "authorization"` when the nonce was supplied and matched, `boundBy: "amount-only"` when no nonce was supplied — so two settled rows are distinguishable without changing the verdict vocabulary.
- **Facilitator claim is an input, not the answer.** Network, payer and transaction in the payment response are checked against the expectation before any RPC call; `facilitatorClaimContradicted` is `true` when the response claimed success but the chain says `rejected`.

## What we measured

Staging endpoint (`POST https://biu-agent-api-staging.yfsign88.workers.dev/v1/agent/verify-x402-settlement`, free, rate-limited, server-to-server), 2026-12-25:

- **96/96 `settled`** over 2 hours 8 minutes (48 Base Sepolia, 48 Base mainnet; known finalized transactions; 5 thirty-minute windows). Worker-internal time 313–774 ms, median 468 ms.
- The provider pool was not optional. In the same window's Workers Logs, `mainnet.base.org` returned **HTTP 429 on 48/48 calls** from the Cloudflare Workers egress, and `sepolia.base.org` on 32/48. With a fixed pair (`base.org` + PublicNode) the same check answered `unavailable` in 32 of 36 samples. The pool routed around the rate-limited endpoints to PublicNode, dRPC and Tenderly Gateway.
- A negative check (same transaction, expected amount one unit higher) returns `rejected` with `facilitatorClaimContradicted: true` when the payment response claimed success.

These numbers are from one staging deployment and two fixed transactions. They show the check works; they are not a demand signal and not a production SLA.

## Limits

- Base (`eip155:8453`) and Base Sepolia (`eip155:84532`), Circle native USDC, single `exact`-scheme transfers only. No `upto`, `batch-settlement`, `clearing`, `auth-capture`, non-EVM chains or look-alike tokens.
- No nonce or replay registry: a replayed authorization that already settled is visible on chain as the same single transfer; deciding whether that transfer was "used" belongs to the seller's order book. The optional `authorizationNonce` check binds one transfer to one EIP-3009 authorization; it does not record that the nonce was used before.
- Public RPC providers prune history (for example the last ~30 days on Pocket Network); very old transactions may come back `unavailable`.
- Two agreeing providers are a consistency check, not proof of independent operators: independence is checked by hostname only, and two public endpoints can front the same backend. `evidence.providers` prints which two providers formed the quorum. This is not a security audit.
- The staging endpoint has no SLA and holds no keys, moves no funds and stores nothing; Cloudflare Workers Logs keep invocation metadata and one structured `x402_verify` line per check for up to 7 days.

## Try it

```bash
# Base Sepolia: a real finalized USDC transfer (expect "verdict":"settled")
curl -sS -X POST https://biu-agent-api-staging.yfsign88.workers.dev/v1/agent/verify-x402-settlement \
  -H 'content-type: application/json' \
  -d '{"network":"eip155:84532","payTo":"0x000000000000000000000000000000000000dEaD","amount":"1000","payer":"0x5c2ff2126359b7acdd73b49b744508d4672875af","transaction":"0x6bfdb4197b545999a38e90e02370c69d85d351f2e6fb558a0cc9a4e3c7336eec"}'

# Base mainnet: a public finalized USDC transfer (third-party, not an x402 payment)
curl -sS -X POST https://biu-agent-api-staging.yfsign88.workers.dev/v1/agent/verify-x402-settlement \
  -H 'content-type: application/json' \
  -d '{"network":"eip155:8453","payTo":"0x8b29dabd6fbb5a09dacbc7978eaed66a8540721d","amount":"20000","transaction":"0xfaee835594fd2ae738013eaae42295147ba0c1941e2ff6b78b9e987d8c27c8f7"}'
```

Code, tests and the MCP tool: <https://github.com/biubrave/x402-settlement-verifier> (MIT). Feedback is welcome as an issue there: the network and scheme you use, the facilitator, and what you expected versus what you got.
