# PayStage: verify a historical USDC transfer without paying again

This guide is for evaluating BIU's optional read-only adapter from [draft #4](https://github.com/biubrave/x402-settlement-verifier/pull/4). It is not an upstream PayStage integration, an npm export, or a production deployment. Keep the original signed receipt intact and store the BIU observation separately.

## Reproduce the offline checks

Use Node.js 20 or later and a fresh checkout. The adapter is on the pinned draft commit, not necessarily on `main`.

```sh
git clone https://github.com/biubrave/x402-settlement-verifier.git
cd x402-settlement-verifier
git fetch origin pull/4/head
git checkout --detach e0f2f4a698c755cf925ab2e8efc8611cd131925e
node --test test/paystage-receipt-evidence.test.mjs
```

The tests inject a verifier instead of calling the live service. The published fixture has no transaction hash: it must remain pending with no verifier call and no evidence key. A separate Base Sepolia historical control checks transfer evidence; it does not represent the same checkout. The pinned suite expects 19 passing cases.

An independent clean checkout on 2026-12-28 ran the command above on Node.js `v24.24.0` at the pinned SHA: exit `0`, 19 passed, 0 failed, 0 skipped, 0 cancelled. This verified the offline fixtures only; no live verifier was called. The PR's default `npm test` workflow does not run this separate adapter suite.

## Map the original terms and the historical reference

Use an existing transaction reference and independently retained payment terms for a sample you are allowed to use. Do not derive the expected amount or recipient from the transfer you are trying to verify. Use the chain's native USDC contract address for `asset`, the CAIP-2 string `eip155:8453` (Base) or `eip155:84532` (Base Sepolia), and a positive integer string in USDC atomic units for `amountAtomic`. Leave the reference absent if none is known. If your sources disagree on the reference, resolve that discrepancy before calling the adapter; this wrapper receives only one candidate reference.

```js
import { checkPayStageEvidence } from './examples/paystage-receipt-evidence.mjs';

export function observePayment({ txHash, block, originalQuote }) {
  return checkPayStageEvidence({
    reference: { txHash, block },
    expected: {
      network: originalQuote.network,
      asset: originalQuote.asset,
      payTo: originalQuote.payTo,
      amount: originalQuote.amountAtomic,
    },
  });
}
```

Save this example in the checkout root. `block` is optional. With a transaction reference, the default verifier uses the [free read-only BIU endpoint](https://api.444.loc.cc/v1/x402/verify). This is an opt-in network request: pass no signed receipt, invoice, order ID, authorization header, wallet credentials, or customer data. This minimal example does not bind the payment to an authorization nonce.

## Read the observation, not a fulfillment decision

| `status` | Meaning and what to do |
| --- | --- |
| `pending` | No conclusive observation. Missing reference, unavailable verifier, conflicting evidence, and ambiguous outcomes do not prove nonpayment. Use `reason` to distinguish them. |
| `rejected` | The adapter recognized a unique observed amount mismatch; not a direction to retry or charge again. |
| `settled` | A finalized USDC transfer matched the supplied terms. The minimal example produces `boundBy: "amount-only"`. Use `evidenceKey`, `blockNumber`, and `logIndex` to refer to that observation. |

`orderBinding` remains `unbound`, including when settled. The observation does not prove invoice reconciliation, delivery, acceptance, or refund. Keep those states separate and do not change them or trigger another payment from this example. The sidecar exposes `status` rather than the upstream verifier's `verdict` and does not return `finalizedHeight`.

[Adapter at the pinned revision](https://github.com/biubrave/x402-settlement-verifier/blob/e0f2f4a698c755cf925ab2e8efc8611cd131925e/examples/paystage-receipt-evidence.mjs) · [Pinned offline tests](https://github.com/biubrave/x402-settlement-verifier/blob/e0f2f4a698c755cf925ab2e8efc8611cd131925e/test/paystage-receipt-evidence.test.mjs)
