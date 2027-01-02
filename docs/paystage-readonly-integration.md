# Verify a historical USDC transfer for a PayStage receipt

BIU maintains this optional read-only [adapter](https://github.com/biubrave/x402-settlement-verifier/pull/4) independently of PayStage. Its publication on npm does not imply adoption or deployment by PayStage. Keep the original signed receipt intact and store the unsigned BIU observation separately.

## Try the npm export offline

With Node.js 20 or later, install the version that includes the adapter and its TypeScript declarations.

```sh
npm install --save-exact x402-settlement-verifier@0.6.2
```

Save this example as `check.mjs` and run `node check.mjs`. Once installed, this example makes no network requests.

```js
import { checkPayStageEvidence } from 'x402-settlement-verifier/paystage';

const observation = await checkPayStageEvidence();
console.log(observation.status, observation.reason); // pending missing_tx_hash
```

Without a transaction hash the adapter skips the verifier. It returns `null` for `network`, `txHash`, `logIndex`, `blockNumber`, `boundBy` and `evidenceKey`. The `scope.proves` list stays empty and `orderBinding` stays `unbound`.

## Reproduce the offline checks

The repository contains the tests and the signed PayStage fixture. Run just the adapter suite with Node.js 20 or later.

```sh
git clone https://github.com/biubrave/x402-settlement-verifier.git
cd x402-settlement-verifier
node --test test/paystage-receipt-evidence.test.mjs
```

The repository's `npm test` command also runs these 19 checks. They inject a local verifier and leave the signed fixture unchanged. The fixture lacks a transaction hash. A separate historical Base Sepolia recording exercises the positive case and checks that `logIndex` is the actual USDC transfer log index (37). Nothing in the signed fixture links it to that transfer. During replay, `checkedAt` records when the adapter ran. It cannot establish when a provider observed the block.

## Map the original terms and the historical reference

Use an existing transaction reference and independently retained payment terms for a sample you are allowed to use. Do not derive the expected amount or recipient from the transfer you are trying to verify. Use the chain's native USDC contract address for `asset`, the CAIP-2 string `eip155:8453` (Base) or `eip155:84532` (Base Sepolia), and a positive integer string in USDC atomic units for `amountAtomic`. Leave the reference absent if none is known. If your sources disagree on the reference, resolve that discrepancy before calling the adapter; this wrapper receives only one candidate reference.

```js
import { checkPayStageEvidence } from 'x402-settlement-verifier/paystage';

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

The `block` field is optional. Calling `observePayment` with a valid reference and terms sends the transaction hash, network, recipient and amount to the [free read-only BIU endpoint](https://api.usebiu.com/v1/x402/verify). Keep signed receipts, invoices, order IDs, authorization headers, wallet credentials and customer data out of the request. This minimal example omits the authorization nonce.

## Interpret the observation

| `status` | Meaning and what to do |
| --- | --- |
| `pending` | No conclusive observation. Missing reference, unavailable verifier, conflicting evidence, and ambiguous outcomes do not prove nonpayment. Use `reason` to distinguish them. |
| `rejected` | The adapter recognized a unique observed amount mismatch; not a direction to retry or charge again. |
| `settled` | A finalized USDC transfer matched the supplied terms. The minimal example produces `boundBy: "amount-only"`. Use `evidenceKey`, `blockNumber`, and `logIndex` to refer to that observation. |

`orderBinding` remains `unbound`, including when settled. The observation does not prove invoice reconciliation, delivery, acceptance, or refund. Keep those states separate and do not change them or trigger another payment from this example. The sidecar exposes `status` rather than the upstream verifier's `verdict` and does not return `finalizedHeight`.

[Adapter source](../examples/paystage-receipt-evidence.mjs) · [Offline tests](https://github.com/biubrave/x402-settlement-verifier/blob/main/test/paystage-receipt-evidence.test.mjs)
