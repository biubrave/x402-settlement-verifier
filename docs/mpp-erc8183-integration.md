# MPP and ERC-8183: read-only integration trial

For API, inference and data-service operators, and agent-job platforms. These examples use existing public historical records. They need no wallet, payment, signup or installation. They do not create new payments, release escrow or update your books.

## Run a public control first

From a checkout of this repository:

```sh
curl --fail-with-body --max-time 25 -H 'content-type: application/json' --data-binary @examples/payment-evidence/mpp-charge.json https://api.usebiu.com/v1/mpp/verify
curl --fail-with-body --max-time 25 -H 'content-type: application/json' --data-binary @examples/payment-evidence/erc8183-release.json https://api.usebiu.com/v1/erc8183/verify
curl --fail-with-body --max-time 25 -H 'content-type: application/json' --data-binary @examples/payment-evidence/erc8183-refund.json https://api.usebiu.com/v1/erc8183/verify
```

A 200 response means a check completed. Read `verdict` and `scope.proves` rather than deciding from the HTTP status. The MPP control has historically returned `settled` with `finalized-transfer` and `expected-memo-match`; the ERC-8183 controls have returned `matched` with `released` or `refunded`. RPC conditions can change. A timeout, 429, pending, unavailable or observer disagreement is not evidence of nonpayment and must never trigger a new payment. Keep the original transaction reference; respect Retry-After without a busy retry loop. Send no browser Origin header.

The service currently limits requests per IP and edge. Run individual controls, not a load test. Results are read-only and are not stored as an order ledger.

## Attach one authorized closed record

Start with one record you operate and have permission to use. Your order, invoice, delivery status and private identifiers stay in your own environment. Do not send API credentials, payment authorizations, bearer receipts, customer prompts or raw work products.

### MPP API / inference / data-service reconciliation

For an existing Tempo direct transfer, independently take the expected terms from your own trusted quote: `network: eip155:4217`, TIP-20 `currency`, direct `recipient`, exact atomic-unit `amount`, and the existing `transaction`. Optional `payer` and a known public `expectedMemo` narrow the check. Remove the public sample's memo when replacing the sample unless it really belongs to your payment. Supply original challengeRealm/challengeId together only if your own record establishes them. Do not copy expected terms from the observation you are trying to verify.

The direct-transfer endpoint proves only the reported finalized transfer and supported memo binding. Stripe balance credit, prepaid usage, split transfers, refunds, API delivery and your order binding require separate records. MPP on Base, Stellar and other methods is not interchangeable with this Tempo adapter. Session cumulative amounts are not individual-call receipts: discuss the channel/opening/settlement record separately at `/v1/mpp/session/verify`.

### ERC-8183 escrow reconciliation

Keep `network + contract + jobId + transaction` together. Current supported deployments are:

| Network | Contract | Scope |
| --- | --- | --- |
| Base `eip155:8453` | `0x5009abb3a309115a4a682c66baf3bc9e0329bab7` | Existing BitAgent V2 job events and native USDC movement |
| Base Sepolia `eip155:84532` | `0x4eccb1c56e7c573f7dc7500bdbaf13b6fef7cb33` | Existing reference deployment and test USDC |

A different deployment needs an ABI/asset/event review and a permitted historical sample before compatibility can be claimed. Do not substitute an allowlisted contract address for your own. `JobSubmitted` or an evaluator decision is not by itself a payment. Examine separately the job event, matching token movement and movement status. A prior refund or release does not prove the current whole-job state, customer identity, work quality or delivery. Evidence is `orderBinding: unbound`; your application retains responsibility for linking its order and preventing duplicate credits.

## Define a useful integration trial

1. An operator runs a public control and records the returned verdict, timestamp and evidence scope.
2. The operator chooses one already-closed, authorized record and retains its trusted expected terms and order mapping locally.
3. Compare the independent observation with the operator's own ledger. List settlement, order linkage and delivery separately. No automatic credit, refund, escrow action or repayment.
4. The operator identifies a real recurring workflow where this comparison would save manual work, its integration owner and a measurable acceptance condition, such as flagging an unmatched transfer without releasing a second payment.
5. If there is value, discuss a paid pilot for a defined recurring reconciliation or integration-support scope. Budget, volume, support expectations and price must be agreed separately; this example creates no purchase, fee, SLA or delivery-date commitment.

A one-off sample is not a production integration. Continuous use needs operator-side execution evidence; willingness to pay needs an explicit written statement, and revenue needs an actual attributable commercial payment. No transfer is required just to evaluate these examples.

For a technical response, open an issue in this public repository with the protocol, deployment, non-sensitive integration question, and whether the proposed record is public or merely available for an authorized private comparison. Do not post private samples. The operator may instead run the comparison locally and share only the conclusion.
