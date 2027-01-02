# biu-x402 — Python SDK

Zero-dependency Python 3.10+ SDK for the [BIU x402 settlement verifier](https://github.com/biubrave/x402-settlement-verifier): unified super-tools for any Python AI agent framework (LangChain, CrewAI, FastAPI, OpenAI Agents SDK, PydanticAI, …), plus a local buyer guard, a seller replay guard and zero-dependency ASGI middleware.

Pure standard library (`urllib`, `json`, `base64`, `decimal`, `ipaddress`, `threading`, `time`). Read-only: holds no keys, moves no funds, stores nothing.

Every HTTP request sends a clean `User-Agent: biu-x402-python/0.1.6 (+https://usebiu.com)` (override with the `user_agent=` argument), `Accept: application/json` and `Content-Type: application/json`. No browser `Origin` header is ever sent (the live API rejects browser-origin requests and bare `Python-urllib` at the edge).

## Install

```bash
pip install biu-x402
# or, from the repo checkout:
PYTHONPATH=python python -c "import biu_x402; print(biu_x402.__version__)"
```

[![PyPI](https://img.shields.io/pypi/v/biu-x402.svg)](https://pypi.org/project/biu-x402/)

## CLI (1-command check)

Same four subcommands as the JS CLI, stdlib `argparse` only, zero network calls for `redact`.

```bash
python -m biu_x402 audit https://seller.example.com/paid --markdown   # x402 hygiene -> issue-ready table
python -m biu_x402 prepay https://seller.example.com/paid             # decision allow/warn/block + grade/score/reasons
python -m biu_x402 verify --tx 0x… --pay-to 0x… --amount 1000 --network eip155:84532  # share-safe summary
python -m biu_x402 redact < result.json                               # offline: no network, no keys
```

After `pip install biu-x402` the same commands are available as `biu-x402`. Flags: `--method GET|POST`, `--api-base URL`, `--json` (raw envelope), `--protocol auto|x402|solana|usdc` (verify; default `auto` = unified `/v1/verify`, the only endpoint that accepts `--redact`'s `privacyMode`), `--redact`, `--agent-id ID` (prepay), `--file PATH` (redact). `verify` prints `format_redacted_summary` by default. Exit `0` = check ran, `2` = invalid input / HTTP error. HTTP 200 means the check ran, not that payment settled; `pending` / `unavailable` / `contradictory` are not proof of non-payment.

## Rate limits on the free verifier

Catch `BiuClientError` and inspect `status`, `scope` (BIU `client` or `edge`) and `retry_after` (seconds, if known). By default there is one attempt. Only `biu_verify_payment(payload, retry_rate_limit=True, timeout=75)` opts into one retry on the official API after a recognized BIU `RATE_LIMITED` 429 with an integer delay and known scope. The wait plus jitter must fit the remaining budget. The default 15 seconds cannot fit a 60-second delay. Queue a later read-only check without resubmitting payment. Only HTTP 200 can return a result. Inspect its verdict separately.

## The two unified super-tools

```python
from biu_x402 import biu_prepay_check, biu_verify_payment

# 1) Before spending: free unified Pre-Pay Guard decision.
#    POST https://api.usebiu.com/v1/prepay/check  ->  biu-prepay-decision/v1
decision = biu_prepay_check("https://seller.example.com/paid")
# decision["schema"]   == "biu-prepay-decision/v1"
# decision["decision"] in ("allow", "caution", "block")   # default method: POST
# decision["grade"], decision["score"], decision["audit"], decision["discovery"], decision["identity"]
if decision.get("decision") != "allow":
    raise SystemExit(f"do not pay: {decision.get('grade')} {decision.get('score')}")

# 2) After paying: verify the settlement really happened on chain.
res = biu_verify_payment(
    {"network": "eip155:8453", "payTo": "0x…", "amount": "1000",
     "transaction": "0x…"},
    protocol="x402",   # x402 | auto | usdc | solana | mpp | erc8183 | l402
                       # | mpp-charge | mpp-session | l402-proof | l402-invoice
)
if res["verdict"] == "settled":
    # Compare the reference, original terms, finality and log index before recording an event.
    ...               # Check order association, duplicate claims and delivery separately.
elif res["verdict"] in ("pending", "unavailable", "contradictory"):
    ...               # NOT proof of non-payment — do not auto-repay
elif res["verdict"] == "rejected":
    ...               # recognized mismatch
```

### `biu_prepay_check` — unified Pre-Pay Guard (`POST /v1/prepay/check`)

```python
decision = biu_prepay_check(
    "https://seller.example.com/paid",
    method="POST",                 # GET or POST only; HEAD raises BiuMethodError
    max_expected_usd="0.01",       # optional, sent as decimal string maxExpectedUsd
    agent_id="1242407",            # optional ERC-8004 identity lookup
    erc8004_chain="base",          # "base" or "eip155:84532"
)
```

Sends `{"targetUrl": …, "method": …}` to **`/v1/prepay/check`** and returns the live `biu-prepay-decision/v1` envelope (`decision: "allow" | "caution" | "block"`, `grade`, `score`, `audit`, `discovery`, `identity`).

The legacy raw audit envelope (`biu-x402-audit/v1`, `verdict: "good" | …`) is still available as a separate helper:

```python
from biu_x402 import biu_audit_x402

audit = biu_audit_x402("https://seller.example.com/paid")   # POST /v1/x402/audit
# sends {"endpointUrl": …, "method": "POST"}; audit["schema"] == "biu-x402-audit/v1"
```

### `method` contract: `GET` / `POST` only

The live API rejects `method: "HEAD"` with HTTP 400 (`method must be GET or POST`). Both `biu_prepay_check` and `biu_audit_x402` (and the `create_agent_tools()` schema enum) accept only `"GET"` / `"POST"` and raise `BiuMethodError` (a subclass of both `BiuClientError` and `ValueError`) **before any request is sent**.

### `protocol="auto"` — real multi-protocol routing

`VERIFY_PATHS["auto"]` is the unified **`POST /v1/verify`** endpoint (not `/v1/x402/verify`). The request body carries `"protocol": "auto"` and the server detects the protocol from the supplied fields: x402 settlement, Solana SPL transfer, Tempo MPP charge/session, or L402 preimage/invoice. Explicit unified protocols (`"mpp-charge"`, `"mpp-session"`, `"l402-proof"`, `"l402-invoice"`) also post to `/v1/verify` with that `"protocol"` value. The dedicated legacy endpoints (`x402`, `usdc`, `solana`, `mpp`, `erc8183`, `l402`) remain available.

All three helpers fail **closed**: a non-200 status, malformed JSON or a transport error raises `BiuClientError` instead of reporting success.

### `fundsMoved: false` and the flat verify body

The hosted settlement-verifier envelope carries `readOnly: true` and `fundsMoved: false`. These describe **the verification call itself**: the call is read-only and moved no caller funds. They do **not** mean that no on-chain transfer occurred — `verdict: "settled"` together with `evidence` reports the observed finalized Circle-native USDC transfer. Use `verdict`, `boundBy` and `evidence` to assess the transfer, and never use `fundsMoved` to decide whether to pay again.

The hosted endpoints take a **flat JSON body**: `network`, `payTo` and `amount` sit at the top level next to `transaction` / `paymentResponse` — for example `POST https://api.usebiu.com/v1/x402/verify` with `{"network": "eip155:8453", "payTo": "0x…", "amount": "1000", "transaction": "0x…"}`. `biu_verify_payment(payload)` sends exactly this flat shape. (The local JS library differs: `verifySettlement({ expected: { … }, transaction })` nests the terms under `expected`. The Python `X402SellerGuard` flattens them for you when it calls the hosted verifier, so its callers never hand-craft a body.)

## Supported networks (6 Circle-native EVM USDC chains + Solana)

| Chain | CAIP-2 `network` id | Accepted aliases |
|---|---|---|
| Base | `eip155:8453` | `base` |
| Base Sepolia | `eip155:84532` | `base-sepolia` |
| Polygon PoS | `eip155:137` | `polygon`, `polygon-pos` |
| Arbitrum One | `eip155:42161` | `arbitrum`, `arbitrum-one` |
| OP Mainnet | `eip155:10` | `optimism`, `op-mainnet` |
| Ethereum | `eip155:1` | `ethereum`, `mainnet` |
| Solana mainnet | `solana:…` (exposed as `biu_x402.chains.SOLANA_MAINNET`) | `solana`, `solana-mainnet` |

- **Exact Circle-native USDC enforced per chain.** The asset is matched against `CIRCLE_USDC_BY_NETWORK` for the canonical network: on EVM the official Circle-native USDC contract is compared case-insensitively, on Solana the official Circle USDC mint is compared case-sensitively and base58-validated to exactly 32 bytes. Bridged `USDC.e` and look-alike contracts are rejected with `UNSUPPORTED_ASSET` — a USDC contract from another chain is not Circle-native USDC here either.
- **Cross-alias canonicalization.** Every alias resolves to its CAIP-2 id (the Python counterpart of the JS `canonicalNetwork()` is `biu_x402.chains._canonical_network`, wrapped as `canonical_chain_id()` in the runnable example and surfaced through `build_replay_key` / `normalize_stored_replay_key`) *before* policy checks, replay-key construction and hosted-response binding. `polygon-pos` and `eip155:137` are therefore the same network everywhere: a transfer claimed under one spelling is `replayed` (HTTP 409) under every other spelling, with one canonical `tx:<CAIP-2 id>:<tx>:<logIndex>` key. Unknown networks fail closed (the buyer guard answers `UNSUPPORTED_NETWORK`); custom network strings in stored replay keys keep their spelling.
- **Default policy is Base-only.** `inspect_x402_challenge` allows `eip155:8453` unless you opt in with `allowed_networks` (aliases welcome: `allowed_networks=["eip155:8453", "polygon-pos", "arbitrum-one"]`).
- **Scope per surface.** Hosted settlement verification (`biu_verify_payment` and the seller guard's default verifier) covers the six Circle-native EVM USDC networks above; the buyer guard additionally inspects Solana challenges. Solana `payTo` / asset values are never lower-cased.

## Buyer guard (inspect a 402 before signing)

```python
from biu_x402 import inspect_x402_challenge, X402GuardError, validate_outbound_url

result = inspect_x402_challenge(their_402_challenge, max_amount_usd="1.00")
if not result["ok"]:
    print(result["reason"], result["findings"])   # e.g. MISSING_SPEND_CAP, UNSUPPORTED_ASSET
else:
    terms = result["selectedAccept"]              # safe to sign
```

- **Spend cap is mandatory** — no `max_amount_usd` / `max_amount_atomic` blocks with `MISSING_SPEND_CAP`.
- Exact 6-decimal USDC conversion via `decimal.Decimal` (no float drift).
- Only official Circle native USDC per network (Base, Base Sepolia, Ethereum, Arbitrum, Optimism, Polygon, Solana mainnet); Solana addresses are base58-validated to 32 bytes, case-sensitively.
- `validate_outbound_url(url)` blocks non-HTTPS, credentials, IP literals and loopback / private / link-local / `.local` / `.internal` hosts.

## Seller replay guard

```python
from biu_x402 import X402SellerGuard, MemoryReplayStore

guard = X402SellerGuard(
    "eip155:8453", "0x…payTo…", "1000",
    replay_store=MemoryReplayStore(),   # thread-safe, TTL, bounded
)
result = guard.guard({"transaction": "0x…"})
# result["ok"] / result["verdict"] in {settled, replayed, rejected, pending, unavailable, contradictory}
# result["http_status"] in {200, 409, 402, 503}
```

A canonical replay key is the verified finalized on-chain transfer event — `tx:<network>:<transaction>:<canonical decimal logIndex>` — claimed atomically right after a `settled` verdict, so a duplicate or concurrent submission gets `verdict == "replayed"` (HTTP 409). The chain event is the single replay identity; an `authorizationNonce` is an extra verification requirement, not a separate replay namespace, so a shared store cannot claim the same event twice across binding modes. The key is built only from the verified result's `evidence.transaction` and `evidence.logIndex`, never from caller input; a settled result missing either, with a malformed index, or (on EVM networks) with a transaction id that is not a non-zero 32-byte hex hash fails closed with HTTP 503 and claims nothing. `pending` / `unavailable` / `contradictory` / `rejected` never consume a key.

**Merchant-configured nonce wins.** When the guard is created with `authorizationNonce`, that value is validated as a `0x`-prefixed 32-byte hex string and always used; a caller-supplied `proof["authorizationNonce"]` is validated the same way. If both are present and differ (case-insensitively), the guard answers HTTP `402` with `verdict == "rejected"`, `evidence: None` and reason `"Authorization nonce conflicts with configured payment terms."` **before** calling any verifier or touching the replay store (no verification request, no claim). The same nonce differing only by hex case is accepted, and a caller nonce can never silently replace the configured one.

**Hosted mode binds the response to the request.** Before accepting a hosted `settled` response, the adapter re-checks the response against the exact terms it requested: `boundBy` must match the requested rule (`"authorization"` when an `authorizationNonce` was requested, otherwise `"amount-only"`); `evidence.transaction` must be a non-zero 32-byte hex hash equal to the requested `transaction` (or the transaction decoded from `paymentResponse` when no `transaction` was sent); a top-level `transaction`, when present, must match `evidence.transaction`; a top-level `network`, when present, must canonicalize to the requested network; `evidence.to` must match `payTo` (case-insensitive for EVM) and `evidence.amount` must be a positive integer string equal to `amount`; `evidence.from` must match `payer` when one was requested, and is required for authorization-bound settlements; a top-level `authorizationNonce`, when present, must match the requested nonce (the hosted schema does not emit it, so its absence is accepted). Any mismatch or malformed field is returned as `unavailable` (HTTP `503`) and claims nothing.

### Upgrading a replay store

`normalize_stored_replay_key(key)` is the reviewed migration helper for stored keys written by earlier releases. For `tx:<network>:<transaction>:<hex|decimal logIndex>` it returns the canonical event key `tx:<network>:<transaction>:<decimal logIndex>`:

- known network aliases are matched after trimming and lower-casing and collapse to their CAIP-2 id (`base` → `eip155:8453`, `base-sepolia` → `eip155:84532`, `ethereum`, `arbitrum`, `optimism`, `polygon`, `solana` / `solana-mainnet` → their canonical id); unknown or custom networks keep their spelling and case;
- EVM 32-byte hex transaction hashes are lower-cased; non-EVM transaction ids (e.g. Solana base58) keep their case;
- hex and decimal log indices both become canonical decimal (`0x2d` → `45`); negative or invalid indices return `None`;
- legacy `authorization:<network>:<payer>:<nonce>` keys return `None` — they carry no transaction or log index and cannot be mapped to a chain event;
- unknown prefixes and any other non-canonical encodings also return `None`: nothing here rewrites custom key schemes automatically, so audit every stored key explicitly with your own rules before migrating.

Replay keys identify the verified chain event; distinct indices identify separate events, without proving order binding or delivery. Use nonnegative safe integers through `9007199254740991` or decimal / `0x` strings up to 80 characters. Missing or invalid indices yield HTTP 503. Authorization-bound settlements claim the same event key as amount-only settlements.

For a shared or persistent store, the guard performs synchronous read-only `has` checks for retired namespaces (old lowercase unpadded hex transaction indices, and `authorization:<network>:<payer>:<nonce>` claims written by Python 0.1.3 and JS 0.5.4 — the latter only when the proof carries a nonce) and then makes one atomic decimal `claim` on the event key. It never writes two keys, and it assumes legacy writers have stopped.

**Cutover is a hard stop, not a background migration.** A requested-binding (no-nonce) request carries no nonce, so it cannot match a legacy `authorization:<network>:<payer>:<nonce>` key at all. Operators migrating an existing shared fulfillment store MUST therefore freeze/pause **all** fulfillment writers sharing that store or tenant for the duration of the cutover (or isolate the new store and wait for every active legacy TTL to expire) — an un-paused old-SDK writer can still double-deliver during or after the switch. Then:

1. With all writers paused, snapshot the live records and run `normalize_stored_replay_key(key)` from `biu_x402` over a copy. Review every unmapped key (`None`) and every collision before resuming, including every legacy `authorization:` key and any custom encodings.
2. Migrate active legacy claims to the canonical event key, preserving metadata and the remaining/latest TTL. Map each legacy `authorization:` claim to its settled event (`tx:<network>:<transaction>:<decimal logIndex>`) from your order records and store that event claim with at least the same expiry; if it cannot be mapped, keep it until expiry and block event-key writes for that authorization — never delete it to free an event. Keep non-expiring (permanent) claims indefinitely. Verify that every active record maps to a blocked event, including padded and mixed-case indices.
3. Switch all writers together using a durable store with a unique constraint / atomic insert. Keep the old data for audit. Before rollback, reconcile claims made since cutover: restoring an older snapshot alone could allow a second delivery.

`MemoryReplayStore()` is for a single process only. Defaults: **24 h TTL** (`ttl_seconds`), bounded capacity (10,000 entries by default with oldest-first eviction), and **all claims are lost on restart** — it is not durable across restarts or instances. Production deployments require a durable store with an atomic unique constraint (e.g. a database unique key or conditional insert).

## ASGI middleware (FastAPI / Starlette, no framework import)

```python
from fastapi import FastAPI
from biu_x402 import ASGIReplayGuardMiddleware, X402SellerGuard

app = FastAPI()
app = ASGIReplayGuardMiddleware(
    app, network="eip155:8453", payTo="0x…", amount="1000",
)
```

Reads the `PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE` header, enforces the replay guard, and only forwards to your app on a first `settled` claim (injecting `scope["x402Evidence"]`). `rejected` → 402, `replayed` → 409, `pending`/`unavailable`/`contradictory` → 503.

### Multi-chain seller gate (FastAPI / Starlette, shared replay protection)

One guard per chain, **one shared replay store**: because replay keys canonicalize the network (`polygon-pos` → `eip155:137`, `arbitrum-one` → `eip155:42161`), a finalized transfer cannot be claimed twice — whichever alias spelling of its chain the proof arrives through. Without `verify=` each guard uses the hosted read-only verifier; pass `verify=` only to inject a custom verifier (tests, offline demos).

```python
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from biu_x402 import MemoryReplayStore, X402SellerGuard, get_proof_from_headers

app = FastAPI()
PAY_TO, AMOUNT = "0x…payTo…", "1000"
store = MemoryReplayStore()            # ONE store shared by every chain gate
gates = {                              # one gate per supported chain, aliases welcome
    network: X402SellerGuard(network, PAY_TO, AMOUNT, replay_store=store)
    for network in ("eip155:8453", "polygon-pos", "arbitrum-one")
}

def seller_gate(chain: str, request: Request):
    """Verify the proof on `chain` and atomically claim its replay key once."""
    result = gates[chain].guard(get_proof_from_headers(request.headers) or {})
    if not result["ok"]:
        return JSONResponse(status_code=result["http_status"],
                            content={"verdict": result["verdict"], "reason": result.get("reason")})
    return {"released": True, "chain": chain, "evidence": result["evidence"]}

@app.post("/paid/base")        # sync handlers: the hosted verify call is blocking
def paid_base(request: Request):
    return seller_gate("eip155:8453", request)

@app.post("/paid/polygon")
def paid_polygon(request: Request):
    return seller_gate("polygon-pos", request)

@app.post("/paid/arbitrum")
def paid_arbitrum(request: Request):
    return seller_gate("arbitrum-one", request)
```

Status mapping matches the middleware: settled → 200, `rejected` → 402, `replayed` → 409, `pending`/`unavailable`/`contradictory` → 503. `MemoryReplayStore` is single-process only — production needs a durable store with an atomic unique constraint (see above). A runnable offline version of this multi-chain gate (injected verifier, zero network) is [`python/examples/multichain_quickstart.py`](examples/multichain_quickstart.py).

## Agent-framework adapters

```python
from biu_x402 import create_agent_tools

tools = create_agent_tools()          # [{"name", "description", "schema", "handler"}, …]
# Wire into LangChain / CrewAI / OpenAI Agents SDK / PydanticAI in a few lines.
```

## Runnable examples

[`python/examples/multichain_quickstart.py`](examples/multichain_quickstart.py) is a fully offline runnable demo of the multi-chain model above — `canonical_chain_id()` alias resolution across all six EVM networks, `inspect_x402_challenge()` pre-pay guard blocks (over-cap price, non-Circle asset) and the multi-chain `X402SellerGuard` replay behaviour via an injected offline verifier:

```bash
PYTHONPATH=python python3 python/examples/multichain_quickstart.py    # exits 0 when every check passes
```

## Tests

Zero network calls (mocked `opener`), stdlib `unittest` only:

```bash
python3 -m unittest discover -s python/tests -v
# or under a 3.10+ interpreter:
uv run --python 3.10 python -m unittest discover -s python/tests -v
```

## Publishing to PyPI (Trusted Publishing, zero secrets)

Releases are published by `.github/workflows/publish-pypi.yml` with PyPI OIDC Trusted Publishing — no `PYPI_API_TOKEN` or repository secret is stored.
One-time PyPI setup (*Your projects → Publishing → Add a new pending publisher*): PyPI Project Name `biu-x402`, Owner `biubrave`, Repository `x402-settlement-verifier`, Workflow `publish-pypi.yml`, Environment left empty.
Maintainers bump `version` in `python/pyproject.toml`, `__version__` in `python/biu_x402/__init__.py` and `SDK_VERSION` in `python/biu_x402/client.py`, then run the workflow (default `dry_run: true` only tests/builds) or publish a GitHub release.
