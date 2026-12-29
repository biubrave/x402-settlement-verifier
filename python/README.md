# biu-x402 — Python SDK

Zero-dependency Python 3.10+ SDK for the [BIU x402 settlement verifier](https://github.com/biubrave/x402-settlement-verifier): two unified super-tools for any Python AI agent framework (LangChain, CrewAI, FastAPI, OpenAI Agents SDK, PydanticAI, …), plus a local buyer guard, a seller replay guard and zero-dependency ASGI middleware.

Pure standard library (`urllib`, `json`, `base64`, `decimal`, `ipaddress`, `threading`, `time`). Read-only: holds no keys, moves no funds, stores nothing.

## Install

```bash
pip install ./python
# or, from the repo checkout:
PYTHONPATH=python python -c "import biu_x402; print(biu_x402.__version__)"
```

## The two unified super-tools

```python
from biu_x402 import biu_prepay_check, biu_verify_payment

# 1) Before spending: free Pre-Pay Guard audit of the seller endpoint.
audit = biu_prepay_check("https://seller.example.com/paid")
if audit.get("verdict") != "safe":
    raise SystemExit(f"risky gate: {audit.get('summary')}")

# 2) After paying: verify the settlement really happened on chain.
res = biu_verify_payment(
    {"network": "eip155:8453", "payTo": "0x…", "amount": "1000",
     "transaction": "0x…"},
    protocol="x402",   # x402 | auto | usdc | solana | mpp | erc8183 | l402
)
if res["verdict"] == "settled":
    ...               # release the paid resource
elif res["verdict"] in ("pending", "unavailable", "contradictory"):
    ...               # NOT proof of non-payment — do not auto-repay
elif res["verdict"] == "rejected":
    ...               # recognized mismatch
```

Both fail **closed**: a non-200 status, malformed JSON or a transport error raises `BiuClientError` instead of reporting success.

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

A canonical replay key is claimed atomically right after a `settled` verdict, so a duplicate or concurrent submission gets `verdict == "replayed"` (HTTP 409). `pending` / `unavailable` / `contradictory` / `rejected` never consume a key.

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

## Agent-framework adapters

```python
from biu_x402 import create_agent_tools

tools = create_agent_tools()          # [{"name", "description", "schema", "handler"}, …]
# Wire into LangChain / CrewAI / OpenAI Agents SDK / PydanticAI in a few lines.
```

## Tests

Zero network calls (mocked `opener`), stdlib `unittest` only:

```bash
python3 -m unittest discover -s python/tests -v
# or under a 3.10+ interpreter:
uv run --python 3.10 python -m unittest discover -s python/tests -v
```
