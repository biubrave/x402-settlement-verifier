"""Seller-side ASGI replay guard (FastAPI/Starlette compatible) — zero deps, offline.
Run: PYTHONPATH=python python3 examples/seller-guard-asgi.py
synthetic_verify stands in for the hosted verifier (production: omit verifier=).
"""
import asyncio, base64, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from biu_x402.middleware import ASGIReplayGuardMiddleware  # noqa: E402

NETWORK, PAY_TO, AMOUNT = "eip155:8453", "0x000000000000000000000000000000000000dEaD", "1000"
GOOD_TX, BAD_TX = "0x" + "ab" * 32, "0x" + "cd" * 32


def synthetic_verify(payload):
    """Settled only for GOOD_TX; rejected otherwise (demo stand-in, no RPC)."""
    if str((payload or {}).get("transaction") or "").lower() == GOOD_TX:
        return {"verdict": "settled", "boundBy": "tx", "reason": "Synthetic settled transfer (demo only).",
                "evidence": {"transaction": GOOD_TX, "from": "0x" + "11" * 20, "to": PAY_TO,
                             "amount": AMOUNT, "logIndex": "0x0"}}
    return {"verdict": "rejected", "reason": "Synthetic mismatch (demo only)."}


async def paid_app(scope, receive, send):
    """The wrapped 'paid resource' app: only reached after the guard settles."""
    body = json.dumps({"ok": True, "released": True,
                       "evidence": scope.get("x402Evidence", {}).get("verdict")}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


def proof_scope(tx):
    raw = base64.b64encode(json.dumps({"transaction": tx, "network": NETWORK}).encode()).decode()
    return {"type": "http", "method": "POST", "path": "/paid",
            "headers": [(b"PAYMENT-RESPONSE", raw.encode())]}


async def run_demo(write=print):
    reached = []

    async def spy_app(scope, receive, send):
        reached.append(True)
        await paid_app(scope, receive, send)

    # ONE middleware (and ONE replay store) shared across requests.
    middleware = ASGIReplayGuardMiddleware(spy_app, network=NETWORK, payTo=PAY_TO,
                                           amount=AMOUNT, verifier=synthetic_verify)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    ok = True
    for name, tx, expected in [("first settlement", GOOD_TX, 200),
                               ("replayed settlement", GOOD_TX, 409),
                               ("rejected payment", BAD_TX, 402)]:
        sent = []

        async def send(message):
            sent.append(message)

        reached.clear()
        await middleware(proof_scope(tx), receive, send)
        status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
        ok = ok and status == expected
        write(f"{name}: HTTP {status} reached_app={bool(reached)}")
    write("Offline demo: synthetic proofs only; a settled verdict is not proof of delivery.")
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if asyncio.run(run_demo()) else 1)
