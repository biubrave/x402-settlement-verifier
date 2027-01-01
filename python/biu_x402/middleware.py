"""Seller-side x402 replay / idempotency guard and zero-dependency ASGI middleware.

Pure standard-library, zero-dependency Python port of the seller side of the BIU
x402 verifier (``src/x402-middleware.mjs``).  Solves the #1 seller-side x402 pain
point: concurrent ``/settle`` requests for the same payment, or a replayed
transaction hash / EIP-3009 authorization nonce settling the same resource twice.

A canonical replay key is the verified finalized on-chain transfer event
(``network`` + ``transaction`` + canonical decimal ``logIndex``), never the binding
mode, and is claimed atomically immediately after a ``settled`` verdict, so a
duplicate or concurrent re-submission answers ``verdict == "replayed"`` (HTTP 409)
instead of re-releasing the paid resource.  An ``authorizationNonce`` is an extra
verification requirement, not a separate replay namespace.  A ``pending`` /
``unavailable`` / ``contradictory`` / ``rejected`` verdict never consumes a key, so
a later retry may still settle.

The guard holds no keys and moves no funds.  It verifies a settlement with
:func:`biu_x402.client.biu_verify_payment` (or a custom verifier you supply),
then enforces idempotency in the replay store.
"""

from __future__ import annotations

import base64
import json
import re
import threading
import time
from typing import Any, Callable, Dict, Mapping, Optional

from .client import biu_verify_payment
from .chains import _canonical_network

__all__ = [
    "MemoryReplayStore",
    "X402SellerGuard",
    "ASGIReplayGuardMiddleware",
    "build_replay_key",
    "normalize_stored_replay_key",
    "decode_payment_response_proof",
    "get_proof_from_headers",
]

VERDICTS = frozenset(
    {"settled", "pending", "rejected", "contradictory", "unavailable"}
)
DEFAULT_MAX_ENTRIES = 10000
DEFAULT_TTL_SECONDS = 86400


class MemoryReplayStore:
    """Bounded, TTL'd, thread-safe in-memory store of claimed replay keys.

    ``claim(key, metadata)`` is atomic under a :class:`threading.Lock`: exactly
    one thread wins each key, so concurrent duplicate settlements are collapsed
    to a single ``claimed: True``.  ``release(key)`` forgets a key so a later
    claim can win (used when a claim did not actually settle).  ``has(key)`` is
    a cheap read.  Nothing is persisted across process restarts.
    """

    def __init__(self, *, max_entries: int = DEFAULT_MAX_ENTRIES,
                 ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        if isinstance(max_entries, int) and not isinstance(max_entries, bool) and max_entries > 0:
            self._limit = max_entries
        else:
            self._limit = DEFAULT_MAX_ENTRIES
        if isinstance(ttl_seconds, int) and not isinstance(ttl_seconds, bool) and ttl_seconds > 0:
            self._ttl = ttl_seconds
        else:
            self._ttl = DEFAULT_TTL_SECONDS
        self._lock = threading.Lock()
        self._map: Dict[str, Dict[str, Any]] = {}

    def _prune(self, now: float) -> None:
        expired = [k for k, v in self._map.items() if v["expiresAt"] <= now]
        for k in expired:
            self._map.pop(k, None)
        while len(self._map) > self._limit:
            # bounded eviction: drop the oldest-inserted key
            self._map.pop(next(iter(self._map)), None)

    def claim(self, key: str, metadata: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        if not isinstance(key, str) or not key:
            raise ValueError("Replay claim requires a non-empty string key.")
        key = normalize_stored_replay_key(key) or key
        now = time.time()
        with self._lock:
            self._prune(now)
            existing = self._map.get(key)
            if existing is not None and existing["expiresAt"] > now:
                return {"claimed": False, "existing": dict(existing.get("metadata") or {})}
            entry = {
                "expiresAt": now + self._ttl,
                "metadata": dict(metadata or {}),
            }
            self._map[key] = entry
            return {"claimed": True}

    def release(self, key: str) -> None:
        with self._lock:
            self._map.pop(normalize_stored_replay_key(key) or key, None)

    def has(self, key: str) -> bool:
        key = normalize_stored_replay_key(key) or key
        now = time.time()
        with self._lock:
            existing = self._map.get(key)
            if existing is None or existing["expiresAt"] <= now:
                return False
            return True

    def __len__(self) -> int:
        with self._lock:
            self._prune(time.time())
            return len(self._map)


def _replay_index(value: Any) -> Optional[int]:
    """Match the JS SDK's exact integer range and bounded ASCII syntax."""
    if isinstance(value, str) and len(value) <= 80 and re.fullmatch(r"0[xX][0-9A-Fa-f]+|[0-9]+", value):
        value = int(value, 16 if value[:2].lower() == "0x" else 10)
    return value if type(value) is int and 0 <= value <= 2**53 - 1 else None


def normalize_stored_replay_key(key: str) -> Optional[str]:
    """Normalize a stored transaction-event key for a reviewed migration.

    ``tx:<network>:<tx>:<hex|decimal>`` maps to the canonical decimal
    ``tx:<network>:<tx>:<logIndex>``.  Legacy
    ``authorization:<network>:<payer>:<nonce>`` keys carry no transaction or log
    index and cannot be mapped to a chain event, so they return ``None`` for manual
    review (map them through order records before cutover; never delete them to
    free an event).  Unknown keys also return ``None``.
    """
    if not isinstance(key, str):
        return None
    if not key.startswith("tx:"):
        return None
    parts = key[3:].rsplit(":", 2)
    if len(parts) != 3 or not all(parts):
        return None
    index = _replay_index(parts[2])
    return f"tx:{parts[0]}:{parts[1]}:{index}" if index is not None else None


def _legacy_authorization_key(*, network: Any, payer: Any,
                              authorization_nonce: Any) -> Optional[str]:
    """Rebuild the retired ``authorization:<network>:<payer>:<nonce>`` key.

    Early published SDKs stored authorization-bound claims under that namespace.
    It has no chain-event identity, so it is never written again; it is only read
    so an existing claim keeps blocking the same authorization proof.
    """
    if not network or not authorization_nonce:
        return None
    canonical = _canonical_network(network)
    key_network = canonical if canonical is not None else network
    solana = (isinstance(network, str) and network.startswith("solana:")) or (
        canonical is not None and canonical.startswith("solana:")
    )

    def norm(v: Any) -> Any:
        if solana:
            return v
        return v.lower() if isinstance(v, str) else v

    return f"authorization:{key_network}:{norm(payer) or ''}:{norm(authorization_nonce)}"


def build_replay_key(*, network: Optional[str], boundBy: Optional[str] = None,
                     authorizationNonce: Optional[str] = None,
                     payer: Optional[str] = None, transaction: Optional[str] = None,
                     logIndex: Optional[Any] = None) -> Optional[str]:
    """Build the canonical replay key for a verified settled transfer event:
    ``tx:<network>:<transaction>:<logIndex>``.

    The finalized on-chain transfer (network + transaction + canonical decimal log
    index) is the single durable identity of a settlement, whatever verification
    rule produced the verdict.  ``boundBy``, ``authorizationNonce`` and ``payer``
    are accepted for backwards call compatibility but never change the key: an
    EIP-3009 authorization is an extra verification requirement, not a separate
    replay namespace.

    Known network aliases ("base", "solana", "solana-mainnet", ...) canonicalize
    to their CAIP-2 id so the same payment yields one key however the network was
    spelled; unknown networks keep their string verbatim.  EVM hashes/addresses
    are lower-cased; Solana values keep their case.
    Returns None when network, transaction or a valid logIndex is missing.
    """
    if not isinstance(network, str) or not network:
        return None
    if not isinstance(transaction, str) or not transaction:
        return None
    canonical = _canonical_network(network)
    # Known aliases ("base", "solana", "solana-mainnet", ...) collapse to their
    # canonical CAIP-2 id so the same payment yields the same key regardless of
    # alias spelling. Unknown/custom networks (e.g. a Solana Devnet CAIP-2) stay
    # verbatim, case included.
    key_network = canonical if canonical is not None else network
    solana = network.startswith("solana:") or (
        canonical is not None and canonical.startswith("solana:")
    )

    def norm(v: Any) -> Any:
        if solana:
            return v
        return v.lower() if isinstance(v, str) else v

    index = _replay_index(logIndex)
    if index is None:
        return None
    return f"tx:{key_network}:{norm(transaction)}:{index}"


def decode_payment_response_proof(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    """Decode a base64 PAYMENT-RESPONSE / X-PAYMENT-RESPONSE header.

    Returns a proof dict (or None when absent/undecodable):
    ``{paymentResponse, transaction, network, payer}``.
    """
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 8192:
        return None
    try:
        text = base64.b64decode(raw.strip().encode("ascii"), validate=True).decode("utf-8")
        parsed = json.loads(text)
    except Exception:
        return None
    data = parsed if isinstance(parsed, dict) else {}
    return {
        "paymentResponse": raw.strip(),
        "transaction": data.get("transaction") if isinstance(data.get("transaction"), str) else None,
        "network": data.get("network") if isinstance(data.get("network"), str) else None,
        "payer": data.get("payer") if isinstance(data.get("payer"), str) else None,
    }


def get_proof_from_headers(headers: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract a proof from a headers mapping (any case), or None.

    Looks for ``PAYMENT-RESPONSE`` / ``X-PAYMENT-RESPONSE``.
    """
    if not headers:
        return None
    lookup = {str(k).lower(): v for k, v in dict(headers).items()}
    raw = lookup.get("payment-response") or lookup.get("x-payment-response")
    return decode_payment_response_proof(str(raw) if raw is not None else None)


def _normalize_verify_result(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {"verdict": "unavailable", "reason": "Verifier returned no result."}
    verdict = raw.get("verdict")
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        return {"verdict": "unavailable",
                "reason": f"Unexpected verifier verdict: {verdict or '(none)'}"}
    return {
        "verdict": verdict,
        "boundBy": raw.get("boundBy"),
        "evidence": raw.get("evidence"),
        "reason": raw.get("reason"),
        "authorizationNonce": raw.get("authorizationNonce"),
    }


class X402SellerGuard:
    """Seller-side replay guard.

    ``X402SellerGuard(network, payTo, amount, *, verify=None, replay_store=None,
    payer=None, authorizationNonce=None)``

    ``guard(proof)`` where ``proof`` is
    ``{paymentResponse?, transaction?, authorizationNonce?, payer?}`` returns
    ``{ok, http_status, verdict, evidence, key?, boundBy?, reason?}``:

    * settled + first claim -> ``ok True, http_status 200``
    * settled + already seen -> ``ok False, http_status 409, verdict "replayed"`
    * rejected -> ``ok False, http_status 402, verdict "rejected"``
    * pending / unavailable / contradictory -> ``ok False, http_status 503``

    Non-settled verdicts never consume a replay key.  Never raises for a bad
    network / proof / verifier.
    """

    def __init__(self, network: str, payTo: str, amount: str, *,
                 verify: Optional[Callable[[Dict[str, Any]], Any]] = None,
                 replay_store: Optional[MemoryReplayStore] = None,
                 payer: Optional[str] = None,
                 authorizationNonce: Optional[str] = None) -> None:
        if not network or not payTo or not amount:
            raise ValueError("X402SellerGuard requires network, payTo and amount.")
        self.network = network
        self.payTo = payTo
        self.amount = amount
        self._payer = payer
        self._authorizationNonce = authorizationNonce
        self.store = replay_store if replay_store is not None else MemoryReplayStore()
        self._verify = verify if callable(verify) else self._hosted_verify

    @staticmethod
    def _hosted_verify(input_payload: Dict[str, Any]) -> Any:
        # Flatten {expected: {…}, transaction?, paymentResponse?} into the flat
        # BIU verifier contract (network/payTo/amount + optional proof fields).
        # A "unavailable" verdict on any transport issue so we fail closed.
        expected = input_payload.get("expected") or {}
        body = {
            "network": expected.get("network"),
            "payTo": expected.get("payTo"),
            "amount": expected.get("amount"),
        }
        for key in ("payer", "authorizationNonce"):
            if expected.get(key):
                body[key] = expected[key]
        if input_payload.get("transaction"):
            body["transaction"] = input_payload["transaction"]
        if input_payload.get("paymentResponse"):
            body["paymentResponse"] = input_payload["paymentResponse"]
        try:
            data = biu_verify_payment(body)
        except Exception as e:  # noqa: BLE001 - fail closed to unavailable
            return {"verdict": "unavailable", "reason": f"Verification failed: {e}"}
        if (not isinstance(data, dict) or data.get("ok") is not True or
                data.get("schema") != "biu-x402-settlement/v1" or
                data.get("readOnly") is not True or data.get("stored") is not False or
                data.get("fundsMoved") is not False):
            return {"verdict": "unavailable", "reason": "Hosted verifier returned an unexpected envelope."}
        if data.get("verdict") == "settled":
            # Never change replay namespaces or substitute a proof for hosted evidence.
            binding = "authorization" if body.get("authorizationNonce") else "amount-only"
            evidence = data.get("evidence")
            if (data.get("boundBy") != binding or not isinstance(evidence, dict) or
                    not isinstance(evidence.get("transaction"), str) or not evidence["transaction"] or
                    (binding == "authorization" and
                     (not isinstance(evidence.get("from"), str) or not evidence["from"]))):
                return {"verdict": "unavailable", "reason": "Missing or inconsistent hosted settlement evidence."}
        return data

    def guard(self, proof: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        proof = dict(proof or {})
        expected: Dict[str, Any] = {
            "network": self.network,
            "payTo": self.payTo,
            "amount": self.amount,
        }
        if self._payer:
            expected["payer"] = self._payer

        authorization_nonce = proof.get("authorizationNonce") or self._authorizationNonce
        input_payload: Dict[str, Any] = {"expected": dict(expected)}
        if authorization_nonce:
            expected["authorizationNonce"] = authorization_nonce
            input_payload["expected"] = expected
        if proof.get("transaction"):
            input_payload["transaction"] = proof["transaction"]
        if proof.get("paymentResponse"):
            input_payload["paymentResponse"] = proof["paymentResponse"]

        try:
            raw = self._verify(input_payload)
        except Exception as e:  # noqa: BLE001 - never raise for a bad verifier
            return {
                "ok": False, "http_status": 503, "verdict": "unavailable",
                "evidence": None, "reason": f"Verification failed: {e}",
            }
        result = _normalize_verify_result(raw)

        if result["verdict"] != "settled":
            status = 402 if result["verdict"] == "rejected" else 503
            return {
                "ok": False, "http_status": status, "verdict": result["verdict"],
                "evidence": result["evidence"], "reason": result["reason"],
            }

        evidence = result.get("evidence") or {}
        if not isinstance(evidence, dict):
            evidence = {}
        payer = evidence.get("from") or proof.get("payer") or self._payer or None
        # The replay identity comes only from the verified result, never from
        # caller input: the finalized transfer event's transaction and log index
        # must exist.
        transaction = evidence.get("transaction") or None
        log_index = evidence.get("logIndex")
        bound_by = "authorization" if result.get("boundBy") == "authorization" else "tx"
        nonce = (result.get("authorizationNonce") or authorization_nonce) if bound_by == "authorization" else None

        key = build_replay_key(
            network=self.network, transaction=transaction, logIndex=log_index,
        )
        if not key:
            return {
                "ok": False, "http_status": 503, "verdict": "unavailable",
                "evidence": evidence,
                "reason": "Settled transfer lacks the fields needed to build a replay key.",
            }

        # Synchronous read-only lookups only honour claims written by older SDKs.
        # All live writers below perform exactly one atomic claim on the event key.
        def store_has(k: str) -> bool:
            hit = self.store.has(k)
            if not isinstance(hit, bool):
                raise TypeError("Expected synchronous has()")
            return hit

        def legacy_claim_present() -> bool:
            if key.startswith("tx:"):
                prefix, index = key.rsplit(":", 1)
                if store_has(f"{prefix}:{int(index):#x}"):
                    return True
            if nonce:
                legacy_auth = _legacy_authorization_key(
                    network=self.network, payer=payer, authorization_nonce=nonce)
                if legacy_auth is not None and store_has(legacy_auth):
                    return True
            return False

        # All live writers atomically claim the decimal event key.
        try:
            claimed = not legacy_claim_present() and self.store.claim(key, {
                "settledAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "transaction": transaction,
                "network": self.network,
                "boundBy": bound_by,
                "logIndex": int(key.rsplit(":", 1)[1]),
                **({"payer": payer} if payer else {}),
                **({"authorizationNonce": nonce} if nonce else {}),
            })["claimed"]
            if not isinstance(claimed, bool):
                raise TypeError("Expected synchronous claim()")
        except Exception:
            return {"ok": False, "http_status": 503, "verdict": "unavailable",
                    "evidence": evidence, "reason": "Replay store unavailable."}
        if not claimed:
            return {
                "ok": False, "http_status": 409, "verdict": "replayed",
                "evidence": evidence, "key": key, "boundBy": bound_by,
                "reason": "This settlement was already claimed; refusing to release twice.",
            }
        return {"ok": True, "http_status": 200, "verdict": "settled",
                "evidence": evidence, "key": key, "boundBy": bound_by}

    # convenience aliases matching the JS guard surface
    def __call__(self, proof: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        return self.guard(proof)

    def release(self, key: str) -> None:
        self.store.release(key)


class ASGIReplayGuardMiddleware:
    """Zero-dependency ASGI middleware wrapping any app with a replay guard.

    Works out of the box with **FastAPI** and **Starlette** (and any ASGI app)
    without importing them.  Reads the x402 proof from the request headers
    (``PAYMENT-RESPONSE`` / ``X-PAYMENT-RESPONSE``), runs the ``X402SellerGuard``
    and:

    * settled (first claim) -> forwards to the wrapped app, injecting
      ``scope["x402Evidence"]``
    * rejected -> ``402`` JSON body
    * replayed -> ``409`` JSON body
    * pending / unavailable / contradictory -> ``503`` JSON body

    Non-settled/non-settled outcomes never reach the wrapped app.
    """

    def __init__(self, app: Any, *, network: str, payTo: str, amount: str,
                 guard: Optional[X402SellerGuard] = None,
                 verifier: Optional[Callable[[Dict[str, Any]], Any]] = None) -> None:
        self.app = app
        self.guard = guard if guard is not None else X402SellerGuard(
            network, payTo, amount, verify=verifier)

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        # Read headers from the scope, not the receive stream (the body is the
        # app's to parse).
        headers = {}
        for k, v in scope.get("headers", []):
            if isinstance(k, bytes):
                k = k.decode("latin-1")
            if isinstance(v, bytes):
                v = v.decode("latin-1")
            headers[k] = v
        proof = get_proof_from_headers(headers) or {}
        result = self.guard(proof)

        if not result["ok"]:
            body = {
                "verdict": result["verdict"],
                "reason": result.get("reason"),
                "evidence": result.get("evidence"),
            }
            await _send_response(send, result["http_status"], body)
            return
        evidence = result.get("evidence")
        scope["x402Evidence"] = {
            "verdict": result["verdict"],
            "evidence": evidence,
            "key": result.get("key"),
            "boundBy": result.get("boundBy"),
        }
        await self.app(scope, receive, send)


async def _send_response(send: Any, status: int, body: Dict[str, Any]) -> None:
    payload = json.dumps({k: v for k, v in body.items() if v is not None},
                         default=__json_default).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("ascii")),
        ],
    })
    await send({"type": "http.response.body", "body": payload})


def __json_default(o: Any) -> Any:
    try:
        return str(o)
    except Exception:
        return "<unserializable>"