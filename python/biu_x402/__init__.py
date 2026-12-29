"""biu_x402 - zero-dependency Python SDK for the BIU x402 settlement verifier.

Two unified super-tools for Python AI agents (LangChain, CrewAI, FastAPI,
OpenAI Agents SDK, PydanticAI, …):

* :func:`biu_prepay_check`   - free Pre-Pay Guard audit of a seller endpoint
* :func:`biu_verify_payment` - free read-only settlement verification

Plus the buyer-side local guard (:func:`inspect_x402_challenge`,
:func:`validate_outbound_url`), the seller-side replay guard
(:class:`X402SellerGuard`, :class:`MemoryReplayStore`) and a zero-dependency
ASGI middleware (:class:`ASGIReplayGuardMiddleware`) for FastAPI / Starlette.

Pure Python standard library, Python 3.10+, read-only: holds no keys, moves no
funds, stores nothing.
"""

from __future__ import annotations

from .client import BiuClientError, biu_prepay_check, biu_verify_payment
from .guard import (
    CIRCLE_USDC_BY_NETWORK,
    X402GuardError,
    inspect_x402_challenge,
    validate_outbound_url,
)
from .middleware import (
    ASGIReplayGuardMiddleware,
    MemoryReplayStore,
    X402SellerGuard,
    build_replay_key,
    decode_payment_response_proof,
    get_proof_from_headers,
)
from .tools import create_agent_tools

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CIRCLE_USDC_BY_NETWORK",
    "X402GuardError",
    "BiuClientError",
    "inspect_x402_challenge",
    "validate_outbound_url",
    "biu_prepay_check",
    "biu_verify_payment",
    "MemoryReplayStore",
    "X402SellerGuard",
    "ASGIReplayGuardMiddleware",
    "build_replay_key",
    "decode_payment_response_proof",
    "get_proof_from_headers",
    "create_agent_tools",
]