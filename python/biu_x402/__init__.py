"""biu_x402 - zero-dependency Python SDK for the BIU x402 settlement verifier.

Two unified super-tools for Python AI agents (LangChain, CrewAI, FastAPI,
OpenAI Agents SDK, PydanticAI, …):

* :func:`biu_prepay_check`   - free unified Pre-Pay Guard decision
  (``POST /v1/prepay/check`` -> ``biu-prepay-decision/v1``)
* :func:`biu_audit_x402`     - free raw x402 audit
  (``POST /v1/x402/audit`` -> ``biu-x402-audit/v1``)
* :func:`biu_verify_payment` - free read-only settlement verification,
  ``protocol="auto"`` -> unified multi-protocol ``POST /v1/verify``

Share-safe receipt formatting: :func:`redact_evidence` and
:func:`format_redacted_summary` (``biu-redacted-evidence/v1``) strip full
transaction hashes, wallet addresses, base58 keys and exact timestamps before
you paste a proof into a ticket, issue or chat.

Plus the buyer-side local guard (:func:`inspect_x402_challenge`,
:func:`validate_outbound_url`), the seller-side replay guard
(:class:`X402SellerGuard`, :class:`MemoryReplayStore`) and a zero-dependency
ASGI middleware (:class:`ASGIReplayGuardMiddleware`) for FastAPI / Starlette.

Pure Python standard library, Python 3.10+, read-only: holds no keys, moves no
funds, stores nothing.
"""

from __future__ import annotations

from .client import (
    ALLOWED_METHODS,
    DEFAULT_USER_AGENT,
    PREPAY_AUDIT_PATH,
    PREPAY_CHECK_PATH,
    UNIFIED_VERIFY_PATH,
    VERIFY_PATHS,
    BiuClientError,
    BiuMethodError,
    biu_audit_x402,
    biu_prepay_check,
    biu_verify_payment,
)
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
    normalize_stored_replay_key,
    decode_payment_response_proof,
    get_proof_from_headers,
)
from .redact import (
    REDACTED_OMITTED_FIELDS,
    REDACTED_PRIVACY_NOTICE,
    REDACTED_SCHEMA,
    fingerprint,
    format_redacted_summary,
    redact_evidence,
    scrub_redacted_text,
)
from .tools import create_agent_tools

__version__ = "0.1.4"

__all__ = [
    "__version__",
    "CIRCLE_USDC_BY_NETWORK",
    "X402GuardError",
    "BiuClientError",
    "BiuMethodError",
    "DEFAULT_USER_AGENT",
    "PREPAY_CHECK_PATH",
    "PREPAY_AUDIT_PATH",
    "UNIFIED_VERIFY_PATH",
    "VERIFY_PATHS",
    "ALLOWED_METHODS",
    "inspect_x402_challenge",
    "validate_outbound_url",
    "biu_prepay_check",
    "biu_audit_x402",
    "biu_verify_payment",
    "MemoryReplayStore",
    "X402SellerGuard",
    "ASGIReplayGuardMiddleware",
    "build_replay_key",
    "normalize_stored_replay_key",
    "decode_payment_response_proof",
    "get_proof_from_headers",
    "create_agent_tools",
    "REDACTED_SCHEMA",
    "REDACTED_PRIVACY_NOTICE",
    "REDACTED_OMITTED_FIELDS",
    "scrub_redacted_text",
    "fingerprint",
    "redact_evidence",
    "format_redacted_summary",
]