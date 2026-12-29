"""Framework-agnostic tool definitions for Python AI agents.

Returns plain dict/list tool definitions in the shape every major Python agent
framework already accepts (OpenAI Agents SDK, LangChain ``StructuredTool``,
CrewAI ``Tool``, PydanticAI, AutoGen, …) - a JSON Schema plus a callable
handler.  No framework is imported; the caller wires the two entries into
whatever loop it uses.

The model is deliberately tiny: **two unified super-tools**, matching the JS
side and the BIU hosted agent API:

* ``biu_prepay_check``   - free unified Pre-Pay Guard decision
  (``POST /v1/prepay/check`` -> ``biu-prepay-decision/v1``)
* ``biu_verify_payment`` - free read-only settlement verification, routed per
  protocol (``"auto"`` -> unified multi-protocol ``POST /v1/verify``)

For the raw ``biu-x402-audit/v1`` envelope from ``POST /v1/x402/audit``, call
:func:`biu_x402.client.biu_audit_x402` directly.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .client import (
    ALLOWED_METHODS,
    VERIFY_PATHS,
    biu_prepay_check,
    biu_verify_payment,
)

__all__ = ["create_agent_tools", "TOOL_NAMES"]

TOOL_NAMES = ("biu_prepay_check", "biu_verify_payment")

PREPAY_SCHEMA: Dict[str, Any] = {
    "name": "biu_prepay_check",
    "description": (
        "Free, read-only unified Pre-Pay Guard check of a target seller endpoint "
        "before any spend (POST /v1/prepay/check). Probes the endpoint, inspects "
        "its x402 402 challenge and returns a biu-prepay-decision/v1 verdict "
        "(decision: allow / caution / block, grade, score, plus the underlying "
        "audit, discovery and optional ERC-8004 identity). Holds no keys, moves "
        "no funds, no application-side storage (redacted operational logs "
        "apply; see https://api.usebiu.com/privacy). Use before paying an "
        "untrusted x402 gate."
    ),
    "parameters": {
        "type": "object",
        "required": ["endpoint_url"],
        "additionalProperties": False,
        "properties": {
            "endpoint_url": {
                "type": "string",
                "description": "https URL of the paid endpoint to check (no IP literals, no credentials).",
            },
            "method": {
                "type": "string",
                "enum": list(ALLOWED_METHODS),
                "default": "POST",
                "description": "HTTP method the seller expects: GET or POST only (HEAD is not supported).",
            },
            "max_expected_usd": {
                "type": "number",
                "description": "Optional advisory expected price bound in USD (sent as a decimal string).",
            },
            "agent_id": {
                "type": "string",
                "description": "Optional ERC-8004 agent id to check identity for (requires erc8004_chain).",
            },
            "erc8004_chain": {
                "type": "string",
                "enum": ["eip155:8453", "eip155:84532"],
                "description": "Optional ERC-8004 chain for the identity lookup: base or eip155:84532.",
            },
        },
    },
}

VERIFY_SCHEMA: Dict[str, Any] = {
    "name": "biu_verify_payment",
    "description": (
        "Free, read-only check that a payment really settled on chain, instead "
        "of trusting a facilitator's success flag. Routes per protocol to the "
        "matching BIU verifier endpoint; 'auto' uses the unified multi-protocol "
        "POST /v1/verify router. On-chain protocols return a verdict (settled, "
        "pending, rejected, contradictory, unavailable) - a 'pending'/"
        "'unavailable' verdict is NOT proof of non-payment and must not trigger "
        "a re-pay. L402 (l402, l402-proof, l402-invoice) is an offline BOLT11 / "
        "preimage-vs-payment-hash check only (verdict matched/rejected): it does "
        "NOT prove Lightning node or merchant settlement."
    ),
    "parameters": {
        "type": "object",
        "required": ["protocol", "payload"],
        "additionalProperties": False,
        "properties": {
            "protocol": {
                "type": "string",
                "enum": list(VERIFY_PATHS),
                "default": "x402",
                "description": (
                    "Which verifier to use. 'x402' calls /v1/x402/verify; "
                    "'auto' (and mpp-charge, mpp-session, l402-proof, "
                    "l402-invoice) call the unified multi-protocol /v1/verify; "
                    "usdc, solana, mpp, erc8183 and l402 use their dedicated "
                    "endpoints."
                ),
            },
            "payload": {
                "type": "object",
                "description": (
                    "Expected terms plus optional proof, e.g. "
                    "{network, payTo, amount, transaction}."
                ),
                "additionalProperties": True,
            },
        },
    },
}


def create_agent_tools(
    *,
    api_base: Optional[str] = None,
    timeout: float = 15.0,
    opener: Optional[Any] = None,
    user_agent: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Build the two unified super-tools for any Python agent framework.

    Returns a list of two dicts, each with:

    * ``name``        - tool name (``biu_prepay_check`` / ``biu_verify_payment``)
    * ``description`` - human-readable summary
    * ``schema``      - the JSON Schema (``parameters`` block, OpenAI-style)
    * ``handler``     - callable taking the tool's keyword args and returning a
      plain ``dict`` result.

    ``api_base`` / ``timeout`` / ``opener`` / ``user_agent`` are forwarded to
    the client so tests and self-hosted setups can override the endpoint
    without touching this module.
    """
    client_kwargs: Dict[str, Any] = {"timeout": timeout}
    if api_base is not None:
        client_kwargs["api_base"] = api_base
    if opener is not None:
        client_kwargs["opener"] = opener
    if user_agent is not None:
        client_kwargs["user_agent"] = user_agent

    def _prepay_handler(endpoint_url: str, method: str = "POST",
                        max_expected_usd: Optional[float] = None,
                        agent_id: Optional[str] = None,
                        erc8004_chain: Optional[str] = None) -> Dict[str, Any]:
        return biu_prepay_check(
            endpoint_url,
            method=method,
            max_expected_usd=max_expected_usd,
            agent_id=agent_id,
            erc8004_chain=erc8004_chain,
            **client_kwargs,
        )

    def _verify_handler(protocol: str = "x402",
                        payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return biu_verify_payment(
            payload or {},
            protocol=protocol,
            **client_kwargs,
        )

    return [
        {
            "name": "biu_prepay_check",
            "description": PREPAY_SCHEMA["description"],
            "schema": PREPAY_SCHEMA,
            "handler": _prepay_handler,
        },
        {
            "name": "biu_verify_payment",
            "description": VERIFY_SCHEMA["description"],
            "schema": VERIFY_SCHEMA,
            "handler": _verify_handler,
        },
    ]
