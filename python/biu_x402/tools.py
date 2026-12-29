"""Framework-agnostic tool definitions for Python AI agents.

Returns plain dict/list tool definitions in the shape every major Python agent
framework already accepts (OpenAI Agents SDK, LangChain ``StructuredTool``,
CrewAI ``Tool``, PydanticAI, AutoGen, …) - a JSON Schema plus a callable
handler.  No framework is imported; the caller wires the two entries into
whatever loop it uses.

The model is deliberately tiny: **two unified super-tools**, matching the JS
side and the BIU hosted agent API:

* ``biu_prepay_check``   - free Pre-Pay Guard audit of a seller endpoint
* ``biu_verify_payment`` - free read-only settlement verification
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .client import biu_prepay_check, biu_verify_payment

__all__ = ["create_agent_tools", "TOOL_NAMES"]

TOOL_NAMES = ("biu_prepay_check", "biu_verify_payment")

PREPAY_SCHEMA: Dict[str, Any] = {
    "name": "biu_prepay_check",
    "description": (
        "Free, read-only Pre-Pay Guard check of a target seller endpoint before "
        "any spend. Probes the endpoint, inspects its x402 402 challenge and "
        "returns a risk verdict (safe / risky / blocked) with findings. Holds no "
        "keys, moves no funds, stores nothing. Use before paying an untrusted "
        "x402 gate."
    ),
    "parameters": {
        "type": "object",
        "required": ["endpoint_url"],
        "additionalProperties": False,
        "properties": {
            "endpoint_url": {
                "type": "string",
                "description": "https URL of the paid endpoint to audit (no IP literals, no credentials).",
            },
            "method": {
                "type": "string",
                "enum": ["POST", "GET", "HEAD"],
                "default": "POST",
                "description": "HTTP method the seller expects (default POST).",
            },
            "max_expected_usd": {
                "type": "number",
                "description": "Optional advisory expected price bound in USD.",
            },
        },
    },
}

VERIFY_SCHEMA: Dict[str, Any] = {
    "name": "biu_verify_payment",
    "description": (
        "Free, read-only check that a payment really settled on chain, instead "
        "of trusting a facilitator's success flag. Routes per protocol to the "
        "matching BIU verifier endpoint. Returns a verdict (settled, pending, "
        "rejected, contradictory, unavailable) - a 'pending'/'unavailable' "
        "verdict is NOT proof of non-payment and must not trigger a re-pay."
    ),
    "parameters": {
        "type": "object",
        "required": ["protocol", "payload"],
        "additionalProperties": False,
        "properties": {
            "protocol": {
                "type": "string",
                "enum": ["x402", "auto", "usdc", "solana", "mpp", "erc8183", "l402"],
                "default": "x402",
                "description": "Which verifier endpoint to use; 'auto' resolves to x402.",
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
) -> List[Dict[str, Any]]:
    """Build the two unified super-tools for any Python agent framework.

    Returns a list of two dicts, each with:

    * ``name``        - tool name (``biu_prepay_check`` / ``biu_verify_payment``)
    * ``description`` - human-readable summary
    * ``schema``      - the JSON Schema (``parameters`` block, OpenAI-style)
    * ``handler``     - callable taking the tool's keyword args and returning a
      plain ``dict`` result.

    ``api_base`` / ``timeout`` / ``opener`` are forwarded to the client so tests
    and self-hosted setups can override the endpoint without touching this
    module.
    """
    client_kwargs: Dict[str, Any] = {"timeout": timeout}
    if api_base is not None:
        client_kwargs["api_base"] = api_base
    if opener is not None:
        client_kwargs["opener"] = opener

    def _prepay_handler(endpoint_url: str, method: str = "POST",
                        max_expected_usd: Optional[float] = None) -> Dict[str, Any]:
        return biu_prepay_check(
            endpoint_url,
            method=method,
            max_expected_usd=max_expected_usd,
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