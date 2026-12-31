"""Unified read-only client for the BIU agent API, for Python AI agents.

Pure standard-library, zero-dependency, read-only.  Holds no keys, moves no
funds and stores nothing.  Three entry points mirror the BIU hosted API:

* :func:`biu_prepay_check` - free ``POST /v1/prepay/check`` unified Pre-Pay
  Guard decision (``biu-prepay-decision/v1``: ``decision`` /
  ``grade`` / ``score`` / ``audit`` / ``discovery`` / ``identity``) before any
  spend.
* :func:`biu_audit_x402` - free ``POST /v1/x402/audit`` raw x402 audit
  (``biu-x402-audit/v1``) for callers who want the underlying audit envelope.
* :func:`biu_verify_payment` - verify that a payment actually settled, routed
  per ``protocol`` to the matching free read-only endpoint.  ``"auto"`` uses
  the unified multi-protocol ``POST /v1/verify`` entry point.

All fail closed: a non-200 status, a malformed body, or a transport/network
error raises rather than reporting success.
"""

from __future__ import annotations

import http.client
import json
import random
import time
import urllib.error
import urllib.request
from decimal import Decimal
from typing import Any, Dict, Mapping, Optional

from .guard import validate_outbound_url

__all__ = [
    "DEFAULT_API_BASE",
    "DEFAULT_USER_AGENT",
    "PREPAY_CHECK_PATH",
    "PREPAY_AUDIT_PATH",
    "VERIFY_PATHS",
    "UNIFIED_VERIFY_PATH",
    "UNIFIED_VERIFY_PROTOCOLS",
    "ALLOWED_METHODS",
    "BiuClientError",
    "BiuMethodError",
    "biu_prepay_check",
    "biu_audit_x402",
    "biu_verify_payment",
]

DEFAULT_API_BASE = "https://api.usebiu.com"
PREPAY_CHECK_PATH = "/v1/prepay/check"
PREPAY_AUDIT_PATH = "/v1/x402/audit"
UNIFIED_VERIFY_PATH = "/v1/verify"

SDK_VERSION = "0.1.3"
DEFAULT_USER_AGENT = f"biu-x402-python/{SDK_VERSION} (+https://usebiu.com)"

# Live server contract: `method` must be GET or POST. HEAD is rejected with
# HTTP 400 ("method must be GET or POST"), so the client rejects it up front
# before any request is sent.
ALLOWED_METHODS = ("GET", "POST")

# Protocols accepted by the unified POST /v1/verify router.
UNIFIED_VERIFY_PROTOCOLS = (
    "auto",
    "x402",
    "usdc",
    "solana",
    "mpp-charge",
    "mpp-session",
    "erc8183",
    "l402-proof",
    "l402-invoice",
)

# protocol -> path mapping for the unified verifier.
#   * "auto" is the true multi-protocol router: POST /v1/verify with
#     {"protocol": "auto", ...} (it detects L402 / Solana / Tempo MPP / x402
#     from the supplied fields).
#   * "mpp-charge", "mpp-session", "l402-proof" and "l402-invoice" are the
#     explicit protocol names of the /v1/verify router and are sent there with
#     {"protocol": "<name>", ...}.
#   * "x402", "usdc", "solana", "mpp", "erc8183" and "l402" keep their
#     dedicated legacy endpoints for backward compatibility.
VERIFY_PATHS: Dict[str, str] = {
    "x402": "/v1/x402/verify",
    "usdc": "/v1/usdc/verify",
    "solana": "/v1/solana/verify",
    "mpp": "/v1/mpp/verify",
    "erc8183": "/v1/erc8183/verify",
    "l402": "/v1/l402/verify",
    "auto": UNIFIED_VERIFY_PATH,
    "mpp-charge": UNIFIED_VERIFY_PATH,
    "mpp-session": UNIFIED_VERIFY_PATH,
    "l402-proof": UNIFIED_VERIFY_PATH,
    "l402-invoice": UNIFIED_VERIFY_PATH,
}


class BiuClientError(Exception):
    """Raised when a BIU API call cannot be completed or fails closed."""

    def __init__(self, message: str = "", *, status: Optional[int] = None,
                 scope: Optional[str] = None, retry_after: Optional[int] = None):
        super().__init__(message)
        self.status = status
        self.scope = scope
        self.retry_after = retry_after


class BiuMethodError(BiuClientError, ValueError):
    """Raised client-side when ``method`` is not GET or POST (e.g. HEAD)."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _default_opener() -> Any:
    return urllib.request.build_opener(_NoRedirect())


def _normalize_method(method: Any) -> str:
    """Return ``GET`` or ``POST``; raise :class:`BiuMethodError` otherwise."""
    if not isinstance(method, str):
        raise BiuMethodError(
            f"method must be GET or POST (got {method!r})."
        )
    normalized = method.strip().upper()
    if normalized not in ALLOWED_METHODS:
        raise BiuMethodError(
            f"method must be GET or POST (got {method!r}); "
            "the BIU API rejects HEAD with HTTP 400."
        )
    return normalized


def _usd_decimal_str(value: Any, field: str = "max_expected_usd") -> str:
    """Format a USDC USD bound as a plain decimal string.

    The live API expects ``maxExpectedUsd`` as a non-negative decimal string
    with up to 6 decimals (a bare JSON number is rejected with
    ``INVALID_MAX_EXPECTED_USD``).
    """
    if isinstance(value, bool) or value is None:
        raise BiuClientError(f"{field} must be a non-negative decimal USDC amount.")
    if isinstance(value, str):
        text = value.strip()
    elif isinstance(value, Decimal):
        text = format(value, "f")
    elif isinstance(value, int):
        text = str(value)
    elif isinstance(value, float):
        # Shortest round-trip decimal representation (e.g. 0.001 -> "0.001").
        text = repr(value)
    else:
        text = str(value)
    try:
        parsed = Decimal(text)
    except Exception:
        raise BiuClientError(f"{field} must be a non-negative decimal USDC amount.")
    if parsed.is_nan() or parsed.is_infinite() or parsed < 0:
        raise BiuClientError(f"{field} must be a non-negative decimal USDC amount.")
    return text


def _post_json(url: str, payload: Mapping[str, Any], *, timeout: float,
               opener: Any, user_agent: Optional[str] = None,
               retry_rate_limit: bool = False) -> Any:
    """POST JSON, return parsed JSON. Raises BiuClientError on any failure.

    Every request carries a clean, non-browser ``User-Agent`` (overridable)
    plus ``Accept`` / ``Content-Type: application/json``.  No browser
    ``Origin`` header is ever sent (the live API rejects browser-origin
    requests with 403, and bare ``Python-urllib`` is blocked at the edge).
    """
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": user_agent or DEFAULT_USER_AGENT,
    }
    started = time.monotonic()
    try:
        return _send_json(url, body, headers, opener, timeout)
    except BiuClientError as error:
        if (retry_rate_limit is not True or error.status != 429 or
                error.scope is None or error.retry_after is None):
            raise
        delay = error.retry_after + random.uniform(0.001, 0.250)
        if delay >= timeout - (time.monotonic() - started):
            raise
        time.sleep(delay)
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise
        return _send_json(url, body, headers, opener, remaining)


def _send_json(url, body, headers, opener, timeout):
    request = urllib.request.Request(
        url,
        data=body,
        headers=headers,
        method="POST",
    )
    try:
        with opener.open(request, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            response_headers = getattr(resp, "headers", None)
            raw = resp.read()
    except urllib.error.HTTPError as e:
        status, response_headers = e.code, e.headers
        try:
            raw = e.read(4096)
        except (OSError, http.client.HTTPException):
            raw = b""
        finally:
            e.close()
    except urllib.error.URLError as e:
        raise BiuClientError(f"BIU {_path_of(url)} unreachable: {e.reason}")
    except TimeoutError:
        raise BiuClientError(f"BIU {_path_of(url)} timed out after {timeout:.1f}s")
    except (OSError, http.client.HTTPException) as e:
        raise BiuClientError(f"BIU {_path_of(url)} network error: {e}")
    if status != 200:
        scope = retry_after = None
        if status == 429:
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                data = None
            if (isinstance(data, dict) and data.get("ok") is False and
                    data.get("code") == "RATE_LIMITED" and data.get("scope") in ("client", "edge")):
                scope = data["scope"]
                value = (response_headers or {}).get("Retry-After", "")
                if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 9:
                    retry_after = int(value)
        raise BiuClientError(f"BIU {_path_of(url)} returned HTTP {status}",
                             status=status, scope=scope, retry_after=retry_after)
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise BiuClientError(f"BIU {_path_of(url)} returned malformed JSON: {e}")


def _path_of(url: str) -> str:
    from urllib.parse import urlsplit
    split = urlsplit(url)
    return f"{split.netloc}{split.path}"


def biu_prepay_check(
    target_url: str,
    *,
    method: str = "POST",
    max_expected_usd: Optional[Any] = None,
    agent_id: Optional[Any] = None,
    erc8004_chain: Optional[str] = None,
    api_base: str = DEFAULT_API_BASE,
    timeout: float = 12.0,
    opener: Optional[Any] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the free unified BIU Pre-Pay Guard check before any spend.

    Calls ``POST {api_base}/v1/prepay/check`` with ``{"targetUrl": ...,
    "method": "GET" | "POST"}`` and returns the live ``biu-prepay-decision/v1``
    envelope::

        {"ok": True, "schema": "biu-prepay-decision/v1",
         "decision": "allow" | "caution" | "block",
         "grade": "A".."F", "score": 0..100,
         "audit": {...biu-x402-audit/v1...}, "discovery": ...,
         "identity": ..., "readOnly": True}

    It probes the seller, inspects the advertised 402 challenge and reports a
    risk decision - it does NOT move funds and holds no keys.

    * ``target_url`` is validated with
      :func:`biu_x402.guard.validate_outbound_url` (anti-SSRF).
    * ``method`` must be ``"GET"`` or ``"POST"``; anything else (including
      ``"HEAD"``) raises :class:`BiuMethodError` (a ``ValueError`` and
      :class:`BiuClientError`) before any request is sent.
    * ``max_expected_usd`` (optional) is sent as the decimal string
      ``maxExpectedUsd`` (advisory caller-side price bound).
    * ``agent_id`` + ``erc8004_chain`` (optional, e.g. ``"eip155:8453"`` or
      ``"eip155:84532"``) attach the ERC-8004 identity lookup.

    Fails closed on a non-200 status or malformed JSON (raises
    :class:`BiuClientError`).

    For the raw ``biu-x402-audit/v1`` envelope from ``POST /v1/x402/audit``,
    use :func:`biu_audit_x402`.
    """
    method_norm = _normalize_method(method)
    api_base = api_base.rstrip("/")
    clean = validate_outbound_url(target_url)
    if clean is None:
        raise BiuClientError("BIU prepay check refused: unsafe target_url.")
    payload: Dict[str, Any] = {"targetUrl": clean, "method": method_norm}
    if max_expected_usd is not None:
        payload["maxExpectedUsd"] = _usd_decimal_str(max_expected_usd)
    if agent_id is not None:
        payload["agentId"] = str(agent_id)
    if erc8004_chain is not None:
        payload["erc8004Chain"] = str(erc8004_chain)
    url = f"{api_base}{PREPAY_CHECK_PATH}"
    return _post_json(url, payload, timeout=timeout,
                      opener=opener if opener is not None else _default_opener(),
                      user_agent=user_agent)


def biu_audit_x402(
    endpoint_url: str,
    *,
    method: str = "POST",
    max_expected_usd: Optional[Any] = None,
    api_base: str = DEFAULT_API_BASE,
    timeout: float = 12.0,
    opener: Optional[Any] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the free legacy-style raw x402 audit (``biu-x402-audit/v1``).

    Calls ``POST {api_base}/v1/x402/audit`` with ``{"endpointUrl": ...,
    "method": "GET" | "POST"}``.  Returns the raw audit envelope, e.g.
    ``{"ok": True, "schema": "biu-x402-audit/v1", "verdict": "good", ...}``.

    Kept as a separate helper so callers that want the underlying audit
    envelope or the compatibility endpoint still have a clean function, while
    :func:`biu_prepay_check` targets the unified ``/v1/prepay/check`` decision
    API.  ``method`` must be ``"GET"`` or ``"POST"`` (HEAD raises
    :class:`BiuMethodError` client-side).  Fails closed via
    :class:`BiuClientError`.
    """
    method_norm = _normalize_method(method)
    api_base = api_base.rstrip("/")
    clean = validate_outbound_url(endpoint_url)
    if clean is None:
        raise BiuClientError("BIU audit refused: unsafe endpoint_url.")
    payload: Dict[str, Any] = {"endpointUrl": clean, "method": method_norm}
    if max_expected_usd is not None:
        payload["maxExpectedUsd"] = _usd_decimal_str(max_expected_usd)
    url = f"{api_base}{PREPAY_AUDIT_PATH}"
    return _post_json(url, payload, timeout=timeout,
                      opener=opener if opener is not None else _default_opener(),
                      user_agent=user_agent)


def biu_verify_payment(
    payload: Mapping[str, Any],
    *,
    protocol: str = "x402",
    api_base: str = DEFAULT_API_BASE,
    timeout: float = 15.0,
    retry_rate_limit: bool = False,
    opener: Optional[Any] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify that a payment really settled, using the unified BIU verifier.

    ``protocol`` selects the read-only endpoint:

    * ``"x402"`` - ``/v1/x402/verify`` (default, dedicated x402 endpoint)
    * ``"usdc"`` - ``/v1/usdc/verify``
    * ``"solana"`` - ``/v1/solana/verify``
    * ``"mpp"`` - ``/v1/mpp/verify``
    * ``"erc8183"`` - ``/v1/erc8183/verify``
    * ``"l402"`` - ``/v1/l402/verify``
    * ``"auto"`` - the unified multi-protocol ``POST /v1/verify`` with
      ``"protocol": "auto"`` in the body; the server detects x402, Solana,
      Tempo MPP or L402 from the supplied fields
    * ``"mpp-charge"`` / ``"mpp-session"`` / ``"l402-proof"`` /
      ``"l402-invoice"`` - ``POST /v1/verify`` with that explicit ``protocol``

    ``payload`` is the expected terms + optional proof (e.g.
    ``{"network", "payTo", "amount", "transaction"}``).  It is never mutated.

    Set retry_rate_limit=True for at most one delayed read-only retry of a
    recognized BIU 429 within the timeout budget on the official endpoint.
    Fails closed on transport/HTTP errors or malformed responses by raising
    :class:`BiuClientError`; a successful HTTP call returns the parsed envelope
    (``{"verdict": "settled" | "pending" | "rejected" | "contradictory"
    | "unavailable", …}``) for the caller to interpret.
    """
    key = (protocol or "x402").strip().lower()
    path = VERIFY_PATHS.get(key)
    if path is None:
        raise BiuClientError(f"Unsupported verify protocol: {protocol!r}.")
    api_base = api_base.rstrip("/")
    url = f"{api_base}{path}"
    body: Dict[str, Any] = dict(payload or {})
    if path == UNIFIED_VERIFY_PATH:
        # The unified router needs an explicit `protocol` field; "auto" lets
        # the server detect non-x402 protocols (L402, Solana, Tempo MPP, ...).
        body["protocol"] = key
    return _post_json(url, body, timeout=timeout,
                      opener=opener if opener is not None else _default_opener(),
                      user_agent=user_agent,
                      retry_rate_limit=retry_rate_limit is True and api_base == DEFAULT_API_BASE)
