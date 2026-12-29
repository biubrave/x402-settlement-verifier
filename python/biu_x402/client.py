"""Unified read-only client for the BIU agent API, for Python AI agents.

Pure standard-library, zero-dependency, read-only.  Holds no keys, moves no
funds and stores nothing.  Two entry points mirror the BIU "unified
super-tool" model:

* :func:`biu_prepay_check` - free ``POST /v1/x402/audit`` Pre-Pay Guard check
  of a target seller endpoint before any spend.
* :func:`biu_verify_payment` - verify that a payment actually settled, routed
  per ``protocol`` to the matching free read-only endpoint.

Both fail closed: a non-200 status, a malformed body, or a transport/network
error raises (or returns ``ok: False`` where the caller chose not to raise)
rather than reporting success.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, Mapping, Optional

from .guard import validate_outbound_url

__all__ = [
    "DEFAULT_API_BASE",
    "PREPAY_AUDIT_PATH",
    "VERIFY_PATHS",
    "BiuClientError",
    "biu_prepay_check",
    "biu_verify_payment",
]

DEFAULT_API_BASE = "https://api.usebiu.com"
PREPAY_AUDIT_PATH = "/v1/x402/audit"

# protocol -> path mapping for the unified verifier.  "auto" resolves to the
# canonical x402 path (the dominant, well-documented live endpoint).
VERIFY_PATHS: Dict[str, str] = {
    "x402": "/v1/x402/verify",
    "usdc": "/v1/usdc/verify",
    "solana": "/v1/solana/verify",
    "mpp": "/v1/mpp/verify",
    "erc8183": "/v1/erc8183/verify",
    "l402": "/v1/l402/verify",
    "auto": "/v1/x402/verify",
}

_JSON_HEADERS = {"content-type": "application/json", "accept": "application/json"}
_USER_AGENT = "biu-x402-python/0.1.0"


class BiuClientError(Exception):
    """Raised when a BIU API call cannot be completed or fails closed."""


def _default_opener() -> Any:
    return urllib.request.build_opener()


def _post_json(url: str, payload: Mapping[str, Any], *, timeout: float,
               opener: Any) -> Any:
    """POST JSON, return parsed JSON. Raises BiuClientError on any failure."""
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={**_JSON_HEADERS, "user-agent": _USER_AGENT},
        method="POST",
    )
    try:
        with opener.open(request, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read()
    except urllib.error.HTTPError as e:
        # Read the error body when possible so callers can surface the reason.
        try:
            err_raw = e.read()
        except Exception:
            err_raw = b""
        raise BiuClientError(
            f"BIU {_path_of(url)} returned HTTP {e.code}"
            + (f": {_decode_body(err_raw)}" if err_raw else "")
        )
    except urllib.error.URLError as e:
        raise BiuClientError(f"BIU {_path_of(url)} unreachable: {e.reason}")
    except TimeoutError:
        raise BiuClientError(f"BIU {_path_of(url)} timed out after {timeout:.1f}s")
    except OSError as e:
        raise BiuClientError(f"BIU {_path_of(url)} network error: {e}")
    if status < 200 or status >= 300:
        raise BiuClientError(f"BIU {_path_of(url)} returned HTTP {status}")
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise BiuClientError(f"BIU {_path_of(url)} returned malformed JSON: {e}")


def _path_of(url: str) -> str:
    from urllib.parse import urlsplit
    split = urlsplit(url)
    return f"{split.netloc}{split.path}"


def _decode_body(raw: bytes) -> str:
    try:
        text = raw.decode("utf-8").strip()
        return text[:500]
    except UnicodeDecodeError:
        return "<binary error body>"


def biu_prepay_check(
    endpoint_url: str,
    *,
    method: str = "POST",
    max_expected_usd: Optional[Any] = None,
    api_base: str = DEFAULT_API_BASE,
    timeout: float = 12.0,
    opener: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run the free BIU Pre-Pay Guard check against a target seller endpoint.

    Calls ``POST {api_base}/v1/x402/audit`` (replacing :func:`~biu_prepay_check`
    is the "prepay check" for a single endpoint).  It probes the seller,
    inspects the advertised 402 challenge and reports a risk verdict - it does
    NOT move funds and holds no keys.

    The target ``endpoint_url`` is validated with
    :func:`biu_x402.guard.validate_outbound_url` (anti-SSRF) and the builder
    fails closed on a non-200 status or malformed JSON response (raises
    :class:`BiuClientError`).

    Returns the full audit envelope, e.g. ``{"ok": True, "verdict": "safe", …}``.

    ``max_expected_usd`` (optional) is sent as a caller-side expected bound and
    is advisory only; the audit verdict remains authoritative.
    """
    api_base = api_base.rstrip("/")
    clean = validate_outbound_url(endpoint_url)
    if clean is None:
        raise BiuClientError("BIU prepay check refused: unsafe endpoint_url.")
    url = f"{api_base}{PREPAY_AUDIT_PATH}"
    payload: Dict[str, Any] = {
        "endpointUrl": clean,
        "method": method if method in ("POST", "GET", "HEAD") else "POST",
    }
    if max_expected_usd is not None:
        payload["maxExpectedUsd"] = max_expected_usd
    return _post_json(url, payload, timeout=timeout,
                      opener=opener if opener is not None else _default_opener())


def biu_verify_payment(
    payload: Mapping[str, Any],
    *,
    protocol: str = "x402",
    api_base: str = DEFAULT_API_BASE,
    timeout: float = 15.0,
    opener: Optional[Any] = None,
) -> Dict[str, Any]:
    """Verify that a payment really settled, using the unified BIU verifier.

    ``protocol`` selects the read-only endpoint:

    * ``"x402"`` / ``"auto"`` - ``/v1/x402/verify`` (default; the canonical,
      most widely documented endpoint)
    * ``"usdc"`` - ``/v1/usdc/verify``
    * ``"solana"`` - ``/v1/solana/verify``
    * ``"mpp"`` - ``/v1/mpp/verify``
    * ``"erc8183"`` - ``/v1/erc8183/verify``
    * ``"l402"`` - ``/v1/l402/verify``

    ``payload`` is the expected terms + optional proof (e.g.
    ``{"network", "payTo", "amount", "transaction"}``).

    Fails closed on transport/HTTP errors or malformed responses by raising
    :class:`BiuClientError`; a successful HTTP call returns the parsed envelope
    (``{"verdict": "settled" | "pending" | "rejected" | "contradictory"
    | "unavailable", …}``) for the caller to interpret.
    """
    key = (protocol or "x402").lower()
    path = VERIFY_PATHS.get(key)
    if path is None:
        raise BiuClientError(f"Unsupported verify protocol: {protocol!r}.")
    api_base = api_base.rstrip("/")
    url = f"{api_base}{path}"
    return _post_json(url, dict(payload or {}), timeout=timeout,
                      opener=opener if opener is not None else _default_opener())