"""Buyer-side x402 guard for Python AI agents.

Pure standard-library, zero-dependency, read-only Python port of the
``src/x402-guard.mjs`` buyer side of the BIU x402 verifier.  It inspects an
x402 ``402`` challenge *before* a buyer wallet signs anything, so an unsafe or
uncapped challenge is blocked fail-closed and can never reach a signing path.
It holds no keys, moves no funds and stores nothing.

The spend cap is mandatory: no ``max_amount_usd`` / ``max_amount_atomic`` means
the challenge is blocked with ``MISSING_SPEND_CAP``.  Amounts are converted to
the exact 6-decimal USDC atomic unit using :class:`decimal.Decimal` (never
binary-float arithmetic), so there is zero floating point drift.

The chain registry, network normalization, address/URL/SSRF validation and
atomic-USD conversion helpers live in :mod:`biu_x402.chains` (a parity split of
the JS ``src/x402-chains.mjs``) and are imported here; the public symbols of
this module are unchanged.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, Iterable, List, Mapping

from .chains import (
    CIRCLE_USDC_BY_NETWORK,
    _ADDR_RE,
    _ATOMIC_RES,
    _ZERO_ADDR,
    _canonical_network,
    _is_solana_network,
    _is_valid_solana_address,
    _lower,
    _pay_to_key,
    _resolve_spend_cap,
    _usdc_for,
    validate_outbound_url,
)

__all__ = [
    "CIRCLE_USDC_BY_NETWORK",
    "X402GuardError",
    "inspect_x402_challenge",
    "validate_outbound_url",
]

_MAX_HEADER_CHARS = 16384
_MAX_BODY_CHARS = 65536
_MAX_ACCEPTS = 16
_DEFAULT_MAX_TIMEOUT_SECONDS = 600

# finding-code precedence: highest priority first, mirrors FINDING_PRIORITY.
_FINDING_PRIORITY = (
    "CHALLENGE_TOO_LARGE", "MALFORMED_CHALLENGE", "MISSING_SPEND_CAP",
    "INVALID_SPEND_CAP", "UNSUPPORTED_X402_VERSION", "EMPTY_ACCEPTS",
    "UNSUPPORTED_ASSET", "MAX_AMOUNT_EXCEEDED", "BLOCKED_PAY_TO",
    "PAY_TO_NOT_ALLOWED", "INVALID_PAY_TO", "UNSUPPORTED_NETWORK",
    "UNSUPPORTED_SCHEME", "INVALID_AMOUNT", "TIMEOUT_EXCEEDED",
    "INVALID_TIMEOUT", "PREPAY_AUDIT_BLOCKED", "PREPAY_AUDIT_UNAVAILABLE",
    "UNSAFE_URL",
)

_HIGH_RISK = {
    "CHALLENGE_TOO_LARGE", "MALFORMED_CHALLENGE", "MISSING_SPEND_CAP",
    "INVALID_SPEND_CAP", "EMPTY_ACCEPTS", "UNSUPPORTED_ASSET",
    "MAX_AMOUNT_EXCEEDED", "BLOCKED_PAY_TO", "PAY_TO_NOT_ALLOWED",
    "INVALID_PAY_TO", "UNSUPPORTED_NETWORK", "PREPAY_AUDIT_BLOCKED",
    "PREPAY_AUDIT_UNAVAILABLE", "UNSAFE_URL",
}


def _is_plain_object(value: Any) -> bool:
    return isinstance(value, dict)


class X402GuardError(Exception):
    """Raised when an unsafe or uncapped x402 challenge is blocked.

    ``verdict == "block"`` is always set so callers (and observability hooks)
    can recognise a guard block without parsing the code.
    """

    verdict = "block"

    def __init__(self, code: str, message: Optional[str] = None,
                 details: Optional[Mapping[str, Any]] = None) -> None:
        self.code = code if isinstance(code, str) and code else "BLOCKED"
        self.details = dict(details or {})
        super().__init__(message or f"x402 guard blocked the request ({self.code}).")


def _decode_base64_json(text: str) -> Dict[str, Any]:
    """Decode base64 / base64url into a JSON dict. Raises ValueError on failure."""
    trimmed = text.strip()
    if not trimmed:
        raise ValueError("empty")
    if len(trimmed) > _MAX_HEADER_CHARS:
        raise ValueError("too_large")
    b64 = trimmed.replace("-", "+").replace("_", "/")
    b64 = "".join(b64.split())
    # padding must be valid base64 characters
    rem = len(b64) % 4
    if b64 and rem:
        b64 += "=" * (4 - rem)
    try:
        raw = base64.b64decode(b64.encode("ascii"), validate=False)
        text = raw.decode("utf-8", errors="strict")
    except (ValueError, UnicodeDecodeError, Exception):
        raise ValueError("not_base64")
    if len(text) > _MAX_BODY_CHARS:
        raise ValueError("too_large")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise ValueError("not_json")


def _get_header(headers: Any, name: str) -> Optional[str]:
    """Case-insensitive header lookup from a mapping or a get() provider."""
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        try:
            v = getter(name)
            if isinstance(v, str) and v.strip():
                return v.strip()
            if isinstance(getter, dict):
                for k in headers:
                    if str(k).lower() == name.lower() and isinstance(headers[k], str) and headers[k].strip():
                        return headers[k].strip()
        except Exception:
            pass
        return None
    if isinstance(headers, Mapping):
        for k, v in headers.items():
            if str(k).lower() == name.lower() and isinstance(v, str) and v.strip():
                return v.strip()
    return None


def _extract_challenge(challenge_or_headers: Any) -> Dict[str, Any]:
    """Extract the raw challenge dict. Raises ValueError on malformed input."""
    if challenge_or_headers is None:
        raise ValueError("missing challenge")
    # Response-like: has headers + json()/text()/status
    if isinstance(challenge_or_headers, dict) and "headers" in challenge_or_headers and (
        "status" in challenge_or_headers or "json" in challenge_or_headers
        or "text" in challenge_or_headers
    ):
        header = _get_header(challenge_or_headers.get("headers"), "PAYMENT-REQUIRED")
        if header is None:
            header = _get_header(challenge_or_headers.get("headers"), "X-PAYMENT-REQUIRED")
        if header is not None:
            try:
                return _decode_base64_json(header)
            except ValueError:
                raise ValueError("PAYMENT-REQUIRED header is not base64 JSON")
        body = challenge_or_headers.get("body")
        if isinstance(body, str):
            if len(body) > _MAX_BODY_CHARS:
                raise ValueError("402 body too large")
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                raise ValueError("402 response body is not JSON")
        if isinstance(body, dict):
            return body
        # response.json() provider
        jsonfn = challenge_or_headers.get("json")
        if callable(jsonfn):
            try:
                return jsonfn()
            except Exception:
                raise ValueError("402 response body is not JSON")
        textfn = challenge_or_headers.get("text")
        if callable(textfn):
            try:
                body = textfn()
            except Exception:
                raise ValueError("402 response body is not JSON")
            if isinstance(body, str):
                if len(body) > _MAX_BODY_CHARS:
                    raise ValueError("402 body too large")
                try:
                    return json.loads(body)
                except json.JSONDecodeError:
                    raise ValueError("402 response body is not JSON")
        raise ValueError("402 response has no readable challenge")

    # String: JSON text or base64 PAYMENT-REQUIRED value.
    if isinstance(challenge_or_headers, str):
        trimmed = challenge_or_headers.strip()
        if not trimmed:
            raise ValueError("empty challenge string")
        if len(trimmed) > _MAX_BODY_CHARS:
            raise ValueError("challenge string too large")
        if trimmed.startswith("{"):
            try:
                return json.loads(trimmed)
            except json.JSONDecodeError:
                raise ValueError("challenge string is not JSON")
        try:
            return _decode_base64_json(trimmed)
        except ValueError:
            raise ValueError("string is neither JSON nor base64 JSON")

    # Plain challenge object (or wrapper with headers/body).
    if isinstance(challenge_or_headers, dict):
        if isinstance(challenge_or_headers.get("accepts"), list):
            return challenge_or_headers
        header = _get_header(challenge_or_headers.get("headers"), "PAYMENT-REQUIRED")
        if header is None:
            header = _get_header(challenge_or_headers.get("headers"), "X-PAYMENT-REQUIRED")
        if header is not None:
            try:
                return _decode_base64_json(header)
            except ValueError:
                raise ValueError("PAYMENT-REQUIRED header is not base64 JSON")
        paymentRequired = challenge_or_headers.get("paymentRequired")
        if isinstance(paymentRequired, str):
            try:
                return _decode_base64_json(paymentRequired)
            except ValueError:
                raise ValueError("paymentRequired is not base64 JSON")
        body = challenge_or_headers.get("body")
        if isinstance(body, str):
            if len(body) > _MAX_BODY_CHARS:
                raise ValueError("body too large")
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                raise ValueError("body is not JSON")
        if isinstance(body, dict):
            return body
        raise ValueError("object has no accepts array")
    raise ValueError("unsupported challenge input")


def _finding(code: str, message: str, **extra: Any) -> Dict[str, Any]:
    out = {"code": code, "message": message}
    out.update(extra)
    return out


def _pick_reason(findings: Iterable[Dict[str, Any]]) -> str:
    codes = {f.get("code") for f in findings}
    for code in _FINDING_PRIORITY:
        if code in codes:
            return code
    return findings[0].get("code", "BLOCKED") if findings else "BLOCKED"


def _block_result(findings: List[Dict[str, Any]], **extra: Any) -> Dict[str, Any]:
    reason = _pick_reason(findings)
    risk = "high" if any(f.get("code") in _HIGH_RISK for f in findings) else "medium"
    return {
        "ok": False,
        "safe": False,
        "verdict": "block",
        "reason": reason,
        "findings": findings,
        "selectedAccept": None,
        "riskLevel": risk,
        **extra,
    }


def _normalize_policy(policy: Mapping[str, Any]) -> Dict[str, Any]:
    p = policy if _is_plain_object(policy) else {}
    if isinstance(p.get("allowedNetworks"), list):
        allowed_raw = p["allowedNetworks"]
    else:
        allowed_raw = ["eip155:8453"]
    allowed: list = []
    for n in allowed_raw:
        canonical = _canonical_network(n)
        if canonical and canonical not in allowed:
            allowed.append(canonical)

    def normalize_pay_to_list(v: Any) -> List[str]:
        if not isinstance(v, list):
            return []
        out = []
        for x in v:
            if isinstance(x, str) and (_ADDR_RE.match(x) or _is_valid_solana_address(x)):
                out.append(x.lower() if _ADDR_RE.match(x) else x)
        return out

    max_timeout = _DEFAULT_MAX_TIMEOUT_SECONDS
    mt = p.get("maxTimeoutSeconds")
    if mt is not None:
        if isinstance(mt, bool) or not isinstance(mt, int):
            max_timeout = 0
        elif mt > 0:
            max_timeout = mt
        else:
            max_timeout = 0
    return {
        "allowedNetworks": allowed,
        "blockedPayToRaw": normalize_pay_to_list(p.get("blockedPayTo")),
        "allowedPayToRaw": normalize_pay_to_list(p.get("allowedPayTo")),
        "maxTimeoutSeconds": max_timeout,
    }


def inspect_x402_challenge(
    challenge_or_headers: Any,
    *,
    max_amount_usd: Optional[Any] = None,
    max_amount_atomic: Optional[Any] = None,
    allowed_networks: Iterable[str] = ("eip155:8453",),
    allowed_pay_to: Optional[Iterable[str]] = None,
    blocked_pay_to: Optional[Iterable[str]] = None,
    max_timeout_seconds: Optional[int] = _DEFAULT_MAX_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Inspect an x402 challenge (v2 PAYMENT-REQUIRED header or v1/v2 JSON body)
    against a caller policy. Read-only and deterministic; never raises on
    attacker-controlled input. The spend cap is mandatory: no cap means the
    challenge is blocked (``MISSING_SPEND_CAP``).

    Parameters mirror the JS ``inspectX402Challenge`` / ``guardX402Fetch`` policy:
    ``max_amount_usd`` / ``max_amount_atomic`` (one required), ``allowed_networks``,
    ``allowed_pay_to``, ``blocked_pay_to``, ``max_timeout_seconds``.

    Returns a verdict dict:
    - ``{"ok": True, "verdict": "allow", "selectedAccept": {…}, "riskLevel": "low", …}``
    - or ``{"ok": False, "verdict": "block", "reason": <code>, "findings": […]}``
    """
    policy: Dict[str, Any] = {
        "maxAmountAtomic": max_amount_atomic,
        "maxAmountUsd": max_amount_usd,
        "allowedNetworks": list(allowed_networks) if allowed_networks is not None else ["eip155:8453"],
        "allowedPayTo": list(allowed_pay_to) if allowed_pay_to is not None else None,
        "blockedPayTo": list(blocked_pay_to) if blocked_pay_to is not None else None,
        "maxTimeoutSeconds": max_timeout_seconds,
    }

    spend = _resolve_spend_cap(policy)
    if spend.get("missing"):
        return _block_result([_finding(
            "MISSING_SPEND_CAP",
            "Policy must set maxAmountAtomic or maxAmountUsd; refusing to run uncapped.")])
    if spend.get("cap") is None:  # fields present but invalid
        return _block_result([_finding(
            "INVALID_SPEND_CAP",
            "maxAmountAtomic / maxAmountUsd is invalid; refusing to run.")])
    cap = spend["cap"]

    try:
        challenge = _extract_challenge(challenge_or_headers)
    except ValueError as e:
        return _block_result([_finding("MALFORMED_CHALLENGE", str(e))])

    if not isinstance(challenge, dict):
        return _block_result([_finding("MALFORMED_CHALLENGE", "Challenge is not a JSON object.")])

    x402_version: Optional[int] = None
    if challenge.get("x402Version") is not None:
        v = challenge.get("x402Version")
        if v != 1 and v != 2:
            return _block_result([_finding(
                "UNSUPPORTED_X402_VERSION",
                f"Unsupported x402Version: {v}")])
        x402_version = v

    accepts = challenge.get("accepts")
    if not isinstance(accepts, list) or len(accepts) == 0:
        return _block_result([_finding("EMPTY_ACCEPTS", "Challenge has no accepts[] entries.")],
                             **({"x402Version": x402_version} if x402_version is not None else {}))
    if len(accepts) > _MAX_ACCEPTS:
        return _block_result([_finding(
            "CHALLENGE_TOO_LARGE",
            f"Challenge has too many accepts[] entries ({len(accepts)} > {_MAX_ACCEPTS}).")])

    norm = _normalize_policy(policy)
    policy_findings: List[Dict[str, Any]] = []
    if len(norm["allowedNetworks"]) == 0:
        policy_findings.append(_finding(
            "UNSUPPORTED_NETWORK", "Policy allowedNetworks contains no supported network."))

    passed: List[Dict[str, Any]] = []
    accept_findings: List[Dict[str, Any]] = []

    for index, accept in enumerate(accepts):
        acc = []
        if not isinstance(accept, dict):
            acc.append(_finding("MALFORMED_CHALLENGE", "Accept entry is not an object.",
                                acceptIndex=index))
            accept_findings.extend(acc)
            continue

        scheme = accept.get("scheme")
        if scheme != "exact":
            acc.append(_finding("UNSUPPORTED_SCHEME",
                                f"Unsupported scheme: {scheme}", acceptIndex=index))

        canonical = _canonical_network(accept.get("network"))
        network_allowed = canonical is not None and canonical in norm["allowedNetworks"]
        if canonical is None:
            acc.append(_finding("UNSUPPORTED_NETWORK",
                                f"Unsupported network: {accept.get('network')}", acceptIndex=index))
        elif not network_allowed:
            acc.append(_finding("UNSUPPORTED_NETWORK",
                                f"Network not allowed by policy: {canonical}", acceptIndex=index))

        expected_asset = _usdc_for(canonical) if canonical else None
        asset = accept.get("asset")
        asset_ok = (
            isinstance(asset, str) and bool(expected_asset) and
            (asset == expected_asset if _is_solana_network(canonical)
             else _lower(asset) == expected_asset)
        )
        if not asset_ok:
            acc.append(_finding("UNSUPPORTED_ASSET",
                                "Asset is not Circle native USDC for the stated network.",
                                acceptIndex=index))

        pay_to = accept.get("payTo")
        pay_to_valid = (
            isinstance(pay_to, str) and (
                _is_valid_solana_address(pay_to)
                if _is_solana_network(canonical)
                else (_ADDR_RE.match(pay_to) and _lower(pay_to) != _ZERO_ADDR)
            )
        )
        if not pay_to_valid:
            acc.append(_finding("INVALID_PAY_TO",
                                "payTo is not a valid non-zero address for the stated network.",
                                acceptIndex=index))
        else:
            key = _pay_to_key(canonical, pay_to)
            if key in norm["blockedPayToRaw"]:
                acc.append(_finding("BLOCKED_PAY_TO",
                                    "payTo is on the policy blockedPayTo list.", acceptIndex=index))
            elif norm["allowedPayToRaw"] and key not in norm["allowedPayToRaw"]:
                acc.append(_finding("PAY_TO_NOT_ALLOWED",
                                    "payTo is not on the policy allowedPayTo list.",
                                    acceptIndex=index))

        raw_amount = accept.get("amount", accept.get("maxAmountRequired"))
        amount_atomic: Optional[int] = None
        if not isinstance(raw_amount, str) or not _ATOMIC_RES.match(raw_amount):
            acc.append(_finding("INVALID_AMOUNT",
                                "Amount must be a positive USDC atomic integer string.",
                                acceptIndex=index))
        else:
            amount_atomic = int(raw_amount)
            if amount_atomic <= 0:
                acc.append(_finding("INVALID_AMOUNT", "Amount must be greater than zero.",
                                    acceptIndex=index))
                amount_atomic = None
        if amount_atomic is not None and cap is not None and amount_atomic > cap:
            acc.append(_finding("MAX_AMOUNT_EXCEEDED",
                                f"Amount {amount_atomic} exceeds spend cap {cap} atomic USDC.",
                                acceptIndex=index))

        timeout = accept.get("maxTimeoutSeconds")
        timeout_valid = isinstance(timeout, int) and not isinstance(timeout, bool) and timeout > 0
        if not timeout_valid:
            acc.append(_finding("INVALID_TIMEOUT",
                                "maxTimeoutSeconds must be a positive integer.", acceptIndex=index))
        else:
            bound = norm["maxTimeoutSeconds"]
            if bound == 0:
                acc.append(_finding("INVALID_TIMEOUT",
                                    "Policy maxTimeoutSeconds is invalid.", acceptIndex=index))
            elif timeout > bound:
                acc.append(_finding("TIMEOUT_EXCEEDED",
                                    f"maxTimeoutSeconds {timeout} exceeds policy bound {bound}.",
                                    acceptIndex=index))

        if not acc:
            resource = challenge.get("resource")
            if isinstance(resource, dict) and isinstance(resource.get("url"), str):
                resource_url = resource["url"]
            elif isinstance(resource, str):
                resource_url = resource
            else:
                resource_url = None
            passed.append({
                "index": index,
                "amountAtomic": amount_atomic,
                "normalized": {
                    "x402Version": x402_version if x402_version is not None
                    else (1 if accept.get("maxAmountRequired") is not None else 2),
                    "scheme": scheme,
                    "network": canonical,
                    "asset": expected_asset,
                    "payTo": _pay_to_key(canonical, pay_to),
                    "payToOriginal": pay_to,
                    "amount": str(amount_atomic),
                    "maxTimeoutSeconds": timeout,
                    "resource": resource_url,
                    "description": accept.get("description")
                    if isinstance(accept.get("description"), str) else None,
                },
            })
        accept_findings.extend(acc)

    findings = policy_findings + accept_findings

    if not passed:
        if not findings:
            findings.append(_finding("MALFORMED_CHALLENGE",
                                     "No acceptable payment option found."))
        extras: Dict[str, Any] = {}
        if x402_version is not None:
            extras["x402Version"] = x402_version
        extras["acceptedCount"] = len(accepts)
        return _block_result(findings, **extras)

    passed.sort(key=lambda p: (p["amountAtomic"], p["index"]))
    chosen = passed[0]

    return {
        "ok": True,
        "safe": True,
        "verdict": "allow",
        "reason": "Challenge matches policy.",
        "findings": findings,
        "selectedAccept": chosen["normalized"],
        "riskLevel": "low",
        "x402Version": x402_version,
        "acceptedCount": len(accepts),
    }
