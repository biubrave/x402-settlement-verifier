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
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Iterable, List, Mapping, Optional

__all__ = [
    "CIRCLE_USDC_BY_NETWORK",
    "X402GuardError",
    "inspect_x402_challenge",
    "validate_outbound_url",
]

# Historical Solana CAIP-2 namespace used by the JS port.  Kept as a strict
# constant so aliasing and validation exactly mirror the reference module.
SOLANA_NAMESPACE = "solana"

# Official Circle native USDC contract (EVM) or mint (Solana) per CAIP-2 network.
# EVM entries are matched case-insensitively; Solana entries are case-sensitive
# base58.  Values are the real mainnet contracts.
CIRCLE_USDC_BY_NETWORK: Dict[str, str] = {
    "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",  # Base
    "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",  # Base Sepolia
    "eip155:1": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # Ethereum
    "eip155:42161": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",  # Arbitrum
    "eip155:10": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",  # Optimism
    "eip155:137": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",  # Polygon
    "solana:": "mint",  # placeholder, replaced below at import time
    "base": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "base-sepolia": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    "ethereum": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    "arbitrum": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
    "optimism": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
    "polygon": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
    "solana": "See USDC_SOLANA_MINT",
}

# Real Solana USDC mint (case-sensitive base58 32-byte address).
USDC_SOLANA_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"

# Bind the Solana entries to canonical keys and the real mint.
CIRCLE_USDC_BY_NETWORK.update({
    "solana:": USDC_SOLANA_MINT,
    "solana": USDC_SOLANA_MINT,
})

# Aliases include x402 v1 short names.  Note: the Solana CAIP-2 id is
# case-sensitive.
_NETWORK_ALIASES: Dict[str, str] = {
    "base": "eip155:8453",
    "base-sepolia": "eip155:84532",
    "ethereum": "eip155:1",
    "arbitrum": "eip155:42161",
    "optimism": "eip155:10",
    "polygon": "eip155:137",
    "solana": f"{SOLANA_NAMESPACE}:",
}

_CANONICAL_NETWORKS = (
    "eip155:8453", "eip155:84532", "eip155:1", "eip155:42161",
    "eip155:10", "eip155:137", "solana:",
)

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {ch: i for i, ch in enumerate(_BASE58_ALPHABET)}

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ATOMIC_RES = re.compile(r"^[0-9]{1,78}$")
_USD_RES = re.compile(r"^[0-9]{1,18}(\.[0-9]{1,6})?$")
_ZERO_ADDR = "0x" + "0" * 40

_MAX_HEADER_CHARS = 16384
_MAX_BODY_CHARS = 65536
_MAX_ACCEPTS = 16
_DEFAULT_MAX_TIMEOUT_SECONDS = 600
_USDC_ATOMIC_PER_USD = Decimal(1_000_000)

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


def _lower(value: Any) -> str:
    return value.lower() if isinstance(value, str) else ""


def _is_solana_network(network: str) -> bool:
    return isinstance(network, str) and network.startswith(SOLANA_NAMESPACE + ":")


def _is_valid_solana_address(value: Any) -> bool:
    """A Solana address is a base58-encoded 32-byte public key, not all-zero.
    Case-sensitive. Mirrors isValidSolanaAddress in the JS module."""
    if not isinstance(value, str) or len(value) == 0 or len(value) > 64:
        return False
    num = 0
    for ch in value:
        digit = _BASE58_INDEX.get(ch)
        if digit is None:
            return False
        num = num * 58 + digit
    leader = 0
    while leader < len(value) and value[leader] == "1":
        leader += 1
    bits = num.bit_length()
    non_zero_bytes = (bits + 7) // 8
    total = leader + non_zero_bytes
    if total != 32:
        return False
    # all-zero key (32 zero bytes, i.e. no non-zero bytes) is forbidden
    return num != 0


def _pay_to_key(network: str, value: str) -> str:
    return value if _is_solana_network(network) else _lower(value)


def _canonical_network(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    key = _NETWORK_ALIASES.get(value, value)
    return key if key in _CANONICAL_NETWORKS else None


def _usdc_for(network: str) -> Optional[str]:
    key = _NETWORK_ALIASES.get(network, network)
    if key not in _CANONICAL_NETWORKS:
        return None
    asset = CIRCLE_USDC_BY_NETWORK.get(key)
    if not isinstance(asset, str):
        return None
    if _is_solana_network(key):
        return asset if _is_valid_solana_address(asset) else None
    return asset.lower() if _ADDR_RE.match(asset) else None


def _usd_to_atomic(value: Any) -> Optional[int]:
    """Parse a USDC USD amount into 6-decimal atomic units as an exact int.

    Uses :class:`decimal.Decimal` string shifting, so there is zero float drift.
    Returns None for anything invalid so the caller can fail closed.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            value = str(Decimal(value))
        except (InvalidOperation, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not _USD_RES.match(text):
        return None
    try:
        d = Decimal(text)
    except InvalidOperation:
        return None
    if d <= 0:
        return None
    # Exact integer shift: 6-decimal USDC atomic units. Decimal multiplication by
    # an exact power of ten is exact (no rounding, no float drift).
    atomic = int(d * _USDC_ATOMIC_PER_USD)
    return atomic if atomic > 0 else None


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


def _resolve_spend_cap(policy: Mapping[str, Any]) -> Dict[str, Optional[int]]:
    has_atomic = policy.get("maxAmountAtomic") is not None
    has_usd = policy.get("maxAmountUsd") is not None
    if not has_atomic and not has_usd:
        return {"missing": True, "cap": None}
    cap: Optional[int] = None
    if has_atomic:
        raw = policy.get("maxAmountAtomic")
        if isinstance(raw, bool):
            return {"missing": False, "cap": None}
        if isinstance(raw, int):
            text = str(raw)
        elif isinstance(raw, str):
            text = raw.strip()
        else:
            return {"missing": False, "cap": None}
        if not _ATOMIC_RES.match(text):
            return {"missing": False, "cap": None}
        cap = int(text)
    if has_usd:
        usd = _usd_to_atomic(policy.get("maxAmountUsd"))
        if usd is None:
            return {"missing": False, "cap": None}
        if cap is None or usd < cap:
            cap = usd
    if cap is None or cap <= 0:
        return {"missing": False, "cap": None}
    return {"missing": False, "cap": cap}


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


# --------------------------------------------------------------------------
# URL safety (anti-SSRF)
# --------------------------------------------------------------------------

def _parse_ipv4(host: str) -> Optional[List[int]]:
    parts = host.split(".")
    if len(parts) != 4:
        return None
    out = []
    for p in parts:
        if not p.isdigit():
            return None
        n = int(p)
        if n > 255:
            return None
        out.append(n)
    return out


def _is_blocked_ipv4(a: int, b: int) -> bool:
    if a == 0:
        return True
    if a == 10:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    if a == 127:
        return True
    if a == 169 and b == 254:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a >= 224:
        return True
    return False


def _is_loopback_host(hostname: str) -> bool:
    h = hostname.lower().lstrip("[").rstrip("]")
    if h == "localhost":
        return True
    v4 = _parse_ipv4(h)
    if v4:
        return v4[0] == 127
    return h in ("::1", "0:0:0:0:0:0:0:1")


def _is_unsafe_host(hostname: str, *, allow_loopback: bool = False) -> bool:
    raw = hostname.lower()
    h = raw.lstrip("[").rstrip("]")
    if not h:
        return True
    if h == "localhost" or h.endswith(".localhost"):
        return not allow_loopback
    if h.endswith(".local") or h.endswith(".internal"):
        return True
    if h == "metadata.google.internal":
        return True
    if h in ("::1", "0:0:0:0:0:0:0:1", "::"):
        return not allow_loopback
    if ":" in h:
        if h.startswith("fe80:") or h.startswith(("fc", "fd")) or h.startswith("::ffff:"):
            return True
    v4 = _parse_ipv4(h)
    if v4:
        if v4[0] == 127:
            return not allow_loopback
        return _is_blocked_ipv4(v4[0], v4[1])
    return False


def _is_numeric_ip_literal(host: str) -> bool:
    """True for hostnames that are a bare numeric IP in any common encoding:
    all-decimal (``2130706433``), ``0x``-hex (``0x7f000001``) or dotted-less
    integer/hex forms.  ``urlsplit`` does not normalize these the way JS
    ``new URL`` does, so the guard rejects them explicitly."""
    if not host:
        return False
    # all decimal digits, or hex with optional 0x prefix
    if host.isdigit():
        return True
    if host.startswith("0x") and len(host) > 2:
        return all(c in "0123456789abcdef" for c in host[2:])
    return False


def validate_outbound_url(url: str, *, allow_http_localhost: bool = False) -> Optional[str]:
    """Strict anti-SSRF URL check. Returns the canonical https URL string, or
    None when the URL is unsafe (never raises).

    Blocks non-HTTPS (unless ``allow_http_localhost`` and host is loopback),
    embedded credentials, IP literals, private / loopback / link-local /
    CGNAT / metadata-adjacent .internal / .local hosts.
    """
    try:
        parsed = urllib.parse.urlsplit(str(url).strip())
    except Exception:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        return None
    if parsed.username is not None or parsed.password is not None:
        # embedded credentials are dangerous (exfil) and always blocked
        return None
    host = parsed.hostname
    if not host:
        return None
    # ``urlsplit`` does not normalize numeric/hex IP encodings the way JS
    # ``new URL`` does, so obfuscated forms (2130706433, 0x7f000001,
    # 0177.0.0.1) are rejected unconditionally, before any loopback exception.
    lower_host = host.lower().lstrip("[").rstrip("]")
    if _is_numeric_ip_literal(lower_host):
        return None
    # Plain IP literals: blocked like other unsafe hosts, except a dotted
    # loopback under an explicit allow_http_localhost opt-in (JS parity).
    if ":" in lower_host:
        return None
    if _parse_ipv4(lower_host) is not None and not (
        allow_http_localhost and lower_host.startswith("127.")
    ):
        return None

    # Non-HTTPS: only allowed for an explicitly opted-in loopback host.
    if scheme == "http":
        if not (allow_http_localhost and _is_loopback_host(host)):
            return None
    if _is_unsafe_host(host, allow_loopback=(allow_http_localhost and scheme == "http")):
        return None
    # rebuild a clean URL, dropping any fragment
    try:
        netloc = parsed.netloc
        result = urllib.parse.urlunsplit((scheme, netloc, parsed.path, parsed.query, ""))
        return result
    except Exception:
        return None