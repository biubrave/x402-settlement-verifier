"""Chain registry, network normalization, address/URL/SSRF validation and
exact atomic-USD conversion utilities for the biu_x402 buyer-side guard.

Extracted from ``biu_x402/guard.py`` so the guard module stays focused on
challenge inspection. Mirrors ``src/x402-chains.mjs`` in the JS port: same
registry values, same aliases, same validation bodies, same atomic conversion
(decimal-based, zero float drift). Zero dependencies, standard library only.
"""

from __future__ import annotations

import re
import urllib.parse
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Iterable, List, Mapping, Optional

# Real Solana Mainnet CAIP-2 id.  Kept as a strict constant so aliasing and
# validation exactly mirror the reference module.
SOLANA_MAINNET = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"

# Official Circle native USDC contract (EVM) or mint (Solana) per CAIP-2 network.
# EVM entries are matched case-insensitively; Solana entries are case-sensitive
# base58.  Values are the real mainnet contracts.

# Real Solana USDC mint (case-sensitive base58 32-byte address).
USDC_SOLANA_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"

CIRCLE_USDC_BY_NETWORK: Dict[str, str] = {
    "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",  # Base
    "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",  # Base Sepolia
    "eip155:1": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # Ethereum
    "eip155:42161": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",  # Arbitrum
    "eip155:10": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",  # Optimism
    "eip155:137": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",  # Polygon
    SOLANA_MAINNET: USDC_SOLANA_MINT,                  # Solana Mainnet
    "solana": USDC_SOLANA_MINT,                        # x402 v1 short name alias
    "solana-mainnet": USDC_SOLANA_MINT,                # x402 v1 short name alias
    "base": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "base-sepolia": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    "ethereum": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    "mainnet": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    "arbitrum": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
    "arbitrum-one": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
    "optimism": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
    "op-mainnet": "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
    "polygon": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
    "polygon-pos": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
}

# Aliases include x402 v1 short names.  Note: the Solana CAIP-2 id is
# case-sensitive.
_NETWORK_ALIASES: Dict[str, str] = {
    "base": "eip155:8453",
    "base-sepolia": "eip155:84532",
    "ethereum": "eip155:1",
    "mainnet": "eip155:1",
    "arbitrum": "eip155:42161",
    "arbitrum-one": "eip155:42161",
    "optimism": "eip155:10",
    "op-mainnet": "eip155:10",
    "polygon": "eip155:137",
    "polygon-pos": "eip155:137",
    "solana": SOLANA_MAINNET,
    "solana-mainnet": SOLANA_MAINNET,
}

_CANONICAL_NETWORKS = (
    "eip155:8453", "eip155:84532", "eip155:1", "eip155:42161",
    "eip155:10", "eip155:137", SOLANA_MAINNET,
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


def _lower(value: Any) -> str:
    return value.lower() if isinstance(value, str) else ""


def _is_solana_network(network: str) -> bool:
    return isinstance(network, str) and network.startswith("solana:")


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
