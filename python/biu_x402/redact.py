"""Share-safe redacted receipt formatting for BIU x402 settlement results.

Pure standard-library Python 3.10+, read-only, no network, keys or storage.
Mirrors ``src/x402-redact.mjs`` (same schema, same fingerprints, same notice)
so a receipt redacted by the JS SDK and one redacted by this SDK look alike.

``redact_evidence(result)`` turns a full verifier result (``biu_verify_payment``
dict, a raw ``verifySettlement``-shaped dict, or an already-redacted dict) into
a ``biu-redacted-evidence/v1`` dict that is safe to paste into a public issue,
support ticket or chat: full transaction hashes, EVM addresses, base58 Solana
pubkeys/signatures and second-level timestamps are removed or truncated to
short ``prefix…suffix`` fingerprints.

``format_redacted_summary(result)`` renders the same dict as a crisp
copy-paste-ready text block.

Kept on purpose: verdict, reason, network, boundBy, quorum provider count,
short fingerprints, the USDC amount (atomic units), block number / log index /
UTC block date, ``readOnly: True``, ``fundsMoved: False`` and an explicit
privacy notice. Everything else in the input is dropped, never copied through.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional

__all__ = [
    "REDACTED_SCHEMA",
    "REDACTED_PRIVACY_NOTICE",
    "REDACTED_OMITTED_FIELDS",
    "scrub_redacted_text",
    "fingerprint",
    "redact_evidence",
    "format_redacted_summary",
]

REDACTED_SCHEMA = "biu-redacted-evidence/v1"

REDACTED_PRIVACY_NOTICE = (
    "Share-safe redacted proof (biu-redacted-evidence/v1). Full transaction hashes, wallet addresses, "
    "Solana pubkeys/signatures and exact timestamps were removed or truncated to short prefix…suffix "
    "fingerprints; fingerprints are pseudonymous, not anonymous, so omit them too if you do not want the "
    "transfer to be recognisable. readOnly:true and fundsMoved:false describe this verification check "
    "only: the check moved no funds. A settled verdict means a finalized Circle USDC transfer matched "
    "the supplied terms; it does not prove who the parties are, what was bought, invoice/order binding, "
    "or that a service was delivered. pending/unavailable/contradictory are not proof of non-payment."
)

REDACTED_OMITTED_FIELDS = (
    "transaction (full hash/signature)",
    "evidence.transaction (full hash/signature)",
    "payer / evidence.from (wallet address)",
    "payTo / evidence.to (wallet address)",
    "evidence.blockHash (full hash)",
    "evidence.token / asset (contract address)",
    "evidence.providers / RPC URLs",
    "authorizationNonce (full hash)",
    "paymentResponse (raw header)",
    "checkedAt and other second-level timestamps",
)

_ELLIPSIS = "\u2026"
_HEX64 = re.compile(r"^0x[0-9a-fA-F]{64}$")
_HEX40 = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX_ANY = re.compile(r"^0x[0-9a-fA-F]{16,}$")
_BASE58_FULL = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,}$")

_HEX64_SCAN = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_HEX40_SCAN = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_BASE58_SCAN = re.compile(r"(?<![0-9A-Za-z])[1-9A-HJ-NP-Za-km-z]{32,}(?![0-9A-Za-z])")
_ISO_SECONDS = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)


def _fp_hex(value: str, head: int, tail: int) -> str:
    hex_part = value[2:].lower()
    return "0x" + hex_part[:head] + _ELLIPSIS + hex_part[-tail:]


def _fp_base58(value: str) -> str:
    head = min(4, len(value) // 3)
    return value[:head] + _ELLIPSIS + value[-head:]


def scrub_redacted_text(value: Any) -> Any:
    """Replace full hashes, addresses, base58 keys and ISO seconds in text."""
    if not isinstance(value, str):
        return value
    value = _HEX64_SCAN.sub(lambda m: _fp_hex(m.group(0), 8, 6), value)
    value = _HEX40_SCAN.sub(lambda m: _fp_hex(m.group(0), 4, 4), value)
    value = _BASE58_SCAN.sub(lambda m: _fp_base58(m.group(0)), value)
    value = _ISO_SECONDS.sub(lambda m: m.group(0)[:10], value)
    return value


def fingerprint(value: Any) -> Optional[str]:
    """Short fingerprint for a single identifier; ``None`` for empty/non-str."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v:
        return None
    if _HEX64.match(v):
        return _fp_hex(v, 8, 6)
    if _HEX40.match(v):
        return _fp_hex(v, 4, 4)
    if _HEX_ANY.match(v):
        return _fp_hex(v, 8, 6)
    if _BASE58_FULL.match(v):
        return _fp_base58(v)
    return scrub_redacted_text(v)


def _as_string(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return None


def _pick_string(*values: Any) -> Optional[str]:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value
    return None


def _pick_scalar(*values: Any) -> Optional[str]:
    for value in values:
        s = _as_string(value)
        if s is not None and s.strip():
            return s.strip()
    return None


def _utc_date(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        value = str(value)
    if isinstance(value, float) and value == value:
        value = str(int(value))
    if not isinstance(value, str):
        return None
    v = value.strip()
    if re.fullmatch(r"\d{9,13}", v):
        raw = int(v)
        seconds = raw // 1000 if len(v) >= 13 else raw
        try:
            d = datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        return d.strftime("%Y-%m-%d")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        return v
    if re.match(r"^\d{4}-\d{2}-\d{2}T", v):
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.astimezone(timezone.utc).strftime("%Y-%m-%d")
        except ValueError:
            return v[:10]
    return None


def _quorum_count(result: Mapping[str, Any], evidence: Mapping[str, Any]) -> int:
    providers = evidence.get("providers")
    if isinstance(providers, (list, tuple)):
        return len(providers)
    count = result.get("quorumProvidersCount")
    if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
        return count
    observations = result.get("observations")
    if isinstance(observations, (list, tuple)):
        return len(observations)
    return 0


def redact_evidence(result: Mapping[str, Any]) -> Dict[str, Any]:
    """Return a ``biu-redacted-evidence/v1`` dict for a verifier result.

    Accepts a raw ``verifySettlement`` result, a hosted ``/v1/x402/verify``
    envelope (``{"ok", "schema", "checkedAt", "fundsMoved", ...}``), an
    already-redacted dict (idempotent), or a comparable JS-SDK result. Never
    mutates its input. Raises ``TypeError`` for non-mapping input.
    """
    if not isinstance(result, Mapping):
        raise TypeError("redact_evidence expects a verifier result mapping.")
    raw_evidence = result.get("evidence")
    evidence: Mapping[str, Any] = raw_evidence if isinstance(raw_evidence, Mapping) else {}

    transaction = _pick_string(
        evidence.get("transaction"), evidence.get("txHash"), evidence.get("signature"),
        result.get("transaction"), result.get("txHash"), result.get("signature"),
        result.get("transactionFingerprint"),
    )
    payer = _pick_string(
        evidence.get("from"), evidence.get("payer"), evidence.get("source"),
        result.get("from"), result.get("payer"), result.get("payerFingerprint"),
    )
    payee = _pick_string(
        evidence.get("to"), evidence.get("payTo"), evidence.get("recipient"),
        result.get("to"), result.get("payTo"), result.get("payeeFingerprint"),
    )

    verdict = result.get("verdict")
    verdict = scrub_redacted_text(verdict.strip()) if isinstance(verdict, str) else None
    reason = result.get("reason")
    reason = scrub_redacted_text(reason.strip()) if isinstance(reason, str) else None
    bound_by = result.get("boundBy")
    bound_by = scrub_redacted_text(bound_by.strip()) if isinstance(bound_by, str) else None

    # Network is a public CAIP-2 chain id (e.g. the Solana mainnet id is a
    # well-known chain reference, not a counterparty key), so it is kept
    # verbatim when it looks like one; anything else is scrubbed.
    raw_network = result.get("network")
    raw_network = raw_network.strip() if isinstance(raw_network, str) else ""
    if len(raw_network) <= 64:
        network = raw_network if re.fullmatch(r"[A-Za-z0-9:._-]+", raw_network) else scrub_redacted_text(raw_network)
    else:
        network = scrub_redacted_text(raw_network[:64])

    amount = _pick_scalar(evidence.get("amount"), result.get("amount"))
    block_number = _pick_scalar(
        evidence.get("blockNumber"), result.get("blockNumber"),
        evidence.get("slot"), result.get("slot"),
    )
    log_index = _pick_scalar(evidence.get("logIndex"), result.get("logIndex"))
    block_ts = evidence.get("blockTimestamp")
    if block_ts is None:
        block_ts = evidence.get("timestamp")
    if block_ts is None:
        block_ts = result.get("blockTimestamp")
    if block_ts is None:
        block_ts = result.get("blockDate")
    block_date = _utc_date(block_ts)

    omitted: List[str] = list(REDACTED_OMITTED_FIELDS)
    return {
        "schema": REDACTED_SCHEMA,
        "verdict": verdict,
        "reason": reason,
        "network": network,
        "boundBy": bound_by,
        "quorumProvidersCount": _quorum_count(result, evidence),
        "transactionFingerprint": fingerprint(transaction),
        "payerFingerprint": fingerprint(payer),
        "payeeFingerprint": fingerprint(payee),
        "amount": None if amount is None else scrub_redacted_text(amount),
        "blockNumber": None if block_number is None else scrub_redacted_text(block_number),
        "logIndex": None if log_index is None else scrub_redacted_text(log_index),
        "blockDate": block_date,
        "readOnly": True,
        "fundsMoved": False,
        "privacyNotice": REDACTED_PRIVACY_NOTICE,
        "omitted": omitted,
    }


def format_redacted_summary(result: Mapping[str, Any]) -> str:
    """Return a copy-paste-ready plain-text proof block (Discord/Slack/email).

    Safe for public channels: never contains a full hash, a full address, a
    base58 key or a second-level timestamp.
    """
    r = redact_evidence(result)

    def na(v: Any) -> str:
        if v is None or v == "":
            return "n/a"
        if isinstance(v, bool):
            return "true" if v else "false"
        return str(v)

    lines = [
        "BIU x402 — redacted settlement proof",
        f"schema: {r['schema']}",
        f"verdict: {na(r['verdict'])}",
        f"reason: {na(r['reason'])}",
        f"network: {na(r['network'])}",
        f"boundBy: {na(r['boundBy'])}",
        f"quorumProvidersCount: {r['quorumProvidersCount']}",
        f"transactionFingerprint: {na(r['transactionFingerprint'])}",
        f"payerFingerprint: {na(r['payerFingerprint'])}",
        f"payeeFingerprint: {na(r['payeeFingerprint'])}",
        f"amount: {na(r['amount'])}",
        f"blockNumber: {na(r['blockNumber'])}",
        f"logIndex: {na(r['logIndex'])}",
        f"blockDate: {na(r['blockDate'])}",
        f"readOnly: {na(r['readOnly'])}",
        f"fundsMoved: {na(r['fundsMoved'])}",
        f"privacy: {r['privacyNotice']}",
    ]
    return scrub_redacted_text("\n".join(lines))
