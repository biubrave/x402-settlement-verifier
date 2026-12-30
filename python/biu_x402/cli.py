"""Zero-dependency CLI for the BIU x402 settlement verifier (Python parity).

Thin argument parser + formatters. Outbound calls delegate to
:mod:`biu_x402.client`; redaction delegates to :mod:`biu_x402.redact`.
No keys, no funds, nothing stored.

    biu-x402 audit <url> [--method GET|POST] [--api-base URL] [--markdown] [--json]
    biu-x402 prepay <url> [--method GET|POST] [--api-base URL] [--agent-id ID] [--json]
    biu-x402 verify --tx <hash|sig> --pay-to <addr> --amount <atomic>
                    [--network CAIP2] [--protocol auto|x402|solana|usdc]
                    [--api-base URL] [--redact] [--json]
    biu-x402 redact [--file <path>] [--json]      (offline: stdin -> redacted receipt)
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, List, Mapping, Optional, Sequence

from . import __version__
from .client import (
    DEFAULT_API_BASE,
    BiuClientError,
    biu_audit_x402,
    biu_prepay_check,
    biu_verify_payment,
)
from .redact import format_redacted_summary, redact_evidence

DEFAULT_NETWORK = "eip155:8453"
PROTOCOLS = ("auto", "x402", "solana", "usdc")
ALLOWED_METHODS = ("GET", "POST")


def _json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# v2 composite-scope audit contract helpers
#
# The live API's audit / prepay envelope scopes its findings and reports the
# composite score breakdown:
#   scoreScope: "endpoint-composite"
#   paymentChallengeFindings: { pass, warn, fail, notAssessed }
#   optionalDiscoveryFindings:  { pass, warn, fail, notAssessed }
# with each findings[] item carrying scope: "payment-challenge" |
# "optional-discovery" and severity: "pass" | "warn" | "fail" | "not-assessed".
# Older envelopes (and older fixtures) lack these keys; every formatter treats
# that as "legacy" and emits byte-identical output.
# ---------------------------------------------------------------------------

def _count_from(value: Any) -> dict:
    c = value if isinstance(value, Mapping) else {}

    def n(key: str) -> int:
        v = c.get(key)
        return v if isinstance(v, int) and not isinstance(v, bool) else 0

    return {"pass": n("pass"), "warn": n("warn"), "fail": n("fail"),
            "notAssessed": n("notAssessed")}


def _is_scoped_contract(a: Any) -> bool:
    if not isinstance(a, Mapping):
        return False
    if a.get("scoreScope") or a.get("paymentChallengeFindings") or a.get("optionalDiscoveryFindings"):
        return True
    findings = a.get("findings")
    return isinstance(findings, list) and any(
        isinstance(f, Mapping) and f.get("scope") for f in findings)


def _is_not_assessed(f: Any) -> bool:
    return isinstance(f, Mapping) and f.get("severity") in ("not-assessed", "not_assessed")


def _scope_counts(a: Mapping[str, Any], findings: list, scope: str) -> dict:
    key = "paymentChallengeFindings" if scope == "payment-challenge" else "optionalDiscoveryFindings"
    if isinstance(a.get(key), Mapping):
        return _count_from(a.get(key))
    rows = [f for f in findings if isinstance(f, Mapping)
            and (f.get("scope") or "payment-challenge") == scope]
    return {
        "pass": sum(1 for f in rows if f.get("severity") == "pass"),
        "warn": sum(1 for f in rows if f.get("severity") == "warn"),
        "fail": sum(1 for f in rows if f.get("severity") == "fail"),
        "notAssessed": sum(1 for f in rows if _is_not_assessed(f)),
    }


def _audit_breakdown_line(a: Mapping[str, Any], findings: list) -> Optional[str]:
    if not _is_scoped_contract(a):
        return None
    pc = _scope_counts(a, findings, "payment-challenge")
    od = _scope_counts(a, findings, "optional-discovery")
    scope = a.get("scoreScope") if a.get("scoreScope") and a.get("scoreScope") != "unknown" \
        else "endpoint-composite"
    pc_parts = [f"{pc['pass']} pass", f"{pc['warn']} warn", f"{pc['fail']} fail"]
    if pc["notAssessed"] > 0:
        pc_parts.append(f"{pc['notAssessed']} not-assessed")
    od_parts = [f"{od['pass']} pass", f"{od['warn']} warn"]
    if od["fail"] > 0:
        od_parts.append(f"{od['fail']} fail")
    od_parts.append(f"{od['notAssessed']} not-assessed")
    return (f"Payment challenge: {', '.join(pc_parts)} | "
            f"Optional discovery: {', '.join(od_parts)} ({scope} score)")


def _scope_tag(f: Mapping[str, Any], scoped: bool) -> str:
    return f"({f.get('scope') or 'payment-challenge'}) " if scoped else ""


def format_audit_text(a: Mapping[str, Any]) -> str:
    lines = [
        f"BIU x402 audit — {a.get('verdict', 'unknown')} "
        f"(grade {a.get('grade', '?')}, {a.get('score', '?')}/100)",
        f"endpoint: {a.get('endpointUrl', '?')} ({a.get('method', '?')})"
        + (f" — HTTP {a['probe'].get('httpStatus')}" if isinstance(a.get("probe"), Mapping)
           and a["probe"].get("httpStatus") is not None else ""),
        f"summary: {a.get('summary', 'n/a')}",
    ]
    findings = a.get("findings") if isinstance(a.get("findings"), list) else []
    breakdown = _audit_breakdown_line(a, findings)
    if breakdown:
        lines.append(f"breakdown: {breakdown}")
    scoped = _is_scoped_contract(a)
    # Assessed findings (pass / warn / fail) from both scopes stay in the main
    # list; on the scoped contract each row carries its scope so an optional
    # discovery warning is never mistaken for a payment-challenge failure.
    # `not-assessed` rows are split into a separate informational block below.
    assessed = [f for f in findings if isinstance(f, Mapping) and not _is_not_assessed(f)]
    if assessed:
        lines.append("findings:")
        for f in assessed:
            lines.append(
                f"  [{_scope_tag(f, scoped)}{f.get('severity', '?')}] "
                f"{f.get('id', '?')}: {f.get('message', '')}")
            if f.get("severity") != "pass" and f.get("fix"):
                lines.append(f"      fix: {f['fix']}")
    unassessed = [f for f in findings if isinstance(f, Mapping) and _is_not_assessed(f)]
    if unassessed:
        lines.append("not assessed (optional discovery — informational, 0 composite points, "
                     "not payment-challenge failures):")
        for f in unassessed:
            lines.append(f"  [{f.get('scope') or 'optional-discovery'}] "
                         f"{f.get('id', '?')}: {f.get('message', '')}")
    recs = a.get("recommendations") if isinstance(a.get("recommendations"), list) else []
    if recs:
        lines.append("recommendations:")
        lines.extend(f"  - {r}" for r in recs)
    lines.append("readOnly: true — this audit moved no funds and proves no payment or delivery.")
    return "\n".join(lines)


def _md_cell(value: Any) -> str:
    return " ".join(str(value if value is not None else "").replace("|", "\\|").split())


def format_audit_markdown(a: Mapping[str, Any]) -> str:
    findings = a.get("findings") if isinstance(a.get("findings"), list) else []
    recs = a.get("recommendations") if isinstance(a.get("recommendations"), list) else []
    scoped = _is_scoped_contract(a)
    lines = [
        "## BIU x402 audit report",
        "",
        f"- **Endpoint:** `{a.get('endpointUrl', '?')}` ({a.get('method', '?')})",
        f"- **Checked:** {a.get('checkedAt', 'n/a')} — read-only, no funds moved",
        f"- **Verdict:** **{a.get('verdict', 'unknown')}** — grade "
        f"**{a.get('grade', '?')}**, score **{a.get('score', '?')}/100**",
        f"- **Summary:** {a.get('summary', 'n/a')}",
    ]
    breakdown = _audit_breakdown_line(a, findings)
    if breakdown:
        lines.append(f"- **Scope:** {breakdown}")
    lines.append("")
    if scoped:
        lines.append("| Check | Scope | Severity | Message | Suggested fix |")
        lines.append("|---|---|---|---|---|")
        for f in findings:
            if not isinstance(f, Mapping):
                continue
            lines.append(
                f"| {_md_cell(f.get('id'))} | {_md_cell(f.get('scope') or 'payment-challenge')} | "
                f"{_md_cell(f.get('severity'))} | {_md_cell(f.get('message'))} | "
                f"{_md_cell(f.get('fix', ''))} |")
        if any(isinstance(f, Mapping) and _is_not_assessed(f) for f in findings):
            lines += ["", "_`not-assessed` optional-discovery checks earn 0 composite points and "
                          "are informational, not payment-challenge failures._"]
    else:
        lines.append("| Check | Severity | Message | Suggested fix |")
        lines.append("|---|---|---|---|")
        for f in findings:
            if not isinstance(f, Mapping):
                continue
            lines.append(
                f"| {_md_cell(f.get('id'))} | {_md_cell(f.get('severity'))} | "
                f"{_md_cell(f.get('message'))} | {_md_cell(f.get('fix', ''))} |")
    if recs:
        lines += ["", "### Recommendations", ""] + [f"- {_md_cell(r)}" for r in recs]
    lines += ["", "_Read-only audit by BIU (api.usebiu.com). HTTP 200 means the audit ran; "
              "it does not prove a payment or delivery._"]
    return "\n".join(lines)


def format_prepay_text(d: Mapping[str, Any]) -> str:
    audit = d.get("audit") if isinstance(d.get("audit"), Mapping) else {}
    findings = audit.get("findings") if isinstance(audit.get("findings"), list) else []
    # Scope fields normally live on the embedded audit; fall back to the top
    # level of the prepay envelope so either shape is formatted correctly.
    scope_source = audit if _is_scoped_contract(audit) else (d if _is_scoped_contract(d) else None)
    scoped = scope_source is not None
    lines = [
        f"BIU Pre-Pay Guard — decision: {d.get('decision', 'unknown')} "
        f"(grade {d.get('grade', '?')}, {d.get('score', '?')}/100)",
        f"summary: {d.get('summary', 'n/a')}",
    ]
    breakdown = _audit_breakdown_line(scope_source, findings) if scope_source is not None else None
    if breakdown:
        lines.append(f"breakdown: {breakdown}")
    # Payment-risk warnings only ever come from warn/fail findings. `not-assessed`
    # optional-discovery rows are informational: they must never be read as a
    # reason to block, nor add noise to reasons. Any optional-discovery warn/fail
    # stays visible but is scope-tagged so it is not mistaken for a payment risk.
    reasons = [f for f in findings if isinstance(f, Mapping)
               and not _is_not_assessed(f) and f.get("severity") != "pass"]
    if reasons:
        lines.append("reasons:")
        for f in reasons:
            lines.append(f"  [{_scope_tag(f, scoped)}{f.get('severity', '?')}] "
                         f"{f.get('id', '?')}: {f.get('message', '')}")
    if scoped:
        unassessed = [f for f in findings if isinstance(f, Mapping) and _is_not_assessed(f)]
        if unassessed:
            lines.append("not assessed (optional discovery — informational, 0 composite points, "
                         "not a reason to block):")
            for f in unassessed:
                lines.append(f"  [{f.get('scope') or 'optional-discovery'}] "
                             f"{f.get('id', '?')}: {f.get('message', '')}")
    recs = audit.get("recommendations") if isinstance(audit.get("recommendations"), list) else []
    if recs:
        lines.append("recommendations:")
        lines.extend(f"  - {r}" for r in recs)
    lines.append("readOnly: true — this check moved no funds; allow is not a guarantee of delivery.")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="biu-x402",
        description="Free, read-only x402 checks (no keys, no funds, no storage).",
    )
    parser.add_argument("--version", "-v", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="free x402 audit of a seller endpoint")
    p_audit.add_argument("url")
    p_audit.add_argument("--method", default="POST")
    p_audit.add_argument("--api-base", default=DEFAULT_API_BASE)
    p_audit.add_argument("--markdown", action="store_true")
    p_audit.add_argument("--json", action="store_true")

    p_prepay = sub.add_parser("prepay", help="free Pre-Pay Guard decision before spending")
    p_prepay.add_argument("url")
    p_prepay.add_argument("--method", default="POST")
    p_prepay.add_argument("--api-base", default=DEFAULT_API_BASE)
    p_prepay.add_argument("--agent-id", default=None)
    p_prepay.add_argument("--json", action="store_true")

    p_verify = sub.add_parser("verify", help="free read-only settlement verification")
    p_verify.add_argument("--tx", required=True)
    p_verify.add_argument("--pay-to", required=True)
    p_verify.add_argument("--amount", required=True)
    p_verify.add_argument("--network", default=DEFAULT_NETWORK)
    p_verify.add_argument("--protocol", default="auto", choices=PROTOCOLS)
    p_verify.add_argument("--api-base", default=DEFAULT_API_BASE)
    p_verify.add_argument("--redact", action="store_true")
    p_verify.add_argument("--json", action="store_true")

    p_redact = sub.add_parser("redact", help="offline: redact a verifier result JSON from stdin")
    p_redact.add_argument("--file", default=None)
    p_redact.add_argument("--json", action="store_true")
    return parser


def _validate_method(method: str) -> str:
    normalized = str(method or "").strip().upper()
    if normalized not in ALLOWED_METHODS:
        raise ValueError(f"--method must be GET or POST (got {method})")
    return normalized


def _cmd_audit(args: argparse.Namespace) -> int:
    result = biu_audit_x402(
        args.url, method=_validate_method(args.method), api_base=args.api_base
    )
    if args.json:
        print(_json(result))
    elif args.markdown:
        print(format_audit_markdown(result))
    else:
        print(format_audit_text(result))
    return 0


def _cmd_prepay(args: argparse.Namespace) -> int:
    result = biu_prepay_check(
        args.url,
        method=_validate_method(args.method),
        api_base=args.api_base,
        agent_id=args.agent_id,
    )
    print(_json(result) if args.json else format_prepay_text(result))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    payload = {
        "network": args.network,
        "payTo": args.pay_to,
        "amount": args.amount,
        "transaction": args.tx,
    }
    # privacyMode is only accepted by the unified /v1/verify router
    # (protocol="auto"); dedicated endpoints reject it with UNSUPPORTED_FIELDS.
    unified = args.protocol == "auto"
    if args.redact and unified:
        payload["privacyMode"] = "redacted"
    result = biu_verify_payment(payload, protocol=args.protocol, api_base=args.api_base)
    if args.json:
        safe = redact_evidence(result) if (args.redact and not unified) else result
        print(_json(safe))
    else:
        print(format_redacted_summary(result))
    return 0


def _cmd_redact(args: argparse.Namespace) -> int:
    if args.file is not None:
        with open(args.file, "r", encoding="utf-8") as handle:
            raw = handle.read()
    else:
        raw = sys.stdin.read()
    try:
        data = json.loads(raw)
    except ValueError:
        raise ValueError("redact: input is not valid JSON")
    if not isinstance(data, Mapping):
        raise ValueError("redact: input must be a verifier result JSON object")
    safe = redact_evidence(data)
    print(_json(safe) if args.json else format_redacted_summary(data))
    return 0


_COMMANDS = {
    "audit": _cmd_audit,
    "prepay": _cmd_prepay,
    "verify": _cmd_verify,
    "redact": _cmd_redact,
}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.command:
        parser.print_help()
        return 0
    try:
        return _COMMANDS[args.command](args)
    except (BiuClientError, ValueError, OSError, TypeError) as exc:
        print(f"biu-x402: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
