"""Unit tests for biu_x402. Zero network calls, zero third-party deps.

Run with:
    python3 -m unittest discover -s python/tests -v
(or under a 3.10+ interpreter, e.g. ``uv run --python 3.10 python -m unittest ...``)
"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import unittest
from decimal import Decimal
from unittest import mock

# Make the package importable without installation.
_HERE = os.path.dirname(os.path.abspath(__file__))
_PY_DIR = os.path.dirname(_HERE)
if _PY_DIR not in sys.path:
    sys.path.insert(0, _PY_DIR)

from biu_x402 import (  # noqa: E402
    CIRCLE_USDC_BY_NETWORK,
    X402GuardError,
    biu_audit_x402,
    biu_prepay_check,
    biu_verify_payment,
    build_replay_key,
    normalize_stored_replay_key,
    create_agent_tools,
    decode_payment_response_proof,
    inspect_x402_challenge,
    validate_outbound_url,
)
from biu_x402.client import (  # noqa: E402
    DEFAULT_USER_AGENT,
    BiuClientError,
    BiuMethodError,
)
from biu_x402 import (  # noqa: E402
    REDACTED_OMITTED_FIELDS,
    REDACTED_PRIVACY_NOTICE,
    REDACTED_SCHEMA,
    fingerprint,
    format_redacted_summary,
    redact_evidence,
    scrub_redacted_text,
)
from biu_x402.middleware import (  # noqa: E402
    ASGIReplayGuardMiddleware,
    MemoryReplayStore,
    X402SellerGuard,
)
from biu_x402.chains import _canonical_network  # noqa: E402

USDC_8453 = CIRCLE_USDC_BY_NETWORK["eip155:8453"]
USDC_84532 = CIRCLE_USDC_BY_NETWORK["eip155:84532"]
SOLANA_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
USDC_SOLANA = CIRCLE_USDC_BY_NETWORK[SOLANA_NETWORK]
PAY_TO = "0x" + "22" * 20
PAY_TO_SOLANA = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"


def b64(obj):
    return base64.b64encode(json.dumps(obj).encode()).decode()


def base_challenge(overrides=None):
    c = {
        "x402Version": 2,
        "accepts": [
            {
                "amount": "1000",
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": USDC_8453,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
            }
        ],
    }
    if overrides:
        c.update(overrides)
    return c


class _FakeResponse:
    def __init__(self, status=200, body=b"{}", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _FakeOpener:
    """Records calls and returns a canned response (or raises)."""

    def __init__(self, response=None, raise_exc=None):
        self.response = response
        self.raise_exc = raise_exc
        self.calls = []

    def open(self, request, timeout=None):
        self.calls.append((request, timeout))
        if self.raise_exc is not None:
            raise self.raise_exc
        return self.response


# ---------------------------------------------------------------------------
# inspect_x402_challenge
# ---------------------------------------------------------------------------

class TestInspectChallenge(unittest.TestCase):
    def test_valid_base_v2_header(self):
        header = b64(base_challenge())
        r = inspect_x402_challenge({"headers": {"PAYMENT-REQUIRED": header}}, max_amount_usd="1")
        self.assertTrue(r["ok"])
        self.assertEqual(r["verdict"], "allow")
        self.assertEqual(r["selectedAccept"]["network"], "eip155:8453")
        self.assertEqual(r["selectedAccept"]["amount"], "1000")
        self.assertEqual(r["selectedAccept"]["x402Version"], 2)

    def test_valid_v1_json_body(self):
        c = {
            "x402Version": 1,
            "accepts": [{
                "maxAmountRequired": "1000", "scheme": "exact",
                "network": "base-sepolia", "asset": USDC_84532,
                "payTo": PAY_TO, "maxTimeoutSeconds": 60,
            }],
        }
        r = inspect_x402_challenge(c, max_amount_atomic="1000000",
                                   allowed_networks=["eip155:84532"])
        self.assertTrue(r["ok"])
        self.assertEqual(r["selectedAccept"]["x402Version"], 1)
        self.assertEqual(r["selectedAccept"]["network"], "eip155:84532")

    def test_string_json_challenge(self):
        r = inspect_x402_challenge(json.dumps(base_challenge()), max_amount_usd="1")
        self.assertTrue(r["ok"])

    def test_missing_spend_cap_fails_closed(self):
        r = inspect_x402_challenge(base_challenge())
        self.assertFalse(r["ok"])
        self.assertEqual(r["verdict"], "block")
        self.assertEqual(r["reason"], "MISSING_SPEND_CAP")

    def test_invalid_spend_cap(self):
        r = inspect_x402_challenge(base_challenge(), max_amount_usd="not-a-number")
        self.assertEqual(r["reason"], "INVALID_SPEND_CAP")

    def test_over_cap_blocked(self):
        r = inspect_x402_challenge(base_challenge(), max_amount_atomic="999")
        self.assertFalse(r["ok"])
        self.assertEqual(r["reason"], "MAX_AMOUNT_EXCEEDED")

    def test_exact_cap_allowed(self):
        r = inspect_x402_challenge(base_challenge(), max_amount_atomic="1000")
        self.assertTrue(r["ok"])

    def test_usd_cap_decimal_no_float_drift(self):
        # 0.001 USD -> 1000 atomic exactly (0.001 * 1e6)
        r = inspect_x402_challenge(base_challenge(), max_amount_usd="0.001")
        self.assertTrue(r["ok"], r)
        r2 = inspect_x402_challenge(base_challenge(), max_amount_usd="0.000999")
        self.assertEqual(r2["reason"], "MAX_AMOUNT_EXCEEDED")

    def test_spoofed_token_blocked(self):
        c = base_challenge()
        c["accepts"][0]["asset"] = "0x" + "99" * 20
        r = inspect_x402_challenge(c, max_amount_usd="1")
        self.assertEqual(r["reason"], "UNSUPPORTED_ASSET")

    def test_zero_pay_to_blocked(self):
        c = base_challenge()
        c["accepts"][0]["payTo"] = "0x" + "00" * 20
        r = inspect_x402_challenge(c, max_amount_usd="1")
        self.assertEqual(r["reason"], "INVALID_PAY_TO")

    def test_blocked_pay_to(self):
        r = inspect_x402_challenge(base_challenge(), max_amount_usd="1",
                                   blocked_pay_to=[PAY_TO])
        self.assertEqual(r["reason"], "BLOCKED_PAY_TO")

    def test_allowed_pay_to_not_on_list(self):
        r = inspect_x402_challenge(base_challenge(), max_amount_usd="1",
                                   allowed_pay_to=["0x" + "33" * 20])
        self.assertEqual(r["reason"], "PAY_TO_NOT_ALLOWED")

    def test_network_not_allowed_by_default(self):
        c = base_challenge()
        c["accepts"][0]["network"] = "eip155:1"
        c["accepts"][0]["asset"] = CIRCLE_USDC_BY_NETWORK["eip155:1"]
        r = inspect_x402_challenge(c, max_amount_usd="1")
        self.assertEqual(r["reason"], "UNSUPPORTED_NETWORK")

    def test_network_opt_in(self):
        c = base_challenge()
        c["accepts"][0]["network"] = "eip155:42161"
        c["accepts"][0]["asset"] = CIRCLE_USDC_BY_NETWORK["eip155:42161"]
        r = inspect_x402_challenge(c, max_amount_usd="1",
                                   allowed_networks=["eip155:8453", "eip155:42161"])
        self.assertTrue(r["ok"])

    def test_solana_opt_in_valid(self):
        c = base_challenge()
        c["accepts"][0]["network"] = SOLANA_NETWORK
        c["accepts"][0]["asset"] = USDC_SOLANA
        c["accepts"][0]["payTo"] = PAY_TO_SOLANA
        r = inspect_x402_challenge(c, max_amount_usd="1",
                                   allowed_networks=["eip155:8453", SOLANA_NETWORK])
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["selectedAccept"]["payTo"], PAY_TO_SOLANA)

    def test_solana_bad_pay_to_rejected(self):
        c = base_challenge()
        c["accepts"][0]["network"] = SOLANA_NETWORK
        c["accepts"][0]["asset"] = USDC_SOLANA
        c["accepts"][0]["payTo"] = "11111111111111111111111111111111"  # zero key
        r = inspect_x402_challenge(c, max_amount_usd="1",
                                   allowed_networks=["eip155:8453", SOLANA_NETWORK])
        self.assertEqual(r["reason"], "INVALID_PAY_TO")

    def test_solana_alias_solana_mainnet_resolves_to_canonical(self):
        c = base_challenge()
        c["accepts"][0]["network"] = "solana-mainnet"
        c["accepts"][0]["asset"] = USDC_SOLANA
        c["accepts"][0]["payTo"] = PAY_TO_SOLANA
        r = inspect_x402_challenge(c, max_amount_usd="1",
                                   allowed_networks=["eip155:8453", SOLANA_NETWORK])
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["selectedAccept"]["network"], SOLANA_NETWORK)
        self.assertEqual(r["selectedAccept"]["asset"], USDC_SOLANA)
        self.assertEqual(r["selectedAccept"]["payTo"], PAY_TO_SOLANA)

    def test_solana_alias_solana_short_name_resolves_to_canonical(self):
        c = base_challenge()
        c["accepts"][0]["network"] = "solana"
        c["accepts"][0]["asset"] = USDC_SOLANA
        c["accepts"][0]["payTo"] = PAY_TO_SOLANA
        r = inspect_x402_challenge(c, max_amount_usd="1",
                                   allowed_networks=["eip155:8453", SOLANA_NETWORK])
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["selectedAccept"]["network"], SOLANA_NETWORK)

    def test_solana_wrong_case_mint_rejected(self):
        c = base_challenge()
        c["accepts"][0]["network"] = SOLANA_NETWORK
        c["accepts"][0]["asset"] = USDC_SOLANA.lower()
        c["accepts"][0]["payTo"] = PAY_TO_SOLANA
        r = inspect_x402_challenge(c, max_amount_usd="1",
                                   allowed_networks=["eip155:8453", SOLANA_NETWORK])
        self.assertEqual(r["reason"], "UNSUPPORTED_ASSET")

    def test_solana_case_preserved_in_selected_accept(self):
        c = base_challenge()
        c["accepts"][0]["network"] = SOLANA_NETWORK
        c["accepts"][0]["asset"] = USDC_SOLANA
        c["accepts"][0]["payTo"] = PAY_TO_SOLANA
        r = inspect_x402_challenge(c, max_amount_usd="1",
                                   allowed_networks=["eip155:8453", SOLANA_NETWORK])
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["selectedAccept"]["payTo"], PAY_TO_SOLANA)

    def test_scheme_unsupported(self):
        c = base_challenge()
        c["accepts"][0]["scheme"] = "upto"
        r = inspect_x402_challenge(c, max_amount_usd="1")
        self.assertEqual(r["reason"], "UNSUPPORTED_SCHEME")

    def test_timeout_exceeded(self):
        c = base_challenge()
        c["accepts"][0]["maxTimeoutSeconds"] = 9999
        r = inspect_x402_challenge(c, max_amount_usd="1")
        self.assertEqual(r["reason"], "TIMEOUT_EXCEEDED")

    def test_invalid_timeout(self):
        c = base_challenge()
        c["accepts"][0]["maxTimeoutSeconds"] = 0
        r = inspect_x402_challenge(c, max_amount_usd="1")
        self.assertEqual(r["reason"], "INVALID_TIMEOUT")

    def test_empty_accepts(self):
        r = inspect_x402_challenge({"x402Version": 2, "accepts": []}, max_amount_usd="1")
        self.assertEqual(r["reason"], "EMPTY_ACCEPTS")

    def test_multiple_accepts_picks_cheapest(self):
        c = base_challenge()
        c["accepts"].append({
            "amount": "500", "scheme": "exact", "network": "eip155:8453",
            "asset": USDC_8453, "payTo": PAY_TO, "maxTimeoutSeconds": 60,
        })
        r = inspect_x402_challenge(c, max_amount_usd="1")
        self.assertTrue(r["ok"])
        self.assertEqual(r["selectedAccept"]["amount"], "500")


# ---------------------------------------------------------------------------
# validate_outbound_url (anti-SSRF)
# ---------------------------------------------------------------------------

class TestValidateUrl(unittest.TestCase):
    def test_valid_https(self):
        self.assertEqual(validate_outbound_url("https://example.com/paid?a=1"),
                         "https://example.com/paid?a=1")

    def test_blocks_http_non_localhost(self):
        self.assertIsNone(validate_outbound_url("http://example.com/paid"))

    def test_allows_http_localhost_when_opted(self):
        self.assertIsNotNone(validate_outbound_url("http://localhost:8000/x",
                                                   allow_http_localhost=True))
        self.assertIsNotNone(validate_outbound_url("http://127.0.0.1:8000/x",
                                                   allow_http_localhost=True))

    def test_loopback_ip_blocked_without_optin(self):
        self.assertIsNone(validate_outbound_url("http://127.0.0.1:8000/x"))
        self.assertIsNone(validate_outbound_url("https://127.0.0.1:8000/x"))

    def test_blocks_credentials(self):
        self.assertIsNone(validate_outbound_url("https://user:pass@example.com/x"))

    def test_blocks_ip_literals(self):
        for u in ("https://127.0.0.1/x", "https://10.0.0.1/x",
                  "https://169.254.169.254/latest", "https://[::1]/x",
                  "https://192.168.1.1/x"):
            self.assertIsNone(validate_outbound_url(u), u)

    def test_blocks_numeric_ip_encodings(self):
        for u in ("https://2130706433/x", "https://0x7f000001/x",
                  "https://0177.0.0.1/x"):
            self.assertIsNone(validate_outbound_url(u), u)

    def test_blocks_internal_hosts(self):
        for u in ("https://foo.local/x", "https://svc.internal/x",
                  "https://metadata.google.internal/x"):
            self.assertIsNone(validate_outbound_url(u), u)

    def test_blocks_other_schemes(self):
        for u in ("ftp://example.com/x", "file:///etc/passwd", "javascript:alert(1)"):
            self.assertIsNone(validate_outbound_url(u), u)

    def test_blocks_empty_host(self):
        self.assertIsNone(validate_outbound_url("https:///x"))
        self.assertIsNone(validate_outbound_url("not a url"))


# ---------------------------------------------------------------------------
# client: biu_prepay_check / biu_verify_payment (mocked opener)
# ---------------------------------------------------------------------------

class TestClient(unittest.TestCase):
    def _headers(self, req):
        return {k.lower(): v for k, v in req.header_items()}

    def test_prepay_check_posts_target_url_to_prepay_check(self):
        opener = _FakeOpener(_FakeResponse(200, json.dumps({
            "ok": True, "schema": "biu-prepay-decision/v1",
            "decision": "allow", "grade": "A", "score": 100,
            "audit": {"ok": True, "schema": "biu-x402-audit/v1"},
            "discovery": None, "identity": None,
        }).encode()))
        out = biu_prepay_check("https://seller.example.com/gate", opener=opener)
        self.assertEqual(out["schema"], "biu-prepay-decision/v1")
        self.assertEqual(out["decision"], "allow")
        self.assertEqual(out["grade"], "A")
        self.assertIn("audit", out)
        req, _ = opener.calls[0]
        self.assertTrue(req.full_url.endswith("/v1/prepay/check"))
        self.assertNotIn("/v1/x402/audit", req.full_url)
        sent = json.loads(req.data.decode())
        self.assertEqual(sent["targetUrl"], "https://seller.example.com/gate")
        self.assertNotIn("endpointUrl", sent)
        self.assertEqual(sent["method"], "POST")
        self.assertEqual(req.get_method(), "POST")

    def test_prepay_check_sends_clean_user_agent_and_json_headers(self):
        opener = _FakeOpener(_FakeResponse(200, b'{"ok":true,"decision":"allow"}'))
        biu_prepay_check("https://seller.example.com/gate", opener=opener)
        headers = self._headers(opener.calls[0][0])
        self.assertTrue(headers["user-agent"].startswith("biu-x402-python/"))
        self.assertEqual(headers["user-agent"], DEFAULT_USER_AGENT)
        self.assertEqual(headers["accept"], "application/json")
        self.assertEqual(headers["content-type"], "application/json")
        self.assertNotIn("origin", headers)

    def test_user_agent_override(self):
        opener = _FakeOpener(_FakeResponse(200, b'{"ok":true}'))
        biu_prepay_check("https://seller.example.com/gate", opener=opener,
                         user_agent="my-agent/1.0")
        self.assertEqual(self._headers(opener.calls[0][0])["user-agent"],
                         "my-agent/1.0")

    def test_prepay_check_optional_fields(self):
        opener = _FakeOpener(_FakeResponse(200, b'{"ok":true,"decision":"allow"}'))
        biu_prepay_check("https://seller.example.com/gate", opener=opener,
                         method="GET", max_expected_usd=0.01,
                         agent_id="1242407", erc8004_chain="eip155:8453")
        sent = json.loads(opener.calls[0][0].data.decode())
        self.assertEqual(sent["method"], "GET")
        self.assertEqual(sent["maxExpectedUsd"], "0.01")
        self.assertIsInstance(sent["maxExpectedUsd"], str)
        self.assertEqual(sent["agentId"], "1242407")
        self.assertEqual(sent["erc8004Chain"], "eip155:8453")

    def test_prepay_check_unsafe_url_rejected(self):
        opener = _FakeOpener(_FakeResponse(200, b"{}"))
        with self.assertRaises(BiuClientError):
            biu_prepay_check("http://169.254.169.254/latest", opener=opener)
        self.assertEqual(opener.calls, [])

    def test_prepay_check_rejects_head_before_network(self):
        opener = _FakeOpener(_FakeResponse(200, b"{}"))
        with self.assertRaises(BiuMethodError):
            biu_prepay_check("https://seller.example.com/gate",
                             method="HEAD", opener=opener)
        with self.assertRaises(ValueError):
            biu_prepay_check("https://seller.example.com/gate",
                             method="HEAD", opener=opener)
        with self.assertRaises(BiuClientError):
            biu_prepay_check("https://seller.example.com/gate",
                             method="HEAD", opener=opener)
        self.assertEqual(opener.calls, [])

    def test_prepay_check_rejects_other_methods_before_network(self):
        opener = _FakeOpener(_FakeResponse(200, b"{}"))
        for bad in ("PUT", "DELETE", "PATCH", "", None, 123):
            with self.assertRaises(BiuMethodError, msg=repr(bad)):
                biu_prepay_check("https://seller.example.com/gate",
                                 method=bad, opener=opener)
        self.assertEqual(opener.calls, [])

    def test_prepay_check_non_200_fails_closed(self):
        opener = _FakeOpener(_FakeResponse(503, b'{"ok":false,"reason":"rpc"}'))
        with self.assertRaises(BiuClientError):
            biu_prepay_check("https://seller.example.com/gate", opener=opener)

    def test_prepay_check_malformed_json_fails_closed(self):
        opener = _FakeOpener(_FakeResponse(200, b"<html>not json"))
        with self.assertRaises(BiuClientError):
            biu_prepay_check("https://seller.example.com/gate", opener=opener)

    def test_prepay_check_network_error_fails_closed(self):
        import urllib.error
        opener = _FakeOpener(raise_exc=urllib.error.URLError("boom"))
        with self.assertRaises(BiuClientError):
            biu_prepay_check("https://seller.example.com/gate", opener=opener)

    # -- raw audit helper ---------------------------------------------------

    def test_audit_x402_posts_endpoint_url_to_legacy_audit(self):
        opener = _FakeOpener(_FakeResponse(200, json.dumps(
            {"ok": True, "schema": "biu-x402-audit/v1",
             "verdict": "good"}).encode()))
        out = biu_audit_x402("https://seller.example.com/gate", opener=opener)
        self.assertEqual(out["schema"], "biu-x402-audit/v1")
        self.assertEqual(out["verdict"], "good")
        req, _ = opener.calls[0]
        self.assertTrue(req.full_url.endswith("/v1/x402/audit"))
        sent = json.loads(req.data.decode())
        self.assertEqual(sent["endpointUrl"], "https://seller.example.com/gate")
        self.assertNotIn("targetUrl", sent)
        self.assertEqual(sent["method"], "POST")
        headers = self._headers(req)
        self.assertTrue(headers["user-agent"].startswith("biu-x402-python/"))
        self.assertNotIn("origin", headers)

    def test_audit_x402_rejects_head_before_network(self):
        opener = _FakeOpener(_FakeResponse(200, b"{}"))
        with self.assertRaises(BiuMethodError):
            biu_audit_x402("https://seller.example.com/gate",
                           method="HEAD", opener=opener)
        self.assertEqual(opener.calls, [])

    def test_audit_x402_unsafe_url_rejected(self):
        opener = _FakeOpener(_FakeResponse(200, b"{}"))
        with self.assertRaises(BiuClientError):
            biu_audit_x402("https://127.0.0.1/gate", opener=opener)
        self.assertEqual(opener.calls, [])

    # -- verify payment -----------------------------------------------------

    def test_verify_payment_x402_ok(self):
        body = {"ok": True, "verdict": "settled", "boundBy": "tx"}
        opener = _FakeOpener(_FakeResponse(200, json.dumps(body).encode()))
        out = biu_verify_payment(
            {"network": "eip155:8453", "payTo": PAY_TO, "amount": "1000",
             "transaction": "0x" + "aa" * 32},
            protocol="x402", opener=opener)
        self.assertEqual(out["verdict"], "settled")
        req = opener.calls[0][0]
        self.assertTrue(req.full_url.endswith("/v1/x402/verify"))
        headers = self._headers(req)
        self.assertTrue(headers["user-agent"].startswith("biu-x402-python/"))
        self.assertEqual(headers["accept"], "application/json")
        self.assertNotIn("origin", headers)

    def test_verify_payment_protocol_routing(self):
        for proto, path in [
            ("usdc", "/v1/usdc/verify"), ("solana", "/v1/solana/verify"),
            ("mpp", "/v1/mpp/verify"), ("erc8183", "/v1/erc8183/verify"),
            ("l402", "/v1/l402/verify"), ("auto", "/v1/verify"),
            ("mpp-charge", "/v1/verify"), ("mpp-session", "/v1/verify"),
            ("l402-proof", "/v1/verify"), ("l402-invoice", "/v1/verify"),
        ]:
            opener = _FakeOpener(_FakeResponse(200, b'{"ok":true,"verdict":"pending"}'))
            biu_verify_payment({}, protocol=proto, opener=opener)
            self.assertTrue(opener.calls[0][0].full_url.endswith(path), proto)

    def test_verify_payment_auto_includes_protocol_field(self):
        opener = _FakeOpener(_FakeResponse(200, b'{"ok":true,"verdict":"rejected"}'))
        biu_verify_payment({"preimage": "00" * 32, "paymentHash": "00" * 32},
                           protocol="auto", opener=opener)
        req = opener.calls[0][0]
        self.assertTrue(req.full_url.endswith("/v1/verify"))
        sent = json.loads(req.data.decode())
        self.assertEqual(sent["protocol"], "auto")
        self.assertEqual(sent["preimage"], "00" * 32)

    def test_verify_payment_auto_dispatches_non_x402_payloads(self):
        # Each non-x402 sample is routed to the unified /v1/verify router with
        # protocol=auto (server detects the protocol from these fields).
        samples = [
            {"preimage": "ab" * 32, "paymentHash": "ab" * 32},                 # L402
            {"signature": "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJ",     # Solana
             "network": SOLANA_NETWORK, "payTo": PAY_TO_SOLANA, "amount": "1000"},
            {"network": "eip155:4217", "currency": "USD",                  # Tempo MPP
             "recipient": PAY_TO, "amount": "1000"},
        ]
        for payload in samples:
            opener = _FakeOpener(_FakeResponse(200, b'{"ok":true,"verdict":"pending"}'))
            original = dict(payload)
            biu_verify_payment(payload, protocol="auto", opener=opener)
            req = opener.calls[0][0]
            self.assertTrue(req.full_url.endswith("/v1/verify"))
            sent = json.loads(req.data.decode())
            self.assertEqual(sent["protocol"], "auto")
            for k, v in original.items():
                self.assertEqual(sent[k], v)
            self.assertEqual(payload, original)  # caller payload not mutated

    def test_verify_payment_explicit_unified_protocol(self):
        opener = _FakeOpener(_FakeResponse(200, b'{"ok":true,"verdict":"rejected"}'))
        biu_verify_payment({"preimage": "00" * 32}, protocol="l402-proof",
                           opener=opener)
        req = opener.calls[0][0]
        self.assertTrue(req.full_url.endswith("/v1/verify"))
        sent = json.loads(req.data.decode())
        self.assertEqual(sent["protocol"], "l402-proof")

    def test_verify_payment_unknown_protocol(self):
        with self.assertRaises(BiuClientError):
            biu_verify_payment({}, protocol="bogus", opener=_FakeOpener())

    def test_verify_payment_non_200_fails_closed(self):
        opener = _FakeOpener(_FakeResponse(503, b'{"ok":false}'))
        with self.assertRaises(BiuClientError):
            biu_verify_payment({}, protocol="x402", opener=opener)

    def test_verify_payment_malformed_json(self):
        opener = _FakeOpener(_FakeResponse(200, b"not json"))
        with self.assertRaises(BiuClientError):
            biu_verify_payment({}, protocol="x402", opener=opener)


# ---------------------------------------------------------------------------
# MemoryReplayStore + X402SellerGuard
# ---------------------------------------------------------------------------

class TestReplayStore(unittest.TestCase):
    def test_claim_release_has(self):
        s = MemoryReplayStore()
        self.assertTrue(s.claim("k1")["claimed"])
        self.assertFalse(s.claim("k1")["claimed"])
        self.assertTrue(s.has("k1"))
        s.release("k1")
        self.assertFalse(s.has("k1"))
        self.assertTrue(s.claim("k1")["claimed"])

    def test_normalize_stored_replay_key(self):
        prefix = "tx:solana:DevNet:AbCd:"
        # Retired authorization-namespace keys cannot map to a chain event: they
        # must return None so operators pause writers and reconcile before resuming.
        self.assertIsNone(normalize_stored_replay_key("authorization:eip155:8453:abc:0x25"))
        for bad in ["custom", "tx::abc:1", "tx:base::1", "tx:base:abc:0x", "tx:base:abc:-1"]:
            self.assertIsNone(normalize_stored_replay_key(bad))
        self.assertEqual(normalize_stored_replay_key(prefix + "0X0025"), prefix + "37")
        store = MemoryReplayStore()
        self.assertTrue(store.claim(prefix + "0X0025", {"order": 1})["claimed"])
        self.assertEqual(store.claim(prefix + "37"), {"claimed": False, "existing": {"order": 1}})
        self.assertTrue(store.has(prefix + "0037"))
        self.assertEqual(len(store), 1)
        store.release(prefix + "0x25")
        self.assertFalse(store.has(prefix + "37"))

    def test_normalize_stored_replay_key_canonicalizes_aliases_hash_case_and_index(self):
        upper_tx = "0x" + "AA" * 32
        lower_tx = "0x" + "aa" * 32
        base = _canonical_network("base")
        self.assertEqual(normalize_stored_replay_key(f"tx:base:{upper_tx}:0x2d"),
                         f"tx:{base}:{lower_tx}:45")
        self.assertEqual(normalize_stored_replay_key(f"tx:base:0X{upper_tx[2:]}:1"),
                         f"tx:{base}:{lower_tx}:1")
        self.assertEqual(normalize_stored_replay_key(f"tx:  BASE :{upper_tx}:0X002D"),
                         f"tx:{base}:{lower_tx}:45")
        self.assertEqual(normalize_stored_replay_key(f"tx:{base}:{upper_tx}:45"),
                         f"tx:{base}:{lower_tx}:45")
        self.assertEqual(normalize_stored_replay_key(f"tx:BASE-SEPOLIA:{upper_tx}:5"),
                         f"tx:{_canonical_network('base-sepolia')}:{lower_tx}:5")
        self.assertEqual(normalize_stored_replay_key(f"tx:base-sepolia:{upper_tx}:0x5"),
                         f"tx:{_canonical_network('base-sepolia')}:{lower_tx}:5")
        # Zero hash is still a 32-byte hex hash for the case rule.
        zero_tx = "0x" + "0" * 64
        self.assertEqual(normalize_stored_replay_key(f"tx:base:{zero_tx}:1"),
                         f"tx:{base}:{zero_tx}:1")
        # Legacy authorization namespace keys return None for manual review.
        self.assertIsNone(normalize_stored_replay_key("authorization:eip155:8453:abc:0x25"))
        # Custom prefixes / non-canonical encodings return None: audit before migrating.
        for bad in (f"custom:{base}:{upper_tx}:1", f"tx:base:{upper_tx}",
                    f"tx:base:{upper_tx}:-1", f"tx:base:{upper_tx}:0x",
                    f"tx:base:{upper_tx}:1.5"):
            self.assertIsNone(normalize_stored_replay_key(bad), bad)
        # Solana aliases canonicalize but keep base58 case.
        sol_tx = "AbCdEf"
        self.assertEqual(
            normalize_stored_replay_key(f"tx:solana-mainnet:{sol_tx}:0x3"),
            build_replay_key(network="solana-mainnet", transaction=sol_tx, logIndex=3))
        # Unknown/custom networks keep their spelling and case.
        self.assertEqual(normalize_stored_replay_key(f"tx:solana:DevNet:{sol_tx}:1"),
                         f"tx:solana:DevNet:{sol_tx}:1")

    def test_ttl_expiry(self):
        s = MemoryReplayStore(ttl_seconds=1)
        self.assertTrue(s.claim("k")["claimed"])
        with mock.patch("biu_x402.middleware.time.time", return_value=1e12):
            self.assertFalse(s.has("k"))

    def test_bounded_eviction(self):
        s = MemoryReplayStore(max_entries=3)
        for i in range(5):
            s.claim(f"k{i}")
        self.assertLessEqual(len(s), 3)

    def test_concurrent_claim_only_one_wins(self):
        s = MemoryReplayStore()
        results = []
        barrier = threading.Barrier(16)

        def worker():
            barrier.wait()
            results.append(s.claim("same-key")["claimed"])

        threads = [threading.Thread(target=worker) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(1 for r in results if r), 1)
        self.assertEqual(len(results), 16)


class TestSellerGuard(unittest.TestCase):
    def _settled_verifier(self, **override):
        def verify(inp):
            base = {
                "verdict": "settled", "boundBy": "tx",
                "evidence": {"transaction": "0x" + "11" * 32, "from": PAY_TO,
                             "logIndex": 0, "amount": "1000"},
            }
            base.update(override)
            return base
        return verify

    @mock.patch("biu_x402.middleware.biu_verify_payment")
    def test_hosted_claim_requires_read_only_settlement_and_requested_binding(self, verify):
        tx = "0x" + "11" * 32
        for nonce in (None, "0x" + "ab" * 32):
            guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", authorizationNonce=nonce)
            valid = {
                "ok": True, "schema": "biu-x402-settlement/v1", "readOnly": True,
                "stored": False, "fundsMoved": False, "verdict": "settled",
                "network": "eip155:8453",
                "boundBy": "authorization" if nonce else "amount-only",
                "evidence": {"transaction": tx, "from": PAY_TO, "to": PAY_TO,
                             "amount": "1000", "logIndex": "0x2",
                             "token": CIRCLE_USDC_BY_NETWORK["eip155:8453"]},
            }
            invalid = [
                {"ok": False}, {"schema": "other"}, {"readOnly": False},
                {"stored": True}, {"fundsMoved": True}, {"boundBy": None},
                {"boundBy": "amount-only" if nonce else "authorization"},
                {"evidence": None}, {"evidence": {"logIndex": "0x2"}},
            ]
            if nonce:
                invalid.append({"evidence": {"transaction": tx}})
            for override in invalid:
                verify.return_value = {**valid, **override}
                result = guard({"transaction": tx})
                self.assertEqual(result["http_status"], 503)
                self.assertEqual(result["verdict"], "unavailable")
                self.assertEqual(len(guard.store), 0)
            verify.return_value = {**valid, "verdict": "pending", "evidence": None, "boundBy": None}
            self.assertEqual(guard({"transaction": tx})["verdict"], "pending")
            verify.return_value = valid
            self.assertEqual(guard({"transaction": tx})["http_status"], 200)
            self.assertEqual(guard({"transaction": tx})["http_status"], 409)

    def test_settled_then_replayed(self):
        g = X402SellerGuard("eip155:8453", PAY_TO, "1000",
                            verify=self._settled_verifier())
        r1 = g.guard({"transaction": "0x" + "11" * 32})
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["http_status"], 200)
        r2 = g.guard({"transaction": "0x" + "11" * 32})
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["verdict"], "replayed")
        self.assertEqual(r2["http_status"], 409)

    def test_non_settled_does_not_burn_key(self):
        verdicts = iter([
            {"verdict": "pending", "reason": "wait"},
            {"verdict": "settled", "boundBy": "tx",
             "evidence": {"transaction": "0x" + "22" * 32, "logIndex": 1}},
        ])

        def verify(inp):
            return next(verdicts)

        g = X402SellerGuard("eip155:8453", PAY_TO, "1000", verify=verify)
        r1 = g.guard({"transaction": "0x" + "22" * 32})
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["verdict"], "pending")
        self.assertEqual(r1["http_status"], 503)
        # The pending verdict must not have claimed the key.
        r2 = g.guard({"transaction": "0x" + "22" * 32})
        self.assertTrue(r2["ok"], r2)

    def test_rejected_gives_402(self):
        g = X402SellerGuard("eip155:8453", PAY_TO, "1000",
                            verify=lambda inp: {"verdict": "rejected"})
        r = g.guard({})
        self.assertEqual(r["http_status"], 402)
        self.assertEqual(r["verdict"], "rejected")

    def test_non_settled_verdicts_never_consume_cross_binding_slot(self):
        tx = "0x" + "22" * 32
        nonce = "0x" + "ab" * 32
        for verdict, status in (("pending", 503), ("unavailable", 503),
                                ("contradictory", 503), ("rejected", 402)):
            store = MemoryReplayStore()
            guard = X402SellerGuard(
                "eip155:8453", PAY_TO, "1000", authorizationNonce=nonce,
                replay_store=store,
                verify=lambda inp, _v=verdict: {"verdict": _v, "reason": "not settled"})
            result = guard({"transaction": tx})
            self.assertEqual(result["verdict"], verdict)
            self.assertEqual(result["http_status"], status)
            self.assertEqual(len(store), 0)
            # The event key is still free for a later settled proof in either mode.
            ok = X402SellerGuard(
                "eip155:8453", PAY_TO, "1000", authorizationNonce=nonce,
                replay_store=store,
                verify=lambda inp: self._settled_bound(
                    bound_by="authorization", tx=tx, log_index="0x1", nonce=nonce))
            self.assertEqual(ok({"transaction": tx})["http_status"], 200, verdict)

    def test_verifier_exception_gives_unavailable(self):
        def verify(inp):
            raise RuntimeError("rpc down")
        g = X402SellerGuard("eip155:8453", PAY_TO, "1000", verify=verify)
        r = g.guard({})
        self.assertEqual(r["verdict"], "unavailable")
        self.assertEqual(r["http_status"], 503)

    def test_authorization_replay_key(self):
        # An EIP-3009 authorization is a verification requirement, not a separate
        # replay namespace: the claim is the finalized transfer event.
        nonce = "0x" + "ab" * 32
        verifier = lambda inp: {
            "verdict": "settled", "boundBy": "authorization",
            "authorizationNonce": nonce,
            "evidence": {"from": PAY_TO, "transaction": "0x" + "33" * 32,
                         "logIndex": "0x2"},
        }
        g = X402SellerGuard("eip155:8453", PAY_TO, "1000", verify=verifier)
        r = g.guard({})
        self.assertTrue(r["ok"])
        self.assertEqual(r["boundBy"], "authorization")
        expected = build_replay_key(
            network="eip155:8453", transaction="0x" + "33" * 32, logIndex="0x2")
        self.assertEqual(r["key"], expected)
        self.assertTrue(expected.startswith("tx:"))

    def test_requires_terms(self):
        with self.assertRaises(ValueError):
            X402SellerGuard("", PAY_TO, "1000")

    def test_build_replay_key(self):
        self.assertEqual(
            build_replay_key(network="eip155:8453", boundBy="tx",
                             transaction="0xAA", logIndex=2),
            "tx:eip155:8453:0xaa:2")
        # boundBy / authorizationNonce / payer are accepted for compatibility but
        # never change the key: the binding is not a separate replay namespace.
        self.assertEqual(
            build_replay_key(network="eip155:8453", boundBy="authorization",
                             authorizationNonce="0xAB", payer="0xCC",
                             transaction="0xAA", logIndex=2),
            "tx:eip155:8453:0xaa:2")
        self.assertIsNone(build_replay_key(network="eip155:8453", boundBy="tx"))

    def test_canonical_log_index(self):
        def key(index):
            return build_replay_key(network="base", transaction="0xAA", logIndex=index)
        for index in [37, "37", "0037", "0x25", "0X00025"]:
            self.assertEqual(key(index), "tx:eip155:8453:0xaa:37")
        self.assertEqual(key("0x0"), key(0))
        self.assertNotEqual(key(37), key(38))
        self.assertEqual(key("0x1FFFFFFFFFFFFF"), "tx:eip155:8453:0xaa:9007199254740991")

    def test_invalid_log_index_never_claims(self):
        tx = "0x" + "aa" * 32
        for index in [None, "", " 1", "1\n", "-1", "+1", "0x", "0xg", "1.5", "1e2",
                      "0" * 81, "９", True, {}, [1], -1, 1.5, float("nan"), float("inf"),
                      2**53, "9007199254740992", "0x20000000000000"]:
            self.assertIsNone(build_replay_key(network="base", transaction="0xAA", logIndex=index))
            verify = self._settled_verifier(evidence={"transaction": tx, "logIndex": index})
            guard = X402SellerGuard("base", PAY_TO, "1000", verify=verify)
            result = guard({})
            self.assertEqual(result["http_status"], 503)
            self.assertEqual(result["verdict"], "unavailable")
            self.assertEqual(len(guard.store), 0)

    def test_shared_store_mixed_log_index_race(self):
        store = MemoryReplayStore()
        tx = "0x" + "aa" * 32
        indices = [37, "0x25", "37", "0X0025"]
        barrier = threading.Barrier(len(indices))
        results = []

        def worker(i, index):
            verify = self._settled_verifier(evidence={"transaction": tx, "logIndex": index})
            guard = X402SellerGuard("base" if i % 2 else "eip155:8453", PAY_TO, "1000",
                                    replay_store=store, verify=verify)
            barrier.wait(timeout=5)
            results.append(guard({}))

        threads = [threading.Thread(target=worker, args=item) for item in enumerate(indices)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(r["http_status"] for r in results), [200, 409, 409, 409])
        self.assertEqual({r["key"] for r in results},
                         {f"tx:{_canonical_network('base')}:{tx}:37"})
        self.assertEqual(len(store), 1)

    def test_external_legacy_hex_key_blocks_decimal_without_a_second_write(self):
        store = mock.Mock()
        tx = "0x" + "aa" * 32
        hex_key = f"tx:{_canonical_network('base')}:{tx}:0x25"
        store.has.side_effect = lambda key: key == hex_key
        verify = self._settled_verifier(evidence={"transaction": tx, "logIndex": 37})
        guard = X402SellerGuard("base", PAY_TO, "1000", replay_store=store, verify=verify)
        self.assertEqual(guard({})["http_status"], 409)
        store.has.side_effect = RuntimeError("lookup failure")
        self.assertEqual(guard({})["http_status"], 503)
        store.claim.assert_not_called()

    def test_replay_key_canonicalizes_network_aliases(self):
        # base alias == canonical Base CAIP-2 id, in both key modes (Hark P3).
        tx_base = build_replay_key(network="base", boundBy="tx",
                                   transaction="0xAA", logIndex=2)
        tx_canon = build_replay_key(network="eip155:8453", boundBy="tx",
                                    transaction="0xAA", logIndex=2)
        self.assertEqual(tx_base, tx_canon)
        self.assertEqual(tx_base, "tx:eip155:8453:0xaa:2")
        auth_base = build_replay_key(network="base", boundBy="authorization",
                                     authorizationNonce="0xAB", payer="0xCC",
                                     transaction="0xAA", logIndex=2)
        auth_canon = build_replay_key(network="eip155:8453", boundBy="authorization",
                                      authorizationNonce="0xAB", payer="0xCC",
                                      transaction="0xAA", logIndex=2)
        self.assertEqual(auth_base, auth_canon)
        self.assertEqual(auth_base, "tx:eip155:8453:0xaa:2")

    def test_replay_key_solana_aliases_match_and_preserve_base58_case(self):
        sol_tx = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnb"
        sol_nonce = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789"
        nets = ("solana", "solana-mainnet", SOLANA_NETWORK)
        tx_keys = [
            build_replay_key(network=net, boundBy="tx", transaction=sol_tx, logIndex=3)
            for net in nets
        ]
        self.assertEqual(tx_keys[0], "tx:" + SOLANA_NETWORK + ":" + sol_tx + ":3")
        self.assertEqual(tx_keys[0], tx_keys[1])
        self.assertEqual(tx_keys[1], tx_keys[2])
        auth_keys = [
            build_replay_key(network=net, boundBy="authorization",
                             authorizationNonce=sol_nonce, payer=sol_tx,
                             transaction=sol_tx, logIndex=3)
            for net in nets
        ]
        self.assertEqual(auth_keys[0], "tx:" + SOLANA_NETWORK + ":" + sol_tx + ":3")
        self.assertEqual(auth_keys[0], auth_keys[1])
        self.assertEqual(auth_keys[1], auth_keys[2])

    def test_replay_key_unknown_network_keeps_string_and_case(self):
        devnet = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"
        sol_tx = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnb"
        key = build_replay_key(network=devnet, boundBy="tx",
                               transaction=sol_tx, logIndex=3)
        self.assertEqual(key, "tx:" + devnet + ":" + sol_tx + ":3")
        self.assertIn(sol_tx, key)

    def test_replay_key_empty_and_missing_network_is_none(self):
        tx = "0x" + "bb" * 32
        nonce = "0x" + "cc" * 32
        payer = "0x" + "aa" * 20
        for network in ("", None):
            self.assertIsNone(build_replay_key(network=network, boundBy="tx",
                                               transaction=tx, logIndex=1))
            self.assertIsNone(build_replay_key(network=network, boundBy="authorization",
                                               authorizationNonce=nonce, payer=payer))

    def test_replay_key_mixed_case_and_padded_aliases_stay_verbatim_like_js(self):
        tx = "0x" + "bb" * 32
        for net in ("Base", "BASE", "SOLANA", "Solana", " base ", "   "):
            key = build_replay_key(network=net, boundBy="tx", transaction=tx, logIndex=1)
            self.assertEqual(key, f"tx:{net}:{tx}:1")

    def test_replay_key_log_index_zero_is_valid(self):
        tx = "0x" + "bb" * 32
        canonical_base = _canonical_network("base")
        expected = "tx:" + canonical_base + ":" + tx.lower() + ":0"
        self.assertEqual(build_replay_key(network="base", boundBy="tx",
                                          transaction=tx, logIndex=0), expected)
        self.assertEqual(build_replay_key(network="base", boundBy="tx",
                                          transaction=tx, logIndex="0"), expected)

    # -- cross-binding replay guard (shared store, one chain-event identity) ----

    def _settled_bound(self, *, bound_by, tx, log_index, nonce=None):
        result = {
            "verdict": "settled", "boundBy": bound_by,
            "evidence": {"transaction": tx, "from": PAY_TO, "to": PAY_TO,
                         "amount": "1000", "logIndex": log_index},
        }
        if bound_by == "authorization":
            result["authorizationNonce"] = nonce
        return result

    def test_cross_binding_replay_blocked_both_directions(self):
        for direction in ("auth_first", "amount_first"):
            store = MemoryReplayStore()
            tx = "0x" + "ee" * 32
            auth_guard = X402SellerGuard(
                "eip155:8453", PAY_TO, "1000", authorizationNonce="0x" + "ab" * 32,
                replay_store=store,
                verify=lambda inp, _tx=tx: self._settled_bound(
                    bound_by="authorization", tx=_tx, log_index="0x1",
                    nonce="0x" + "ab" * 32))
            amount_guard = X402SellerGuard(
                "eip155:8453", PAY_TO, "1000", replay_store=store,
                verify=lambda inp, _tx=tx: self._settled_bound(
                    bound_by="tx", tx=_tx, log_index="0x1"))
            if direction == "auth_first":
                first, second = auth_guard({"transaction": tx}), amount_guard({"transaction": tx})
            else:
                first, second = amount_guard({"transaction": tx}), auth_guard({"transaction": tx})
            self.assertEqual(first["http_status"], 200, direction)
            self.assertEqual(second["http_status"], 409, direction)
            self.assertEqual(second["verdict"], "replayed", direction)
            self.assertEqual(second["key"], f"tx:eip155:8453:{tx}:1", direction)
            self.assertEqual(len(store), 1, direction)

    def test_concurrent_cross_binding_contention_claims_exactly_once(self):
        store = MemoryReplayStore()
        tx = "0x" + "ff" * 32
        nonce = "0x" + "ab" * 32
        barrier = threading.Barrier(16)

        def worker(mode):
            if mode == "authorization":
                guard = X402SellerGuard(
                    "eip155:8453", PAY_TO, "1000", authorizationNonce=nonce,
                    replay_store=store,
                    verify=lambda inp: self._settled_bound(
                        bound_by="authorization", tx=tx, log_index="0x1", nonce=nonce))
            else:
                guard = X402SellerGuard(
                    "eip155:8453", PAY_TO, "1000", replay_store=store,
                    verify=lambda inp: self._settled_bound(
                        bound_by="tx", tx=tx, log_index="0x1"))
            barrier.wait(timeout=5)
            return guard({"transaction": tx})

        modes = ["authorization", "tx"] * 8
        threads = [threading.Thread(target=lambda m=m: results.append(worker(m)))
                   for m in modes]
        results = []
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        statuses = sorted(r["http_status"] for r in results)
        self.assertEqual(statuses, [200] + [409] * 15)
        self.assertEqual(len(store), 1)
        self.assertEqual({r["key"] for r in results}, {f"tx:eip155:8453:{tx}:1"})

    def test_malformed_log_index_on_authorization_result_fails_closed(self):
        for index in [None, "", "0x", "0xg", "-1", "1e2", 2**53, 1.5]:
            store = MemoryReplayStore()
            nonce = "0x" + "ab" * 32
            guard = X402SellerGuard(
                "eip155:8453", PAY_TO, "1000", authorizationNonce=nonce,
                replay_store=store,
                verify=lambda inp, _i=index: self._settled_bound(
                    bound_by="authorization", tx="0x" + "cc" * 32,
                    log_index=_i, nonce=nonce))
            result = guard({"transaction": "0x" + "cc" * 32})
            self.assertEqual(result["http_status"], 503, index)
            self.assertEqual(result["verdict"], "unavailable", index)
            self.assertEqual(len(store), 0, index)

    def test_replay_identity_comes_from_verified_evidence_not_caller_input(self):
        store = MemoryReplayStore()
        # The settled result carries no transaction; the proof's hash must not be
        # used to synthesize an event identity.
        verifier = lambda inp: {
            "verdict": "settled", "boundBy": "tx",
            "evidence": {"from": PAY_TO, "to": PAY_TO, "amount": "1000",
                         "logIndex": "0x2"},
        }
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000",
                                replay_store=store, verify=verifier)
        result = guard.guard({"transaction": "0x" + "11" * 32})
        self.assertEqual(result["http_status"], 503)
        self.assertEqual(result["verdict"], "unavailable")
        self.assertEqual(len(store), 0)

    def test_different_log_indices_in_same_transaction_are_independent(self):
        store = MemoryReplayStore()
        tx = "0x" + "44" * 32

        def make(log_index):
            return X402SellerGuard(
                "eip155:8453", PAY_TO, "1000", replay_store=store,
                verify=lambda inp, _i=log_index: self._settled_bound(
                    bound_by="tx", tx=tx, log_index=_i))

        first = make(45).guard({"transaction": tx})
        second = make(46).guard({"transaction": tx})
        self.assertEqual(first["http_status"], 200)
        self.assertEqual(second["http_status"], 200)
        self.assertNotEqual(first["key"], second["key"])
        self.assertEqual(first["key"], f"tx:eip155:8453:{tx}:45")
        self.assertEqual(second["key"], f"tx:eip155:8453:{tx}:46")
        self.assertEqual(len(store), 2)
        # Any encoding of either index still replays its own event.
        self.assertEqual(make("0x2d").guard({"transaction": tx})["http_status"], 409)
        self.assertEqual(make("0x2E").guard({"transaction": tx})["http_status"], 409)
        self.assertEqual(make("0045").guard({"transaction": tx})["http_status"], 409)
        self.assertEqual(make("46").guard({"transaction": tx})["http_status"], 409)

    def test_legacy_authorization_key_still_blocks_its_nonce_proof(self):
        store = MemoryReplayStore()
        tx = "0x" + "bb" * 32
        nonce = "0x" + "ab" * 32
        # A claim written by an older SDK under the retired authorization namespace.
        legacy_key = ":".join(("authorization", "eip155:8453", PAY_TO, nonce))
        store.claim(legacy_key, {"legacy": True})
        guard = X402SellerGuard(
            "eip155:8453", PAY_TO, "1000", authorizationNonce=nonce,
            replay_store=store,
            verify=lambda inp: self._settled_bound(
                bound_by="authorization", tx=tx, log_index="0x1", nonce=nonce))
        result = guard({"transaction": tx})
        self.assertEqual(result["http_status"], 409)
        self.assertEqual(result["verdict"], "replayed")
        # No second write happened on the event namespace.
        self.assertFalse(store.has(":".join(("tx", "eip155:8453", tx, "1"))))
        self.assertEqual(len(store), 1)

    def test_legacy_authorization_key_matches_alias_and_case_insensitive_payer(self):
        store = MemoryReplayStore()
        tx = "0x" + "bb" * 32
        upper_payer = "0x" + "AA" * 20
        upper_nonce = "0x" + "AB" * 32
        # An old claim stored under the "base" alias with upper-case payer/nonce
        # must still block a guard configured with the canonical id.
        legacy_key = ":".join((
            "authorization", "eip155:8453", upper_payer.lower(), upper_nonce.lower()))
        store.claim(legacy_key, {"legacy": True})
        guard = X402SellerGuard(
            "base", PAY_TO, "1000", authorizationNonce=upper_nonce,
            replay_store=store,
            verify=lambda inp: {
                "verdict": "settled", "boundBy": "authorization",
                "authorizationNonce": upper_nonce,
                "evidence": {"transaction": tx, "from": upper_payer,
                             "to": PAY_TO, "amount": "1000", "logIndex": "0x1"},
            })
        self.assertEqual(guard({"transaction": tx})["http_status"], 409)

    # -- authorization nonce precedence (review gap 1) ------------------------

    def test_conflicting_caller_nonce_rejected_before_verification(self):
        other = "0x" + "dd" * 32
        for configured in ("0x" + "cc" * 32, "0x" + "CC" * 32):
            calls = []
            guard = X402SellerGuard(
                "eip155:8453", PAY_TO, "1000", authorizationNonce=configured,
                verify=lambda inp: calls.append(inp) or self._settled_bound(
                    bound_by="authorization", tx="0x" + "11" * 32, log_index=1))
            result = guard({"transaction": "0x" + "11" * 32,
                            "authorizationNonce": other})
            self.assertEqual(result, {
                "ok": False, "http_status": 402, "verdict": "rejected",
                "evidence": None,
                "reason": "Authorization nonce conflicts with configured payment terms.",
            })
            self.assertEqual(calls, [])
            self.assertEqual(len(guard.store), 0)

    @mock.patch("biu_x402.middleware.biu_verify_payment")
    def test_conflicting_caller_nonce_never_calls_hosted_verifier(self, verify):
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000",
                                authorizationNonce="0x" + "cc" * 32)
        result = guard({"transaction": "0x" + "11" * 32,
                        "authorizationNonce": "0x" + "dd" * 32})
        self.assertEqual(result["ok"], False)
        self.assertEqual(result["http_status"], 402)
        self.assertEqual(result["verdict"], "rejected")
        self.assertIsNone(result["evidence"])
        self.assertEqual(result["reason"],
                         "Authorization nonce conflicts with configured payment terms.")
        verify.assert_not_called()
        self.assertEqual(len(guard.store), 0)

    def test_same_nonce_different_hex_case_is_accepted(self):
        nonce_lower = "0x" + "cc" * 32
        nonce_upper = "0x" + "CC" * 32
        seen = []
        guard = X402SellerGuard(
            "eip155:8453", PAY_TO, "1000", authorizationNonce=nonce_lower,
            verify=lambda inp: seen.append(inp) or self._settled_bound(
                bound_by="authorization", tx="0x" + "11" * 32, log_index=1,
                nonce=nonce_lower))
        first = guard({"transaction": "0x" + "11" * 32,
                       "authorizationNonce": nonce_upper})
        self.assertEqual(first["http_status"], 200)
        self.assertEqual(seen[-1]["expected"]["authorizationNonce"], nonce_lower)
        again = guard({"transaction": "0x" + "11" * 32})
        self.assertEqual(again["http_status"], 409)
        self.assertEqual(seen[-1]["expected"]["authorizationNonce"], nonce_lower)
        self.assertEqual(len(guard.store), 1)
        # With no configured nonce, the caller-supplied nonce is used.
        seen2 = []
        free = X402SellerGuard(
            "eip155:8453", PAY_TO, "1000",
            verify=lambda inp: seen2.append(inp) or self._settled_bound(
                bound_by="authorization", tx="0x" + "22" * 32, log_index=1,
                nonce=nonce_upper))
        r = free({"transaction": "0x" + "22" * 32,
                  "authorizationNonce": nonce_upper})
        self.assertEqual(r["http_status"], 200)
        self.assertEqual(seen2[-1]["expected"]["authorizationNonce"], nonce_upper)

    def test_malformed_nonce_rejected_before_verification(self):
        calls = []

        def verifier(inp):
            calls.append(inp)
            return self._settled_bound(bound_by="tx", tx="0x" + "11" * 32,
                                       log_index=1)

        reason = "Authorization nonce must be a 0x-prefixed 32-byte hex string."
        for bad in ("not-a-nonce", "0x1234", "0x" + "zz" * 32, ""):
            guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", verify=verifier)
            result = guard({"transaction": "0x" + "11" * 32,
                            "authorizationNonce": bad})
            self.assertEqual(result, {
                "ok": False, "http_status": 402, "verdict": "rejected",
                "evidence": None, "reason": reason,
            }, bad)
            self.assertEqual(len(guard.store), 0, bad)
        for bad in ("0x1234", "0x" + "zz" * 32, 123):
            guard = X402SellerGuard("eip155:8453", PAY_TO, "1000",
                                    authorizationNonce=bad, verify=verifier)
            result = guard({"transaction": "0x" + "11" * 32})
            self.assertEqual(result, {
                "ok": False, "http_status": 402, "verdict": "rejected",
                "evidence": None, "reason": reason,
            }, bad)
            self.assertEqual(len(guard.store), 0, bad)
        self.assertEqual(calls, [])

    # -- hosted response-to-request binding (review gap 2) --------------------

    @staticmethod
    def _hosted_reply(tx, **overrides):
        reply = {
            "ok": True, "schema": "biu-x402-settlement/v1", "readOnly": True,
            "stored": False, "fundsMoved": False, "verdict": "settled",
            "boundBy": "amount-only", "network": "eip155:8453",
            "transaction": tx,
            "evidence": {"transaction": tx, "from": PAY_TO, "to": PAY_TO,
                         "amount": "1000", "logIndex": "0x2",
                         "token": CIRCLE_USDC_BY_NETWORK["eip155:8453"]},
        }
        reply.update(overrides)
        return reply

    @mock.patch("biu_x402.middleware.biu_verify_payment")
    def test_hosted_refuses_incomplete_network_transaction_and_asset_without_claim(self, verify):
        tx = "0x" + "11" * 32
        valid = self._hosted_reply(tx)
        missing_network = dict(valid)
        del missing_network["network"]
        replies = [missing_network]
        replies += [{**valid, "network": network}
                    for network in (None, "", 8453, "eip155:999999")]
        replies += [{**valid, "transaction": value}
                    for value in (None, "", 123, False, [], {}, "0x" + "0" * 64)]
        missing_token = {**valid, "evidence": dict(valid["evidence"])}
        del missing_token["evidence"]["token"]
        replies.append(missing_token)
        replies += [{**valid, "evidence": {**valid["evidence"], "token": token}}
                    for token in (None, "", 123, "0x" + "44" * 20,
                                  CIRCLE_USDC_BY_NETWORK["eip155:84532"])]
        for reply in replies:
            with self.subTest(reply=reply):
                verify.return_value = reply
                store = mock.Mock()
                store.has.return_value = False
                store.claim.return_value = {"claimed": True}
                guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", replay_store=store)
                result = guard({"transaction": tx})
                self.assertEqual(result["http_status"], 503)
                self.assertEqual(result["verdict"], "unavailable")
                store.claim.assert_not_called()

    @mock.patch("biu_x402.middleware.biu_verify_payment")
    def test_hosted_base_assets_and_optional_top_level_fields(self, verify):
        tx = "0x" + "11" * 32
        for network in ("eip155:8453", "base", "eip155:84532", "base-sepolia", "eip155:137", "polygon", "polygon-pos", "eip155:42161", "arbitrum", "arbitrum-one", "eip155:10", "optimism", "op-mainnet", "eip155:1", "ethereum", "mainnet"):
            with self.subTest(network=network):
                reply = self._hosted_reply(tx, network=network, boundBy="authorization")
                reply["evidence"]["token"] = CIRCLE_USDC_BY_NETWORK[network].upper().replace("0X", "0x")
                del reply["transaction"]
                verify.return_value = reply
                guard = X402SellerGuard(network, PAY_TO, "1000", authorizationNonce="0x" + "ab" * 32)
                self.assertEqual(guard({"transaction": tx})["http_status"], 200)
                self.assertEqual(guard({"transaction": tx})["http_status"], 409)
        for network in ("solana", "eip155:999999"):
            verify.return_value = self._hosted_reply(tx, network=network)
            guard = X402SellerGuard(network, PAY_TO, "1000")
            self.assertEqual(guard({"transaction": tx})["http_status"], 503, network)
            self.assertEqual(len(guard.store), 0)

    @mock.patch("biu_x402.middleware.biu_verify_payment")
    def test_hosted_settled_requires_response_to_request_binding(self, verify):
        tx = "0x" + "11" * 32
        other_tx = "0x" + "dd" * 32
        other_pay_to = "0x" + "33" * 20
        zero_tx = "0x" + "0" * 64
        valid = self._hosted_reply(tx)
        ev = valid["evidence"]
        cases = [
            ("wrong evidence tx", {"evidence": {**ev, "transaction": other_tx}}),
            ("mismatched top-level tx", {"transaction": other_tx}),
            ("zero evidence tx", {"transaction": zero_tx,
                                  "evidence": {**ev, "transaction": zero_tx}}),
            ("malformed evidence tx", {"evidence": {**ev, "transaction": "0x1234"}}),
            ("malformed top-level tx", {"transaction": "not-a-tx"}),
            ("wrong network", {"network": "eip155:84532"}),
            ("wrong payTo", {"evidence": {**ev, "to": other_pay_to}}),
            ("missing payTo", {"evidence": {**ev, "to": None}}),
            ("wrong amount", {"evidence": {**ev, "amount": "999"}}),
            ("zero amount", {"evidence": {**ev, "amount": "0"}}),
            ("padded amount", {"evidence": {**ev, "amount": "01000"}}),
            ("decimal amount", {"evidence": {**ev, "amount": "1000.0"}}),
            ("wrong boundBy", {"boundBy": "authorization"}),
            ("unexpected top-level nonce", {"authorizationNonce": "0x" + "ab" * 32}),
        ]
        for label, override in cases:
            verify.return_value = {**valid, **override}
            guard = X402SellerGuard("eip155:8453", PAY_TO, "1000")
            result = guard({"transaction": tx})
            self.assertEqual(result["http_status"], 503, label)
            self.assertEqual(result["verdict"], "unavailable", label)
            self.assertEqual(len(guard.store), 0, label)
        # Sanity: the unmodified reply settles, and a network alias matches.
        for network in ("eip155:8453", "base"):
            verify.return_value = {**valid, "network": network}
            guard = X402SellerGuard("eip155:8453", PAY_TO, "1000")
            self.assertEqual(guard({"transaction": tx})["http_status"], 200, network)

    @mock.patch("biu_x402.middleware.biu_verify_payment")
    def test_hosted_settled_enforces_requested_payer(self, verify):
        tx = "0x" + "11" * 32
        payer = "0x" + "aa" * 20
        other_payer = "0x" + "44" * 20
        valid = self._hosted_reply(tx)
        valid["evidence"] = {**valid["evidence"], "from": payer}
        for evidence in ({**valid["evidence"], "from": other_payer},
                         {**valid["evidence"], "from": None}):
            verify.return_value = {**valid, "evidence": evidence}
            guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", payer=payer)
            result = guard({"transaction": tx})
            self.assertEqual(result["http_status"], 503)
            self.assertEqual(len(guard.store), 0)
        verify.return_value = valid
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", payer=payer)
        self.assertEqual(guard({"transaction": tx})["http_status"], 200)

    @mock.patch("biu_x402.middleware.biu_verify_payment")
    def test_hosted_authorization_mode_checks_nonce_when_present_and_from(self, verify):
        tx = "0x" + "11" * 32
        payer = "0x" + "aa" * 20
        nonce = "0x" + "cc" * 32
        base = self._hosted_reply(tx, boundBy="authorization")
        base["evidence"] = {**base["evidence"], "from": payer}
        # Hosted schema omits top-level authorizationNonce: absent is fine.
        verify.return_value = base
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", authorizationNonce=nonce)
        self.assertEqual(guard({"transaction": tx})["http_status"], 200)
        self.assertEqual(verify.call_args.args[0]["authorizationNonce"], nonce)
        self.assertEqual(guard({"transaction": tx})["http_status"], 409)
        # Present top-level nonce must match the requested one (case-insensitive).
        verify.return_value = {**base, "authorizationNonce": "0x" + "CC" * 32}
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", authorizationNonce=nonce)
        self.assertEqual(guard({"transaction": tx})["http_status"], 200)
        verify.return_value = {**base, "authorizationNonce": "0x" + "dd" * 32}
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", authorizationNonce=nonce)
        self.assertEqual(guard({"transaction": tx})["http_status"], 503)
        self.assertEqual(len(guard.store), 0)
        # Authorization mode still requires evidence.from.
        verify.return_value = {**base, "evidence": {**base["evidence"], "from": None}}
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", authorizationNonce=nonce)
        self.assertEqual(guard({"transaction": tx})["http_status"], 503)
        self.assertEqual(len(guard.store), 0)

    @mock.patch("biu_x402.middleware.biu_verify_payment")
    def test_hosted_tx_falls_back_to_decoded_payment_response(self, verify):
        tx = "0x" + "11" * 32
        other_tx = "0x" + "dd" * 32
        reply = self._hosted_reply(tx)
        proof = {"paymentResponse": b64({"transaction": tx})}
        verify.return_value = reply
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000")
        self.assertEqual(guard(proof)["http_status"], 200)
        self.assertNotIn("transaction", verify.call_args.args[0])
        verify.return_value = {**reply,
                               "evidence": {**reply["evidence"], "transaction": other_tx}}
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000")
        self.assertEqual(guard(proof)["http_status"], 503)
        self.assertEqual(len(guard.store), 0)


class TestDecodeProof(unittest.TestCase):
    def test_decode_payment_response_proof(self):
        raw = b64({"transaction": "0x" + "aa" * 32, "network": "eip155:8453",
                   "payer": PAY_TO})
        proof = decode_payment_response_proof(raw)
        self.assertEqual(proof["transaction"], "0x" + "aa" * 32)
        self.assertEqual(proof["payer"], PAY_TO)

    def test_decode_bad_proof(self):
        self.assertIsNone(decode_payment_response_proof("!!!not base64!!!"))
        self.assertIsNone(decode_payment_response_proof(None))


# ---------------------------------------------------------------------------
# ASGI middleware (no FastAPI/Starlette import)
# ---------------------------------------------------------------------------

class TestASGIMiddleware(unittest.IsolatedAsyncioTestCase):
    async def _run(self, middleware_builder, headers):
        """Build the middleware from a builder callable and drive one request."""
        sent = []
        called = {"app": False}

        async def app(scope, receive, send):
            called["app"] = True
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"ok"})

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http", "method": "POST", "path": "/paid",
            "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        }
        middleware = middleware_builder(app)
        await middleware(scope, receive, send)
        return sent, called, scope

    async def test_settled_passes_to_app(self):
        used = {}

        def verify(inp):
            used["inp"] = inp
            return {"verdict": "settled", "boundBy": "tx",
                    "evidence": {"transaction": "0x" + "44" * 32, "logIndex": 0}}

        make = lambda app: ASGIReplayGuardMiddleware(
            app, network="eip155:8453", payTo=PAY_TO, amount="1000", verifier=verify)
        headers = {"PAYMENT-RESPONSE": b64({"transaction": "0x" + "44" * 32})}
        sent, called, scope = await self._run(make, headers)
        self.assertTrue(called["app"])
        self.assertEqual(sent[0]["status"], 200)
        self.assertIn("x402Evidence", scope)

    async def test_replayed_returns_409_without_app(self):
        def verify(inp):
            return {"verdict": "settled", "boundBy": "tx",
                    "evidence": {"transaction": "0x" + "55" * 32, "logIndex": 0}}

        # A shared guard (and thus a shared replay store) across both requests.
        guard = X402SellerGuard("eip155:8453", PAY_TO, "1000", verify=verify)
        make = lambda app: ASGIReplayGuardMiddleware(
            app, network="eip155:8453", payTo=PAY_TO, amount="1000", guard=guard)
        headers = {"PAYMENT-RESPONSE": b64({"transaction": "0x" + "55" * 32})}
        sent, called, _ = await self._run(make, headers)  # first wins
        self.assertTrue(called["app"])
        sent2, called2, _ = await self._run(make, headers)  # second replayed
        self.assertFalse(called2["app"])
        self.assertEqual(sent2[0]["status"], 409)

    async def test_rejected_returns_402(self):
        make = lambda app: ASGIReplayGuardMiddleware(
            app, network="eip155:8453", payTo=PAY_TO, amount="1000",
            verifier=lambda inp: {"verdict": "rejected"})
        sent, called, _ = await self._run(make, {})
        self.assertFalse(called["app"])
        self.assertEqual(sent[0]["status"], 402)

    async def test_pending_returns_503(self):
        make = lambda app: ASGIReplayGuardMiddleware(
            app, network="eip155:8453", payTo=PAY_TO, amount="1000",
            verifier=lambda inp: {"verdict": "pending"})
        sent, called, _ = await self._run(make, {})
        self.assertFalse(called["app"])
        self.assertEqual(sent[0]["status"], 503)


# ---------------------------------------------------------------------------
# create_agent_tools
# ---------------------------------------------------------------------------

class TestAgentTools(unittest.TestCase):
    def test_two_super_tools(self):
        tools = create_agent_tools()
        names = [t["name"] for t in tools]
        self.assertEqual(names, ["biu_prepay_check", "biu_verify_payment"])
        for t in tools:
            self.assertIsInstance(t["description"], str)
            self.assertIn("parameters", t["schema"])
            self.assertTrue(callable(t["handler"]))

    def test_prepay_schema_requires_endpoint(self):
        tools = {t["name"]: t for t in create_agent_tools()}
        params = tools["biu_prepay_check"]["schema"]["parameters"]
        self.assertEqual(params["required"], ["endpoint_url"])
        self.assertIn("endpoint_url", params["properties"])
        self.assertIn("agent_id", params["properties"])
        self.assertIn("erc8004_chain", params["properties"])

    def test_prepay_schema_method_is_get_or_post_only(self):
        tools = {t["name"]: t for t in create_agent_tools()}
        params = tools["biu_prepay_check"]["schema"]["parameters"]
        self.assertEqual(params["properties"]["method"]["enum"], ["GET", "POST"])
        self.assertNotIn("HEAD", params["properties"]["method"]["enum"])

    def test_verify_schema_lists_unified_protocols(self):
        tools = {t["name"]: t for t in create_agent_tools()}
        params = tools["biu_verify_payment"]["schema"]["parameters"]
        enum = params["properties"]["protocol"]["enum"]
        for proto in ("auto", "x402", "usdc", "solana", "mpp", "erc8183", "l402",
                      "mpp-charge", "mpp-session", "l402-proof", "l402-invoice"):
            self.assertIn(proto, enum)

    def test_verify_handler_invokes_client(self):
        opener = _FakeOpener(_FakeResponse(200, b'{"ok":true,"verdict":"settled"}'))
        tools = {t["name"]: t for t in create_agent_tools(opener=opener)}
        out = tools["biu_verify_payment"]["handler"](
            protocol="x402", payload={"network": "eip155:8453", "payTo": PAY_TO,
                                      "amount": "1000"})
        self.assertEqual(out["verdict"], "settled")
        self.assertTrue(opener.calls[0][0].full_url.endswith("/v1/x402/verify"))

    def test_verify_handler_auto_routes_to_unified_verify(self):
        opener = _FakeOpener(_FakeResponse(200, b'{"ok":true,"verdict":"pending"}'))
        tools = {t["name"]: t for t in create_agent_tools(opener=opener)}
        tools["biu_verify_payment"]["handler"](
            protocol="auto", payload={"signature": "5VERv8NMvz"})
        req = opener.calls[0][0]
        self.assertTrue(req.full_url.endswith("/v1/verify"))
        self.assertEqual(json.loads(req.data.decode())["protocol"], "auto")

    def test_prepay_handler_invokes_client(self):
        opener = _FakeOpener(_FakeResponse(200, json.dumps({
            "ok": True, "schema": "biu-prepay-decision/v1",
            "decision": "allow", "grade": "A", "score": 100}).encode()))
        tools = {t["name"]: t for t in create_agent_tools(opener=opener)}
        out = tools["biu_prepay_check"]["handler"](
            endpoint_url="https://seller.example.com/gate")
        self.assertEqual(out["decision"], "allow")
        req = opener.calls[0][0]
        self.assertTrue(req.full_url.endswith("/v1/prepay/check"))
        self.assertTrue({k.lower(): v for k, v in req.header_items()}["user-agent"]
                        .startswith("biu-x402-python/"))

    def test_prepay_handler_rejects_head(self):
        opener = _FakeOpener(_FakeResponse(200, b"{}"))
        tools = {t["name"]: t for t in create_agent_tools(opener=opener)}
        with self.assertRaises(BiuMethodError):
            tools["biu_prepay_check"]["handler"](
                endpoint_url="https://seller.example.com/gate", method="HEAD")
        self.assertEqual(opener.calls, [])


# ---------------------------------------------------------------------------
# Share-safe redacted receipt helper (biu-redacted-evidence/v1)
# ---------------------------------------------------------------------------

import re  # noqa: E402

_TX = "0x6bfdb4197b545999a38e90e02370c69d85d351f2e6fb558a0cc9a4e3c7336eec"
_PAYER = "0x5c2ff2126359b7acdd73b49b744508d4672875af"
_PAYTO = "0x000000000000000000000000000000000000dEaD"
_BLOCKHASH = "0x908a847a45bc1a8e3ac3c39ab28f9d434fbda37c3a4a04fc4d9874047adf9c9b"
_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913"
_NONCE = "0x5407983eab22706a4724b8e9b1eae89225404a3fb2f39eb1b169aa2833502863"
_ELL = "\u2026"
# Public example keys/signatures (not secrets) standing in for Solana evidence.
_SOL_PUBKEY = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
_SOL_PAYEE = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
_SOL_SIG = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW"
_SOL_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
_FULL_HEX64 = re.compile(r"0x[0-9a-fA-F]{64}")
_FULL_HEX40 = re.compile(r"0x[0-9a-fA-F]{40}")
_ISO_SECONDS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")

_SETTLED = {
    "ok": True,
    "schema": "biu-x402-settlement/v1",
    "checkedAt": "2026-12-26T12:34:56.789Z",
    "fundsMoved": False,
    "stored": False,
    "readOnly": True,
    "network": "eip155:84532",
    "transaction": _TX,
    "facilitatorClaimedSuccess": True,
    "verdict": "settled",
    "reason": "Finalized Circle USDC transfer matches the expected payment.",
    "evidence": {
        "transaction": _TX,
        "blockNumber": "76304540",
        "blockHash": _BLOCKHASH,
        "blockTimestamp": "1798182776",  # 2026-12-25T04:32:56Z
        "token": _USDC,
        "from": _PAYER,
        "to": _PAYTO,
        "amount": "1000",
        "logIndex": "37",
        "finalizedHeight": "76305407",
        "providers": ["https://mainnet.base.org", "https://base-rpc.publicnode.com"],
    },
    "boundBy": "authorization",
    "facilitatorClaimContradicted": False,
}


class TestRedactEvidence(unittest.TestCase):
    def assertNoSecrets(self, text, label):
        self.assertIsNone(_FULL_HEX64.search(text), f"{label}: full 66-char hex hash leaked")
        self.assertIsNone(_FULL_HEX40.search(text), f"{label}: full 42-char address leaked")
        self.assertIsNone(_ISO_SECONDS.search(text), f"{label}: exact ISO seconds leaked")

    def test_network_drops_misplaced_identifiers(self):
        for network in (_PAYER, _TX, _SOL_PUBKEY, "solana:" + _SOL_PUBKEY, "base:" + _PAYER):
            self.assertEqual(redact_evidence({"network": network})["network"], "")
        for network in ("base-sepolia", "solana", _SOL_NETWORK, "eip155:8453", "eip155:10"):
            self.assertEqual(redact_evidence({"network": network})["network"], network)

    def test_strips_full_hashes_and_keeps_verdict_fields(self):
        before = json.dumps(_SETTLED, sort_keys=True)
        r = redact_evidence(_SETTLED)
        self.assertEqual(json.dumps(_SETTLED, sort_keys=True), before, "input mutated")
        self.assertEqual(r["schema"], REDACTED_SCHEMA)
        self.assertEqual(r["verdict"], "settled")
        self.assertEqual(r["reason"], _SETTLED["reason"])
        self.assertEqual(r["network"], "eip155:84532")
        self.assertEqual(r["boundBy"], "authorization")
        self.assertEqual(r["quorumProvidersCount"], 2)
        self.assertEqual(r["transactionFingerprint"], "0x6bfdb419" + _ELL + "336eec")
        self.assertEqual(r["payerFingerprint"], "0x5c2f" + _ELL + "75af")
        self.assertEqual(r["payeeFingerprint"], "0x0000" + _ELL + "dead")
        self.assertEqual(r["amount"], "1000")
        self.assertNotIn("blockNumber", r)
        self.assertNotIn("logIndex", r)
        self.assertEqual(r["blockDate"], "2026-12-25")
        self.assertIs(r["readOnly"], True)
        self.assertIs(r["fundsMoved"], False)
        self.assertEqual(r["privacyNotice"], REDACTED_PRIVACY_NOTICE)
        self.assertEqual(r["omitted"], list(REDACTED_OMITTED_FIELDS))

    def test_json_and_text_outputs_contain_zero_full_hashes_addresses_or_iso_seconds(self):
        json_text = json.dumps(redact_evidence(_SETTLED))
        text = format_redacted_summary(_SETTLED)
        self.assertNoSecrets(json_text, "json")
        self.assertNoSecrets(text, "text")
        forbidden = [_TX, _PAYER, _PAYTO, _BLOCKHASH, _USDC, _NONCE, "mainnet.base.org",
                     "publicnode", "2026-12-26T12:34:56", "2026-12-25T04:32:56",
                     "1798182776", "76305407", "76304540"]
        for secret in forbidden:
            self.assertNotIn(secret.lower(), json_text.lower())
            self.assertNotIn(secret.lower(), text.lower())
        self.assertTrue(text.startswith("BIU x402 — redacted settlement proof"))
        self.assertIn("verdict: settled", text)
        self.assertIn("transactionFingerprint: 0x6bfdb419" + _ELL + "336eec", text)
        self.assertIn("blockDate: 2026-12-25", text)
        self.assertIn("readOnly: true", text)
        self.assertIn("fundsMoved: false", text)
        self.assertIn("biu-redacted-evidence/v1", text)
        self.assertIn(REDACTED_PRIVACY_NOTICE, text)

    def test_redaction_is_idempotent(self):
        r = redact_evidence(_SETTLED)
        self.assertEqual(redact_evidence(json.loads(json.dumps(r))), r)

    def test_other_verdicts_preserved_not_turned_into_failure(self):
        for verdict in ("pending", "unavailable", "contradictory", "rejected"):
            r = redact_evidence({"verdict": verdict, "reason": "try again",
                                 "network": "eip155:8453", "transaction": _TX})
            self.assertEqual(r["verdict"], verdict)
            self.assertIsNone(r["boundBy"])
            self.assertEqual(r["quorumProvidersCount"], 0)
            self.assertEqual(r["transactionFingerprint"], "0x6bfdb419" + _ELL + "336eec")
            self.assertIs(r["readOnly"], True)
            self.assertIs(r["fundsMoved"], False)
            self.assertNoSecrets(json.dumps(r), verdict)

    def test_free_text_embeds_are_scrubbed(self):
        r = redact_evidence({
            "verdict": "rejected",
            "reason": f"Transferred 999 units to {_PAYTO} for tx {_TX} from {_PAYER} at 2026-12-26T00:01:02Z",
            "network": "eip155:84532",
        })
        text = json.dumps(r, ensure_ascii=False)
        self.assertNoSecrets(text, "free-text")
        self.assertIn("0x0000" + _ELL + "dead", text)
        self.assertIn("0x6bfdb419" + _ELL + "336eec", text)
        self.assertIn("0x5c2f" + _ELL + "75af", text)
        self.assertIn("2026-12-26", text)

    def test_solana_base58_truncated(self):
        r = redact_evidence({
            "verdict": "settled",
            "reason": "Solana SPL transfer matched",
            "network": _SOL_NETWORK,
            "transaction": _SOL_SIG,
            "evidence": {"from": _SOL_PUBKEY, "to": _SOL_PAYEE, "amount": "1000",
                         "slot": "281234567", "blockTimestamp": "2026-12-26T03:04:05Z"},
        })
        self.assertEqual(r["network"], _SOL_NETWORK)
        self.assertEqual(r["transactionFingerprint"], _SOL_SIG[:4] + _ELL + _SOL_SIG[-4:])
        self.assertEqual(r["payerFingerprint"], _SOL_PUBKEY[:4] + _ELL + _SOL_PUBKEY[-4:])
        self.assertEqual(r["payeeFingerprint"], _SOL_PAYEE[:4] + _ELL + _SOL_PAYEE[-4:])
        self.assertNotIn("blockNumber", r)
        self.assertEqual(r["blockDate"], "2026-12-26")
        out = json.dumps(r) + "\n" + format_redacted_summary({
            "verdict": "settled", "network": _SOL_NETWORK, "transaction": _SOL_SIG,
            "evidence": {"from": _SOL_PUBKEY},
        })
        for secret in (_SOL_PUBKEY, _SOL_PAYEE, _SOL_SIG):
            self.assertNotIn(secret, out)
        self.assertIsNone(_ISO_SECONDS.search(out))
        residual = re.sub(r"solana:[1-9A-HJ-NP-Za-km-z]{20,}", "", out)
        self.assertIsNone(re.search(r"[1-9A-HJ-NP-Za-km-z]{32,}", residual))

    def test_unknown_fields_dropped(self):
        payload = dict(_SETTLED)
        payload.update({"apiKey": "should-not-leak", "authorizationNonce": _NONCE,
                        "paymentResponse": "base64-" + _TX})
        payload["evidence"] = dict(_SETTLED["evidence"], rawLogs=[{"data": _TX}])
        r = redact_evidence(payload)
        text = json.dumps(r)
        for secret in (_TX, _NONCE, "should-not-leak", "rawLogs", "base64-", "apiKey"):
            self.assertNotIn(secret, text)
        for dropped in ("authorizationNonce", "paymentResponse", "rawLogs", "apiKey"):
            self.assertNotIn(dropped, r)

    def test_fingerprint_and_scrub_helpers(self):
        self.assertEqual(fingerprint(_TX), "0x6bfdb419" + _ELL + "336eec")
        self.assertEqual(fingerprint(_PAYER), "0x5c2f" + _ELL + "75af")
        self.assertEqual(fingerprint(_SOL_PUBKEY), _SOL_PUBKEY[:4] + _ELL + _SOL_PUBKEY[-4:])
        self.assertIsNone(fingerprint(None))
        self.assertIsNone(fingerprint(""))
        scrubbed = scrub_redacted_text(f"see {_TX} and {_PAYER} at 2026-12-26T00:00:00Z")
        self.assertNoSecrets(scrubbed, "scrub")
        self.assertIn("2026-12-26", scrubbed)

    def test_conformance_fixture_redacts_cleanly(self):
        here = os.path.dirname(os.path.abspath(__file__))
        fixture = os.path.join(os.path.dirname(os.path.dirname(here)),
                               "fixtures", "conformance-v0.1.0.json")
        if not os.path.exists(fixture):
            self.skipTest("fixture not present in this install layout")
        with open(fixture, "r", encoding="utf-8") as fh:
            sample = json.load(fh)
        tx = sample["fixtures"][0]["input"]["transaction"]
        expected = sample["fixtures"][0]["input"]["expected"]
        r = redact_evidence({
            "verdict": "settled", "network": expected["network"], "transaction": tx,
            "reason": "Finalized Circle USDC transfer matches the expected payment.",
            "boundBy": "authorization",
            "evidence": {"transaction": tx, "from": expected["payer"], "to": expected["payTo"],
                         "amount": expected["amount"], "blockNumber": "76304540", "logIndex": "37"},
        })
        text = format_redacted_summary(r)
        self.assertNoSecrets(json.dumps(r), "fixture-json")
        self.assertNoSecrets(text, "fixture-text")
        for s in (tx, expected["payer"], expected["payTo"], expected["authorizationNonce"]):
            self.assertNotIn(s.lower(), json.dumps(r).lower())
            self.assertNotIn(s.lower(), text.lower())
        self.assertEqual(r["transactionFingerprint"], tx[:10] + _ELL + tx[-6:])

    def test_rejects_non_mapping(self):
        for bad in (None, "x", 42, []):
            with self.assertRaises(TypeError):
                redact_evidence(bad)


# ---------------------------------------------------------------------------
# CLI (biu_x402.cli): all offline/mocked, zero live network calls
# ---------------------------------------------------------------------------
import io  # noqa: E402

from biu_x402 import cli  # noqa: E402


class TestCli(unittest.TestCase):
    AUDIT = {
        "ok": True, "schema": "biu-x402-audit/v1",
        "endpointUrl": "https://seller.example.com/paid", "method": "POST",
        "checkedAt": "2026-12-29T16:56:22.539Z", "reachable": True,
        "probe": {"httpStatus": 402}, "grade": "A", "score": 100,
        "verdict": "good", "summary": "solid x402 hygiene",
        "recommendations": ["Run a paid Pre-Pay Guard deep check."],
        "findings": [
            {"id": "http-402", "severity": "pass", "message": "Returned HTTP 402 cleanly.", "fix": "Nothing to fix."},
            {"id": "well-known-x402", "severity": "warn", "message": "Missing manifest.", "fix": "Publish the manifest."},
        ],
    }
    PREPAY = {
        "ok": True, "schema": "biu-prepay-decision/v1", "decision": "block",
        "grade": "F", "score": 14, "summary": "Do not pay yet.",
        "readOnly": True, "fundsMoved": False, "stored": False,
        "audit": {"verdict": "risky",
                  "findings": [{"id": "http-402", "severity": "fail", "message": "Expected 402."}],
                  "recommendations": ["Fix the failed checks."]},
    }
    VERIFY = {
        "ok": True, "schema": "biu-x402-settlement/v1", "readOnly": True,
        "fundsMoved": False, "stored": False, "network": "eip155:84532",
        "transaction": "0x" + "ab" * 32, "verdict": "settled",
        "reason": "Finalized Circle USDC transfer matches the expected payment.",
        "boundBy": "uncertain",
        "evidence": {"transaction": "0x" + "ab" * 32, "from": "0x" + "11" * 20,
                     "to": "0x" + "22" * 20, "amount": "1000", "blockTimestamp": "1798182776",
                     "providers": ["https://a", "https://b"]},
    }

    def _run(self, argv, *, call=None, stdin=""):
        """Invoke cli.main with BiuClient functions patched; returns (code, out, err)."""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "biu_audit_x402", call or self._fail), \
             mock.patch.object(cli, "biu_prepay_check", call or self._fail), \
             mock.patch.object(cli, "biu_verify_payment", call or self._fail), \
             mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
             mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def _fail(*a, **k):
        raise AssertionError("unexpected API call")

    def test_version_flag(self):
        with mock.patch.object(sys, "stdout", io.StringIO()) as out:
            with self.assertRaises(SystemExit) as cm:
                cli.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("0.1.6", out.getvalue())

    def test_no_command_prints_help(self):
        code, out, _ = self._run([])
        self.assertEqual(code, 0)
        self.assertIn("biu-x402", out)

    def test_audit_delegates_and_formats(self):
        calls = []

        def fake(url, **kw):
            calls.append((url, kw))
            return self.AUDIT

        code, out, _ = self._run(["audit", "https://seller.example.com/paid", "--method", "get"], call=fake)
        self.assertEqual(code, 0)
        self.assertEqual(calls[0][0], "https://seller.example.com/paid")
        self.assertEqual(calls[0][1]["method"], "GET")
        self.assertIn("good (grade A, 100/100)", out)
        self.assertIn("[warn] well-known-x402", out)
        self.assertIn("fix: Publish the manifest.", out)

    def test_audit_markdown_and_json(self):
        def fake(url, **kw):
            return self.AUDIT

        code, out, _ = self._run(["audit", "https://seller.example.com/paid", "--markdown"], call=fake)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("## BIU x402 audit report"))
        self.assertIn("| well-known-x402 | warn | Missing manifest. | Publish the manifest. |", out)
        code, out, _ = self._run(["audit", "https://seller.example.com/paid", "--json"], call=fake)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), self.AUDIT)

    def test_audit_rejects_bad_method_and_client_errors(self):
        code, _, err = self._run(["audit", "https://seller.example.com/paid", "--method", "HEAD"],
                                 call=lambda *a, **k: self.AUDIT)
        self.assertEqual(code, 2)
        self.assertIn("--method must be GET or POST", err)

        def boom(*a, **k):
            raise BiuClientError("HTTP 503")

        code, _, err = self._run(["audit", "https://seller.example.com/paid"], call=boom)
        self.assertEqual(code, 2)
        self.assertIn("HTTP 503", err)

    def test_prepay_delegates_and_formats(self):
        calls = []

        def fake(url, **kw):
            calls.append((url, kw))
            return self.PREPAY

        code, out, _ = self._run(["prepay", "https://seller.example.com/paid", "--agent-id", "1242407"], call=fake)
        self.assertEqual(code, 0)
        self.assertEqual(calls[0][0], "https://seller.example.com/paid")
        self.assertEqual(calls[0][1]["agent_id"], "1242407")
        self.assertIn("decision: block (grade F, 14/100)", out)
        self.assertIn("[fail] http-402: Expected 402.", out)
        self.assertIn("readOnly: true", out)

    def test_verify_default_redacts_output_and_uses_auto(self):
        calls = []

        def fake(payload, **kw):
            calls.append((payload, kw))
            return self.VERIFY

        code, out, _ = self._run(
            ["verify", "--tx", "0x" + "ab" * 32, "--pay-to", "0x" + "22" * 20, "--amount", "1000"], call=fake)
        self.assertEqual(code, 0)
        payload, kw = calls[0]
        self.assertEqual(kw["protocol"], "auto")
        self.assertEqual(payload["transaction"], "0x" + "ab" * 32)
        self.assertNotIn("privacyMode", payload)
        self.assertIn("verdict: settled", out)
        self.assertNotIn("0x" + "ab" * 32, out)
        self.assertNotIn("0x" + "22" * 20, out)

    def test_verify_redact_only_sends_privacy_mode_on_unified_router(self):
        calls = []

        def fake(payload, **kw):
            calls.append((payload, kw))
            return self.VERIFY

        argv = ["verify", "--tx", "0x" + "ab" * 32, "--pay-to", "0x" + "22" * 20,
                "--amount", "1000", "--redact"]
        code, out, _ = self._run(argv + ["--protocol", "auto"], call=fake)
        self.assertEqual(code, 0)
        self.assertEqual(calls[0][0].get("privacyMode"), "redacted")
        self.assertEqual(calls[0][1]["protocol"], "auto")
        self.assertNotIn("0x" + "ab" * 32, out)

        calls.clear()
        code, out, _ = self._run(argv + ["--protocol", "x402", "--json"], call=fake)
        self.assertEqual(code, 0)
        self.assertNotIn("privacyMode", calls[0][0])
        self.assertEqual(calls[0][1]["protocol"], "x402")
        self.assertNotIn("0x" + "ab" * 32, out)
        self.assertEqual(json.loads(out)["schema"], REDACTED_SCHEMA)

    def test_redact_offline_stdin_and_file(self):
        code, out, _ = self._run(["redact"], stdin=json.dumps(self.VERIFY))
        self.assertEqual(code, 0)  # zero API calls: patched callables raise if touched
        self.assertEqual(out.strip(), format_redacted_summary(self.VERIFY))

        code, out, _ = self._run(["redact", "--json"], stdin=json.dumps(self.VERIFY))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), redact_evidence(self.VERIFY))

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(self.VERIFY, fh)
            path = fh.name
        try:
            code, out, _ = self._run(["redact", "--file", path])
            self.assertEqual(code, 0)
            self.assertEqual(out.strip(), format_redacted_summary(self.VERIFY))
        finally:
            os.unlink(path)

    def test_redact_rejects_bad_input(self):
        for bad in ("not json", "[1,2]", "null", ""):
            code, _, err = self._run(["redact"], stdin=bad)
            self.assertEqual(code, 2, repr(bad))
            self.assertTrue(err.startswith("biu-x402:"))

    # -- v2 composite-scope audit contract ---------------------------------

    AUDIT_V2 = {
        "ok": True, "schema": "biu-x402-audit/v1",
        "endpointUrl": "https://seller.example.com/paid", "method": "POST",
        "checkedAt": "2026-12-30T08:00:00.000Z", "reachable": True,
        "probe": {"httpStatus": 402}, "grade": "A", "score": 100,
        "verdict": "good", "summary": "solid x402 hygiene",
        "scoreScope": "endpoint-composite",
        "paymentChallengeFindings": {"pass": 8, "warn": 0, "fail": 0, "notAssessed": 0},
        "optionalDiscoveryFindings": {"pass": 0, "warn": 0, "fail": 0, "notAssessed": 2},
        "recommendations": ["Run a paid Pre-Pay Guard deep check."],
        "findings": [
            {"id": "http-402", "scope": "payment-challenge", "severity": "pass",
             "message": "Returned HTTP 402 cleanly.", "fix": "Nothing to fix."},
            {"id": "well-known-x402", "scope": "payment-challenge", "severity": "pass",
             "message": "/.well-known/x402 found."},
            {"id": "agent-registration", "scope": "optional-discovery", "severity": "not-assessed",
             "message": "No ERC-8004 identity configured."},
            {"id": "discovery-manifest", "scope": "optional-discovery", "severity": "not-assessed",
             "message": "No discovery manifest found."},
        ],
    }
    AUDIT_V2_MIXED = {
        **AUDIT_V2, "grade": "B", "score": 82, "verdict": "warn",
        "paymentChallengeFindings": {"pass": 7, "warn": 1, "fail": 0, "notAssessed": 0},
        "optionalDiscoveryFindings": {"pass": 0, "warn": 1, "fail": 0, "notAssessed": 1},
        "findings": [
            {"id": "http-402", "scope": "payment-challenge", "severity": "pass",
             "message": "Returned HTTP 402 cleanly."},
            {"id": "well-known-x402", "scope": "payment-challenge", "severity": "warn",
             "message": "/.well-known/x402 missing.", "fix": "Publish the manifest."},
            {"id": "x402-version", "scope": "optional-discovery", "severity": "warn",
             "message": "x402Version header is non-standard."},
            {"id": "agent-registration", "scope": "optional-discovery", "severity": "not-assessed",
             "message": "No ERC-8004 identity configured."},
        ],
    }
    PREPAY_V2 = {
        "ok": True, "schema": "biu-prepay-decision/v1", "decision": "allow",
        "grade": "A", "score": 100, "summary": "Looks safe to pay.",
        "readOnly": True, "fundsMoved": False, "stored": False,
        "audit": {
            "verdict": "good",
            "scoreScope": "endpoint-composite",
            "paymentChallengeFindings": {"pass": 8, "warn": 0, "fail": 0, "notAssessed": 0},
            "optionalDiscoveryFindings": {"pass": 0, "warn": 0, "fail": 0, "notAssessed": 2},
            "findings": [
                {"id": "http-402", "scope": "payment-challenge", "severity": "pass",
                 "message": "Returned HTTP 402 cleanly."},
                {"id": "agent-registration", "scope": "optional-discovery",
                 "severity": "not-assessed", "message": "No ERC-8004 identity configured."},
                {"id": "discovery-manifest", "scope": "optional-discovery",
                 "severity": "not-assessed", "message": "No discovery manifest found."},
            ],
            "recommendations": ["Re-run after publishing a manifest."],
        },
    }
    PREPAY_V2_BLOCKED = {
        "ok": True, "schema": "biu-prepay-decision/v1", "decision": "block",
        "grade": "F", "score": 14, "summary": "Do not pay yet.",
        "readOnly": True, "fundsMoved": False, "stored": False,
        "audit": {
            "verdict": "risky",
            "scoreScope": "endpoint-composite",
            "paymentChallengeFindings": {"pass": 1, "warn": 0, "fail": 1, "notAssessed": 0},
            "optionalDiscoveryFindings": {"pass": 0, "warn": 0, "fail": 0, "notAssessed": 1},
            "findings": [
                {"id": "http-402", "scope": "payment-challenge", "severity": "fail",
                 "message": "Expected 402, got 200."},
                {"id": "agent-registration", "scope": "optional-discovery",
                 "severity": "not-assessed", "message": "No ERC-8004 identity configured."},
            ],
            "recommendations": ["Fix the failed checks."],
        },
    }

    def test_audit_text_v2_breakdown_and_not_assessed_separation(self):
        code, out, _ = self._run(["audit", "https://seller.example.com/paid"],
                                 call=lambda *a, **k: self.AUDIT_V2)
        self.assertEqual(code, 0)
        self.assertIn(
            "breakdown: Payment challenge: 8 pass, 0 warn, 0 fail | "
            "Optional discovery: 0 pass, 0 warn, 2 not-assessed (endpoint-composite score)", out)
        self.assertIn("[(payment-challenge) pass] http-402", out)
        self.assertIn(
            "not assessed (optional discovery — informational, 0 composite points, "
            "not payment-challenge failures):", out)
        self.assertIn("[optional-discovery] agent-registration: No ERC-8004 identity configured.", out)
        self.assertNotIn("[fail]", out)
        before = out.split("not assessed (optional discovery")[0]
        self.assertNotIn("agent-registration", before)

    def test_audit_text_v2_scope_tags_warnings(self):
        code, out, _ = self._run(["audit", "https://seller.example.com/paid"],
                                 call=lambda *a, **k: self.AUDIT_V2_MIXED)
        self.assertEqual(code, 0)
        self.assertIn(
            "breakdown: Payment challenge: 7 pass, 1 warn, 0 fail | "
            "Optional discovery: 0 pass, 1 warn, 1 not-assessed (endpoint-composite score)", out)
        self.assertIn("[(payment-challenge) warn] well-known-x402", out)
        self.assertIn("[(optional-discovery) warn] x402-version", out)
        self.assertIn("fix: Publish the manifest.", out)
        self.assertIn("not assessed (optional discovery", out)

    def test_audit_markdown_v2_scope_column_and_note(self):
        code, out, _ = self._run(["audit", "https://seller.example.com/paid", "--markdown"],
                                 call=lambda *a, **k: self.AUDIT_V2)
        self.assertEqual(code, 0)
        self.assertIn(
            "- **Scope:** Payment challenge: 8 pass, 0 warn, 0 fail | "
            "Optional discovery: 0 pass, 0 warn, 2 not-assessed (endpoint-composite score)", out)
        self.assertIn("| Check | Scope | Severity | Message | Suggested fix |", out)
        self.assertIn("| well-known-x402 | payment-challenge | pass | /.well-known/x402 found. |  |", out)
        self.assertIn(
            "| agent-registration | optional-discovery | not-assessed | "
            "No ERC-8004 identity configured. |  |", out)
        self.assertIn(
            "_`not-assessed` optional-discovery checks earn 0 composite points and "
            "are informational, not payment-challenge failures._", out)

    def test_audit_markdown_v2_note_omitted_when_all_assessed(self):
        no_unassessed = {
            **self.AUDIT_V2,
            "optionalDiscoveryFindings": {"pass": 1, "warn": 0, "fail": 0, "notAssessed": 0},
            "findings": [f for f in self.AUDIT_V2["findings"] if f["severity"] != "not-assessed"],
        }
        code, out, _ = self._run(["audit", "https://seller.example.com/paid", "--markdown"],
                                 call=lambda *a, **k: no_unassessed)
        self.assertEqual(code, 0)
        self.assertIn("| Check | Scope | Severity | Message | Suggested fix |", out)
        self.assertNotIn("optional-discovery checks earn 0 composite points", out)
        self.assertNotIn("| not-assessed |", out)

    def test_prepay_text_v2_keeps_not_assessed_out_of_reasons(self):
        code, out, _ = self._run(["prepay", "https://seller.example.com/paid"],
                                 call=lambda *a, **k: self.PREPAY_V2)
        self.assertEqual(code, 0)
        self.assertIn(
            "breakdown: Payment challenge: 8 pass, 0 warn, 0 fail | "
            "Optional discovery: 0 pass, 0 warn, 2 not-assessed (endpoint-composite score)", out)
        self.assertNotIn("\nreasons:", out)
        self.assertIn(
            "not assessed (optional discovery — informational, 0 composite points, "
            "not a reason to block):", out)
        self.assertIn("[optional-discovery] agent-registration", out)

    def test_prepay_text_v2_reasons_keep_fail_and_separate_not_assessed(self):
        code, out, _ = self._run(["prepay", "https://seller.example.com/paid"],
                                 call=lambda *a, **k: self.PREPAY_V2_BLOCKED)
        self.assertEqual(code, 0)
        self.assertIn(
            "breakdown: Payment challenge: 1 pass, 0 warn, 1 fail | "
            "Optional discovery: 0 pass, 0 warn, 1 not-assessed (endpoint-composite score)", out)
        self.assertIn("reasons:", out)
        self.assertIn("[(payment-challenge) fail] http-402: Expected 402, got 200.", out)
        reasons_block = out.split("reasons:")[1].split("not assessed")[0]
        self.assertNotIn("agent-registration", reasons_block)
        self.assertIn(
            "not assessed (optional discovery — informational, 0 composite points, "
            "not a reason to block):", out)

    def test_prepay_text_v2_scope_fields_at_top_level(self):
        audit = {k: v for k, v in self.PREPAY_V2["audit"].items()
                 if k not in ("scoreScope", "paymentChallengeFindings", "optionalDiscoveryFindings")}
        audit["findings"] = [{k: v for k, v in f.items() if k != "scope"}
                             for f in self.PREPAY_V2["audit"]["findings"]]
        top = {**self.PREPAY_V2, "audit": audit,
               "scoreScope": "endpoint-composite",
               "paymentChallengeFindings": {"pass": 8, "warn": 0, "fail": 0, "notAssessed": 0},
               "optionalDiscoveryFindings": {"pass": 0, "warn": 0, "fail": 0, "notAssessed": 2}}
        code, out, _ = self._run(["prepay", "https://seller.example.com/paid"],
                                 call=lambda *a, **k: top)
        self.assertEqual(code, 0)
        self.assertIn(
            "breakdown: Payment challenge: 8 pass, 0 warn, 0 fail | "
            "Optional discovery: 0 pass, 0 warn, 2 not-assessed (endpoint-composite score)", out)

    def test_legacy_audit_and_prepay_stay_byte_identical(self):
        code, out, _ = self._run(["audit", "https://seller.example.com/paid"],
                                 call=lambda *a, **k: self.AUDIT)
        self.assertEqual(code, 0)
        self.assertNotIn("breakdown:", out)
        self.assertNotIn("payment-challenge", out)
        self.assertNotIn("not assessed", out)
        self.assertIn("  [pass] http-402", out)
        self.assertIn("  [warn] well-known-x402", out)

        code, out, _ = self._run(["audit", "https://seller.example.com/paid", "--markdown"],
                                 call=lambda *a, **k: self.AUDIT)
        self.assertEqual(code, 0)
        self.assertIn("| Check | Severity | Message | Suggested fix |", out)
        self.assertNotIn("| Check | Scope |", out)
        self.assertNotIn("**Scope:**", out)

        code, out, _ = self._run(["prepay", "https://seller.example.com/paid"],
                                 call=lambda *a, **k: self.PREPAY)
        self.assertEqual(code, 0)
        self.assertNotIn("breakdown:", out)
        self.assertIn("  [fail] http-402: Expected 402.", out)

    def test_derives_scope_counts_from_findings_when_aggregates_absent(self):
        derived = {
            "ok": True, "schema": "biu-x402-audit/v1",
            "endpointUrl": "https://seller.example.com/paid", "method": "POST",
            "grade": "A", "score": 100, "verdict": "good", "summary": "solid",
            "scoreScope": "endpoint-composite",
            "findings": [
                {"id": "http-402", "scope": "payment-challenge", "severity": "pass", "message": "ok"},
                {"id": "agent-registration", "scope": "optional-discovery",
                 "severity": "not-assessed", "message": "n/a"},
                {"id": "discovery-manifest", "scope": "optional-discovery",
                 "severity": "not-assessed", "message": "n/a"},
            ],
        }
        code, out, _ = self._run(["audit", "https://seller.example.com/paid"],
                                 call=lambda *a, **k: derived)
        self.assertEqual(code, 0)
        self.assertIn(
            "Payment challenge: 1 pass, 0 warn, 0 fail | "
            "Optional discovery: 0 pass, 0 warn, 2 not-assessed (endpoint-composite score)", out)



if __name__ == "__main__":
    unittest.main()
