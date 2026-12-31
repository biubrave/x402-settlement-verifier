"""Offline checks for the free verifier's bounded 429 handling."""
import io
import json
import sys
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from biu_x402 import BiuClientError, biu_verify_payment


def limited(scope="client", seconds="60", code="RATE_LIMITED", status=429):
    headers = Message()
    headers["retry-after"] = seconds
    body = json.dumps({"ok": False, "code": code, "scope": scope}).encode()
    return urllib.error.HTTPError("https://api.usebiu.com/v1/usdc/verify",
                                  status, "Error", headers, io.BytesIO(body))


class Response:
    def __init__(self, status=200):
        self.status = status

    def read(self):
        return b'{"verdict":"settled"}'

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class TestRetry(unittest.TestCase):
    def test_default_or_over_budget(self):
        for scope in ("client", "edge"):
            for retry in (False, True):
                opener = Mock()
                opener.open.side_effect = limited(scope, "60" if retry else "0")
                with self.assertRaises(BiuClientError) as caught:
                    biu_verify_payment({}, protocol="usdc", opener=opener, retry_rate_limit=retry)
                self.assertEqual(opener.open.call_count, 1)
                err = caught.exception
                self.assertEqual((err.status, err.scope, err.retry_after), (429, scope, 60 if retry else 0))

    @patch("biu_x402.client.time.sleep")
    def test_retry_once_with_remaining_budget(self, sleep):
        for success in (True, False):
            payload = {"terms": {"amount": "1"}}
            opener = Mock()
            opener.open.side_effect = [limited(), Response() if success else limited("edge")]
            sleep.side_effect = lambda delay: payload["terms"].update(amount="2")
            with patch("biu_x402.client.time.monotonic", side_effect=[0, 1, 62]):
                if success:
                    result = biu_verify_payment(payload, opener=opener, timeout=75, retry_rate_limit=True)
                    self.assertEqual(result["verdict"], "settled")
                else:
                    with self.assertRaises(BiuClientError) as caught:
                        biu_verify_payment(payload, opener=opener, timeout=75, retry_rate_limit=True)
                    self.assertEqual(caught.exception.scope, "edge")
            self.assertEqual(opener.open.call_count, 2)
            first, last = opener.open.call_args_list
            self.assertEqual(last.kwargs["timeout"], 13)
            self.assertTrue(60 < sleep.call_args.args[0] <= 60.25)
            self.assertEqual(first.args[0].data, last.args[0].data)
            self.assertEqual(first.args[0].full_url, last.args[0].full_url)
            self.assertEqual(set(k.lower() for k, _ in last.args[0].header_items()),
                             {"content-type", "accept", "user-agent"})

    def test_invalid_or_different_http_response(self):
        for item in (Response(202), limited(seconds="-2"), limited(seconds="0.5"),
                     limited(scope="other", seconds="0"), limited(code="OTHER", seconds="0"),
                     *(limited(status=s, seconds="0") for s in (402, 403, 503))):
            opener = Mock()
            opener.open.side_effect = [item]
            with self.assertRaises(BiuClientError):
                biu_verify_payment({}, opener=opener, retry_rate_limit=True)
            self.assertEqual(opener.open.call_count, 1)

    def test_custom_host_never_retried(self):
        opener = Mock()
        opener.open.side_effect = limited(seconds="0")
        with self.assertRaises(BiuClientError):
            biu_verify_payment({}, opener=opener, retry_rate_limit=True, api_base="https://example.org")
        self.assertEqual(opener.open.call_count, 1)

    @patch("biu_x402.client.time.sleep")
    @patch("biu_x402.client.time.monotonic", side_effect=[0, 1, 76])
    def test_no_retry_if_budget_expires_while_waiting(self, clock, sleep):
        opener = Mock()
        opener.open.side_effect = limited()
        with self.assertRaises(BiuClientError):
            biu_verify_payment({}, opener=opener, timeout=75, retry_rate_limit=True)
        self.assertEqual(opener.open.call_count, 1)

    def test_truncated_http_bodies_fail_closed(self):
        from http.client import IncompleteRead
        for item in (limited(seconds="0"), Response()):
            item.read = Mock(side_effect=IncompleteRead(b"{}"))
            opener = Mock()
            opener.open.side_effect = [item]
            with self.assertRaises(BiuClientError) as caught:
                biu_verify_payment({}, opener=opener, retry_rate_limit=True)
            self.assertEqual(caught.exception.status, 429 if isinstance(item, urllib.error.HTTPError) else None)
            self.assertIsNone(caught.exception.scope)
            self.assertEqual(opener.open.call_count, 1)
