"""Tests for python/examples/multichain_quickstart.py and network canonicalization.

Zero network calls, zero third-party deps. Run with:
    python3 -m unittest discover -s python/tests -v
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

# Make the package importable without installation.
_HERE = os.path.dirname(os.path.abspath(__file__))
_PY_DIR = os.path.dirname(_HERE)
_REPO_ROOT = os.path.dirname(_PY_DIR)
if _PY_DIR not in sys.path:
    sys.path.insert(0, _PY_DIR)

from biu_x402 import (  # noqa: E402
    CIRCLE_USDC_BY_NETWORK,
    MemoryReplayStore,
    X402SellerGuard,
    build_replay_key,
    get_proof_from_headers,
    inspect_x402_challenge,
    normalize_stored_replay_key,
)
from biu_x402.chains import SOLANA_MAINNET, _canonical_network  # noqa: E402

_EXAMPLE_PATH = os.path.join(_PY_DIR, "examples", "multichain_quickstart.py")

EVM_ALIASES = {
    "eip155:8453": ("base",),
    "eip155:84532": ("base-sepolia",),
    "eip155:137": ("polygon", "polygon-pos"),
    "eip155:42161": ("arbitrum", "arbitrum-one"),
    "eip155:10": ("optimism", "op-mainnet"),
    "eip155:1": ("ethereum", "mainnet"),
}


def _load_example():
    spec = importlib.util.spec_from_file_location("multichain_quickstart", _EXAMPLE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


example = _load_example()


class TestCanonicalChainId(unittest.TestCase):
    def test_all_six_evm_networks_and_aliases(self):
        self.assertEqual(set(example.EVM_NETWORKS), set(EVM_ALIASES))
        for canonical, aliases in EVM_ALIASES.items():
            with self.subTest(canonical=canonical):
                self.assertEqual(example.canonical_chain_id(canonical), canonical)
                self.assertEqual(_canonical_network(canonical), canonical)
            for alias in aliases:
                with self.subTest(alias=alias):
                    self.assertEqual(example.canonical_chain_id(alias), canonical)
                    self.assertEqual(_canonical_network(alias), canonical)

    def test_unknown_and_invalid_fail_closed(self):
        for value in ("eip155:999999", "unknown-chain", "", None, 123, {}):
            with self.subTest(value=value):
                self.assertIsNone(example.canonical_chain_id(value))

    def test_solana_aliases_resolve_to_canonical_id(self):
        self.assertTrue(SOLANA_MAINNET.startswith("solana:"))
        for value in (SOLANA_MAINNET, "solana", "solana-mainnet"):
            with self.subTest(value=value):
                self.assertEqual(example.canonical_chain_id(value), SOLANA_MAINNET)

    def test_replay_keys_and_migration_helpers_canonicalize_aliases(self):
        tx = "0x" + "b2" * 32
        for canonical, aliases in EVM_ALIASES.items():
            for alias in aliases:
                with self.subTest(alias=alias):
                    self.assertEqual(
                        build_replay_key(network=alias, transaction=tx, logIndex="0x2e"),
                        f"tx:{canonical}:{tx}:46",
                    )
                    self.assertEqual(
                        normalize_stored_replay_key(f"tx:{alias}:{tx}:0x2e"),
                        f"tx:{canonical}:{tx}:46",
                    )

    def test_make_challenge_uses_registry_asset(self):
        for canonical, aliases in EVM_ALIASES.items():
            challenge = example.make_challenge(aliases[0])
            accept = challenge["accepts"][0]
            with self.subTest(network=aliases[0]):
                self.assertEqual(accept["network"], aliases[0])
                self.assertEqual(accept["asset"], CIRCLE_USDC_BY_NETWORK[canonical])


class TestPrepayGuard(unittest.TestCase):
    ALLOWED = ["eip155:8453", "polygon-pos", "arbitrum-one"]

    def test_clean_challenges_pass_with_canonical_selection(self):
        for network, canonical in (
            ("eip155:8453", "eip155:8453"),
            ("polygon-pos", "eip155:137"),
            ("arbitrum-one", "eip155:42161"),
        ):
            with self.subTest(network=network):
                result = inspect_x402_challenge(
                    example.make_challenge(network),
                    max_amount_usd="0.001",
                    allowed_networks=self.ALLOWED,
                )
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["verdict"], "allow")
                self.assertEqual(result["selectedAccept"]["network"], canonical)
                self.assertEqual(result["selectedAccept"]["amount"], "1000")

    def test_default_policy_is_base_only(self):
        base = inspect_x402_challenge(example.make_challenge("eip155:8453"), max_amount_usd="0.01")
        self.assertTrue(base["ok"], base)
        polygon = inspect_x402_challenge(example.make_challenge("polygon-pos"), max_amount_usd="0.01")
        self.assertFalse(polygon["ok"])
        self.assertEqual(polygon["reason"], "UNSUPPORTED_NETWORK")

    def test_excessive_price_is_blocked(self):
        result = inspect_x402_challenge(
            example.make_challenge("eip155:137", amount="5000000"),
            max_amount_usd="0.001",
            allowed_networks=self.ALLOWED,
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["verdict"], "block")
        self.assertEqual(result["reason"], "MAX_AMOUNT_EXCEEDED")

    def test_non_circle_asset_is_blocked(self):
        bridged = inspect_x402_challenge(
            example.make_challenge("eip155:137", asset="0x" + "dd" * 20),
            max_amount_usd="0.01",
            allowed_networks=self.ALLOWED,
        )
        self.assertFalse(bridged["ok"])
        self.assertEqual(bridged["reason"], "UNSUPPORTED_ASSET")
        # A USDC contract from another chain is not Circle-native USDC here either.
        cross_chain = inspect_x402_challenge(
            example.make_challenge("eip155:42161", asset=CIRCLE_USDC_BY_NETWORK["eip155:8453"]),
            max_amount_usd="0.01",
            allowed_networks=self.ALLOWED,
        )
        self.assertEqual(cross_chain["reason"], "UNSUPPORTED_ASSET")

    def test_missing_spend_cap_is_blocked(self):
        result = inspect_x402_challenge(
            example.make_challenge("eip155:8453"), allowed_networks=self.ALLOWED)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "MISSING_SPEND_CAP")


class TestSellerGuard(unittest.TestCase):
    def _gate(self, network, store=None, verifier=None):
        return X402SellerGuard(
            network, example.PAY_TO, example.PRICE_ATOMIC,
            verify=verifier or example.offline_verifier,
            replay_store=store if store is not None else MemoryReplayStore(),
        )

    def test_multichain_shared_store_accepts_once_and_replays(self):
        store = MemoryReplayStore()
        proofs = {
            "eip155:8453": example.TX_BASE,
            "eip155:137": example.TX_POLYGON,
            "eip155:42161": example.TX_ARBITRUM,
        }
        for network, tx in proofs.items():
            gate = self._gate(network, store=store)
            first = gate({"transaction": tx})
            with self.subTest(network=network):
                self.assertTrue(first["ok"], first)
                self.assertEqual(first["http_status"], 200)
                self.assertEqual(first["verdict"], "settled")
                self.assertTrue(first["key"].startswith(f"tx:{network}:"))
                duplicate = gate({"transaction": tx})
                self.assertFalse(duplicate["ok"])
                self.assertEqual(duplicate["http_status"], 409)
                self.assertEqual(duplicate["verdict"], "replayed")
        self.assertEqual(len(store), 3)

    def test_cross_alias_replay_shares_one_replay_key(self):
        transfers = {
            ("eip155:8453", "base"): example.TX_BASE,
            ("eip155:84532", "base-sepolia"): "0x" + "d4" * 32,
            ("eip155:137", "polygon-pos"): example.TX_POLYGON,
            ("eip155:137", "polygon"): "0x" + "e5" * 32,
            ("eip155:42161", "arbitrum-one"): example.TX_ARBITRUM,
            ("eip155:10", "op-mainnet"): "0x" + "f6" * 32,
            ("eip155:1", "mainnet"): "0x" + "a7" * 32,
        }
        for (canonical, alias), tx in transfers.items():
            with self.subTest(canonical=canonical, alias=alias):
                def verifier(payload, _network=canonical, _tx=tx):
                    expected = payload.get("expected") or {}
                    self.assertEqual(example.canonical_chain_id(expected.get("network")), _network)
                    return {
                        "verdict": "settled", "boundBy": "tx",
                        "evidence": {"transaction": _tx, "from": example.PAYER,
                                     "to": expected.get("payTo"),
                                     "amount": expected.get("amount"), "logIndex": "0x25"},
                    }

                store = MemoryReplayStore()
                first = self._gate(canonical, store=store, verifier=verifier)({"transaction": tx})
                self.assertEqual(first["http_status"], 200, first)
                replayed = self._gate(alias, store=store, verifier=verifier)({"transaction": tx})
                self.assertFalse(replayed["ok"])
                self.assertEqual(replayed["http_status"], 409)
                self.assertEqual(replayed["verdict"], "replayed")
                self.assertEqual(replayed["key"], f"tx:{canonical}:{tx}:37")

    def test_offline_verifier_rejects_unknown_and_mismatched_proofs(self):
        store = MemoryReplayStore()
        arbitrum_gate = self._gate("eip155:42161", store=store)
        for proof in (
            {"transaction": "0x" + "99" * 32},
            {"transaction": example.TX_POLYGON},  # belongs to eip155:137
        ):
            with self.subTest(proof=proof):
                result = arbitrum_gate(proof)
                self.assertFalse(result["ok"])
                self.assertEqual(result["http_status"], 402)
                self.assertEqual(result["verdict"], "rejected")
        self.assertEqual(len(store), 0)

    def test_raising_verifier_fails_closed_and_claims_nothing(self):
        store = MemoryReplayStore()

        def broken_verifier(_payload):
            raise RuntimeError("verifier offline")

        result = self._gate("eip155:137", store=store, verifier=broken_verifier)(
            {"transaction": example.TX_POLYGON})
        self.assertFalse(result["ok"])
        self.assertEqual(result["http_status"], 503)
        self.assertEqual(result["verdict"], "unavailable")
        self.assertEqual(len(store), 0)

    def test_payment_response_header_decodes_for_seller_gate(self):
        raw = base64.b64encode(json.dumps(
            {"transaction": example.TX_POLYGON, "network": "polygon-pos"}).encode()).decode()
        proof = get_proof_from_headers({"PAYMENT-RESPONSE": raw})
        self.assertEqual(proof["transaction"], example.TX_POLYGON)
        self.assertEqual(proof["network"], "polygon-pos")
        self.assertEqual(example.canonical_chain_id(proof["network"]), "eip155:137")
        gate = self._gate("eip155:137")
        first = gate(proof)
        self.assertEqual(first["http_status"], 200, first)
        self.assertEqual(gate(proof)["verdict"], "replayed")


class TestExampleDemo(unittest.TestCase):
    def test_run_demo_passes_fully_offline(self):
        lines = []
        with mock.patch("urllib.request.urlopen",
                        side_effect=AssertionError("network call attempted")), \
                mock.patch("biu_x402.client._default_opener",
                           side_effect=AssertionError("opener requested")):
            ok = example.run_demo(write=lines.append)
        self.assertTrue(ok, "\n".join(lines))
        self.assertEqual(lines[-2], "Multi-chain quickstart: PASS")
        self.assertFalse(any("FAIL" in line for line in lines), lines)

    def test_demo_prints_each_network_and_replay_outcome(self):
        lines = []
        self.assertTrue(example.run_demo(write=lines.append))
        text = "\n".join(lines)
        for needle in (
            "polygon-pos -> eip155:137",
            "arbitrum-one -> eip155:42161",
            "op-mainnet -> eip155:10",
            "mainnet -> eip155:1",
            "MAX_AMOUNT_EXCEEDED",
            "UNSUPPORTED_ASSET",
            "polygon-pos alias replay -> HTTP 409 replayed",
        ):
            self.assertIn(needle, text)

    def test_example_script_exits_zero(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = _PY_DIR + os.pathsep + env.get("PYTHONPATH", "")
        completed = subprocess.run(
            [sys.executable, _EXAMPLE_PATH],
            cwd=_REPO_ROOT, env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)
        self.assertIn("Multi-chain quickstart: PASS", completed.stdout)


if __name__ == "__main__":
    unittest.main()