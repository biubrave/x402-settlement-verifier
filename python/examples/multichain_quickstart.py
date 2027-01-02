"""Multi-chain Circle-native USDC x402 quickstart — zero deps, fully offline.

Run: PYTHONPATH=python python3 python/examples/multichain_quickstart.py

Demonstrates, with no network calls, no wallet and no signing:
  1. canonical_chain_id() — CAIP-2 canonicalization across the six supported
     Circle-native EVM USDC networks (Base, Base Sepolia, Polygon PoS,
     Arbitrum One, OP Mainnet, Ethereum) and their x402 v1 short-name aliases
     (polygon-pos -> eip155:137, arbitrum-one -> eip155:42161,
     op-mainnet -> eip155:10, mainnet -> eip155:1, ...).
  2. inspect_x402_challenge() — the buyer-side pre-pay guard: clean challenges
     on Base / Polygon PoS / Arbitrum One pass, while an over-cap price or a
     non-Circle (e.g. bridged USDC.e) asset is flagged before any signing.
  3. X402SellerGuard — multi-chain seller verification with one shared replay
     store: a first settled proof is accepted (HTTP 200) and the same transfer
     replayed on the same chain or through an alias spelling of the chain is
     rejected with verdict "replayed" (HTTP 409).

The verifier used here is an offline stub standing in for the hosted
read-only verifier. Production sellers omit verify= so X402SellerGuard calls
biu_verify_payment() against https://api.usebiu.com/v1/x402/verify.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

from biu_x402 import (  # noqa: E402
    CIRCLE_USDC_BY_NETWORK,
    MemoryReplayStore,
    X402SellerGuard,
    build_replay_key,
    inspect_x402_challenge,
)
from biu_x402.chains import _canonical_network  # noqa: E402

PAY_TO = "0x" + "22" * 20
PAYER = "0x" + "11" * 20
PRICE_ATOMIC = "1000"  # $0.001 in 6-decimal USDC
TX_BASE = "0x" + "a1" * 32
TX_POLYGON = "0x" + "b2" * 32
TX_ARBITRUM = "0x" + "c3" * 32

# Canonical CAIP-2 id -> accepted x402 v1 short-name aliases (6 EVM networks).
EVM_NETWORKS = {
    "eip155:8453": ("base",),                       # Base
    "eip155:84532": ("base-sepolia",),              # Base Sepolia
    "eip155:137": ("polygon", "polygon-pos"),       # Polygon PoS
    "eip155:42161": ("arbitrum", "arbitrum-one"),   # Arbitrum One
    "eip155:10": ("optimism", "op-mainnet"),        # OP Mainnet
    "eip155:1": ("ethereum", "mainnet"),            # Ethereum
}

# Synthetic finalized transfers: tx hash -> (canonical network, log index).
SYNTHETIC_TRANSFERS = {
    TX_BASE: {"network": "eip155:8453", "logIndex": "0x2d"},
    TX_POLYGON: {"network": "eip155:137", "logIndex": "0x2e"},
    TX_ARBITRUM: {"network": "eip155:42161", "logIndex": "0x2f"},
}


def canonical_chain_id(network):
    """Resolve a network id or x402 v1 alias to its canonical CAIP-2 id.

    Thin wrapper over the SDK normalizer (``biu_x402.chains._canonical_network``,
    the Python counterpart of the JS ``canonicalNetwork()``). Returns None for
    an unknown or unsupported network so callers can fail closed.
    """
    return _canonical_network(network)


def make_challenge(network, amount=PRICE_ATOMIC, asset=None, pay_to=PAY_TO):
    """Build a minimal x402 v2 402 challenge for ``network`` (alias allowed).

    ``asset`` defaults to the official Circle-native USDC contract registered
    for the canonical network in ``CIRCLE_USDC_BY_NETWORK``.
    """
    canonical = canonical_chain_id(network)
    if asset is None and canonical is not None:
        asset = CIRCLE_USDC_BY_NETWORK[canonical]
    return {
        "x402Version": 2,
        "resource": {"url": "https://seller.example.com/paid",
                     "description": "Multi-chain Circle USDC demo resource"},
        "accepts": [{
            "scheme": "exact",
            "network": network,
            "asset": asset,
            "payTo": pay_to,
            "amount": amount,
            "maxTimeoutSeconds": 60,
        }],
    }


def offline_verifier(payload):
    """Offline stand-in for the hosted verifier (no RPC, no network).

    Returns a synthetic ``settled`` result only when the expected terms
    canonicalize to the network of a known synthetic transfer and the expected
    payTo/amount match; anything else is ``rejected``. Production: omit
    ``verify=`` so X402SellerGuard calls biu_verify_payment() instead.
    """
    payload = payload or {}
    expected = payload.get("expected") or {}
    tx = payload.get("transaction")
    record = SYNTHETIC_TRANSFERS.get(tx)
    expected_network = canonical_chain_id(expected.get("network"))
    if (record is None or expected_network is None
            or record["network"] != expected_network
            or str(expected.get("payTo") or "").lower() != PAY_TO.lower()
            or expected.get("amount") != PRICE_ATOMIC):
        return {"verdict": "rejected",
                "reason": "Synthetic proof does not match the expected terms (demo)."}
    return {
        "verdict": "settled",
        "boundBy": "tx",
        "reason": "Synthetic finalized Circle USDC transfer (demo only).",
        "evidence": {
            "transaction": tx,
            "from": PAYER,
            "to": expected.get("payTo"),
            "amount": expected.get("amount"),
            "token": CIRCLE_USDC_BY_NETWORK[expected_network],
            "logIndex": record["logIndex"],
        },
    }


def demo_canonical_aliases(write=print):
    """1) canonical_chain_id() + cross-alias normalization (6 EVM networks)."""
    write("1) canonical_chain_id() across 6 Circle-native EVM USDC networks")
    ok = True
    for canonical, aliases in EVM_NETWORKS.items():
        ok = ok and canonical_chain_id(canonical) == canonical
        resolved = []
        for alias in aliases:
            target = canonical_chain_id(alias)
            ok = ok and target == canonical
            resolved.append(f"{alias} -> {target}")
        write(f"   {canonical}: " + ", ".join(resolved))
    unknown = canonical_chain_id("eip155:999999")
    ok = ok and unknown is None
    replay_key = build_replay_key(network="polygon-pos", transaction=TX_POLYGON, logIndex="0x2e")
    ok = ok and replay_key == f"tx:eip155:137:{TX_POLYGON}:46"
    write(f"   unknown -> {unknown}; replay key for polygon-pos -> canonical eip155:137: "
          f"{'ok' if replay_key and replay_key.startswith('tx:eip155:137:') else 'FAIL'}")
    return ok


def demo_prepay_guard(write=print):
    """2) inspect_x402_challenge() offline pre-pay guard checks."""
    write("2) inspect_x402_challenge() pre-pay guard (offline)")
    ok = True
    allowed = ["eip155:8453", "polygon-pos", "arbitrum-one"]  # aliases canonicalize in policy
    for network in ("eip155:8453", "polygon-pos", "arbitrum-one"):
        result = inspect_x402_challenge(
            make_challenge(network), max_amount_usd="0.001", allowed_networks=allowed)
        canonical = canonical_chain_id(network)
        selected = (result.get("selectedAccept") or {}).get("network")
        passed = result["ok"] and result["verdict"] == "allow" and selected == canonical
        ok = ok and passed
        write(f"   allow {network:12s} -> verdict={result['verdict']} canonical={selected}")

    # Default policy is Base-only: an opt-in Polygon PoS challenge is refused.
    default_only = inspect_x402_challenge(make_challenge("polygon-pos"), max_amount_usd="0.01")
    ok = ok and default_only["verdict"] == "block" and default_only["reason"] == "UNSUPPORTED_NETWORK"
    write(f"   polygon-pos without opt-in -> verdict={default_only['verdict']} "
          f"reason={default_only['reason']}")

    # Excessive price (5 USDC against a 0.001 USD cap).
    over = inspect_x402_challenge(
        make_challenge("eip155:137", amount="5000000"),
        max_amount_usd="0.001", allowed_networks=allowed)
    ok = ok and over["verdict"] == "block" and over["reason"] == "MAX_AMOUNT_EXCEEDED"
    write(f"   over cap (5 USDC) -> verdict={over['verdict']} reason={over['reason']}")

    # Non-Circle asset (bridged USDC.e look-alike): must be flagged before signing.
    bridged = inspect_x402_challenge(
        make_challenge("eip155:137", asset="0x" + "dd" * 20),
        max_amount_usd="0.01", allowed_networks=allowed)
    ok = ok and bridged["verdict"] == "block" and bridged["reason"] == "UNSUPPORTED_ASSET"
    write(f"   non-Circle asset (bridged USDC.e) -> verdict={bridged['verdict']} "
          f"reason={bridged['reason']}")
    return ok


def demo_seller_guard(write=print):
    """3) X402SellerGuard multi-chain verification + shared replay protection."""
    write("3) X402SellerGuard multi-chain seller gate (one shared replay store)")
    store = MemoryReplayStore()  # ONE store shared by every chain guard
    gates = {
        network: X402SellerGuard(network, PAY_TO, PRICE_ATOMIC,
                                 verify=offline_verifier, replay_store=store)
        for network in ("eip155:8453", "eip155:137", "eip155:42161")
    }
    proofs = {"eip155:8453": TX_BASE, "eip155:137": TX_POLYGON, "eip155:42161": TX_ARBITRUM}
    ok = True

    for chain, tx in proofs.items():
        first = gates[chain]({"transaction": tx})
        ok = ok and first["http_status"] == 200 and first["verdict"] == "settled"
        ok = ok and first.get("key", "").startswith(f"tx:{chain}:")
        write(f"   {chain:12s} first claim  -> HTTP {first['http_status']} {first['verdict']}")

    for chain, tx in proofs.items():
        duplicate = gates[chain]({"transaction": tx})
        ok = ok and duplicate["http_status"] == 409 and duplicate["verdict"] == "replayed"
        write(f"   {chain:12s} duplicate    -> HTTP {duplicate['http_status']} {duplicate['verdict']}")

    # Cross-alias replay: same Polygon PoS transfer via an alias-spelled guard.
    polygon_alias = X402SellerGuard("polygon-pos", PAY_TO, PRICE_ATOMIC,
                                    verify=offline_verifier, replay_store=store)
    replayed = polygon_alias({"transaction": TX_POLYGON})
    expected_key = f"tx:eip155:137:{TX_POLYGON}:46"
    ok = ok and replayed["http_status"] == 409 and replayed["verdict"] == "replayed"
    ok = ok and replayed.get("key") == expected_key
    write(f"   polygon-pos alias replay -> HTTP {replayed['http_status']} {replayed['verdict']} "
          f"(same canonical key as eip155:137)")

    # A proof from another chain is refused and claims nothing.
    cross_chain = gates["eip155:42161"]({"transaction": TX_POLYGON})
    ok = ok and cross_chain["http_status"] == 402 and cross_chain["verdict"] == "rejected"
    write(f"   polygon tx on arbitrum guard -> HTTP {cross_chain['http_status']} {cross_chain['verdict']}")
    return ok


def run_demo(write=print):
    """Run every offline demo; returns True only when all checks pass."""
    results = [
        demo_canonical_aliases(write),
        demo_prepay_guard(write),
        demo_seller_guard(write),
    ]
    ok = all(results)
    write("Multi-chain quickstart: PASS" if ok else "Multi-chain quickstart: FAIL")
    write("Offline demo: no network, no wallet, no signing; synthetic proofs only.")
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if run_demo() else 1)