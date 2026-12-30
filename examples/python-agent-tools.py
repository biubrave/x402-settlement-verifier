"""Python agent integration — zero deps, fully offline.
Run: PYTHONPATH=python python3 examples/python-agent-tools.py
Shows inspect_x402_challenge, format_redacted_summary and create_agent_tools()
schemas for CrewAI / OpenAI Agents SDK / PydanticAI. The tool handlers hit the
network, so this demo prints their schemas and never invokes them.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from biu_x402 import (  # noqa: E402
    CIRCLE_USDC_BY_NETWORK, create_agent_tools, format_redacted_summary, inspect_x402_challenge,
)

NETWORK, PAY_TO = "eip155:8453", "0x" + "22" * 20
CHALLENGE = {
    "x402Version": 2,
    "accepts": [{"amount": "1000", "scheme": "exact", "network": NETWORK,
                 "asset": CIRCLE_USDC_BY_NETWORK[NETWORK], "payTo": PAY_TO, "maxTimeoutSeconds": 60}],
}
SETTLED_DEMO = {
    "ok": True, "schema": "biu-x402-settlement/v1", "readOnly": True, "fundsMoved": False,
    "stored": False, "network": NETWORK, "transaction": "0x" + "ab" * 32, "verdict": "settled",
    "reason": "Finalized Circle USDC transfer matches the expected payment.", "boundBy": "uncertain",
    "evidence": {"transaction": "0x" + "ab" * 32, "from": "0x" + "11" * 20, "to": PAY_TO,
                 "amount": "1000", "blockTimestamp": "1798182776", "providers": ["https://a", "https://b"]},
}


def run_demo(write=print):
    # 1) Buyer-side: inspect a 402 challenge before signing (spend cap mandatory).
    inspected = inspect_x402_challenge(CHALLENGE, max_amount_usd="0.01")
    write(f"challenge verdict: {inspected['verdict']} selected={inspected.get('selectedAccept', {}).get('amount')}")
    ok = inspected["verdict"] == "allow" and inspected["selectedAccept"]["network"] == NETWORK

    # 2) Share-safe receipt text: the full tx hash/address are redacted.
    summary = format_redacted_summary(SETTLED_DEMO)
    ok = ok and "verdict: settled" in summary and ("0x" + "ab" * 32) not in summary
    write(summary.split("\n")[2])  # verdict line

    # 3) Ready-made tool schemas for any Python agent framework.
    tools = create_agent_tools()
    for t in tools:
        write(f"tool: {t['name']} — required={t['schema']['parameters']['required']}")
    ok = ok and [t["name"] for t in tools] == ["biu_prepay_check", "biu_verify_payment"]
    write("Offline demo: no network, no wallet; schemas are JSON Schema for OpenAI/CrewAI/PydanticAI.")
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if run_demo() else 1)
