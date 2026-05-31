"""
client.py

Run the server first:
    uvicorn examples.server:app --reload

Then run this in another terminal:
    python examples/client.py
"""

import httpx
import json
from pathlib import Path
from proveyouragent.keypair import generate_keypair, save_keypair, load_keypair
from proveyouragent.identity import create_software_statement
from proveyouragent.dpop import create_dpop_proof

BASE_URL = "http://localhost:8000"
KEY_PATH = ".agentid-server"


def make_agent_request(key, statement, method, path, **kwargs):
    uri = f"{BASE_URL}{path}"
    proof = create_dpop_proof(key, method, uri)
    headers = {
        "X-Agent-Statement": statement,
        "X-Agent-DPoP": proof,
    }
    with httpx.Client() as client:
        response = getattr(client, method.lower())(uri, headers=headers, **kwargs)
    return response


def run():
    print("=== agentid client demo ===\n")

    # Load the key the server saved to disk
    if not Path(f"{KEY_PATH}/private.key").exists():
        print(f"ERROR: Server key not found at {KEY_PATH}/")
        print("Make sure the server has started and saved its key.")
        return

    key = load_keypair(KEY_PATH)

    statement = create_software_statement(
        private_key=key,
        operator_domain="acme.com",
        agent_name="billing-agent",
        agent_version="1.0.0",
        scopes=["invoices:read", "payments:write"],
    )
    print("Agent statement created\n")

    print("1. GET /health (public endpoint)")
    r = httpx.get(f"{BASE_URL}/health")
    print(f"   Status: {r.status_code}")
    print(f"   Body:   {r.json()}\n")

    print("2. GET /invoices (requires invoices:read)")
    r = make_agent_request(key, statement, "GET", "/invoices")
    print(f"   Status: {r.status_code}")
    print(f"   Body:   {r.json()}\n")

    print("3. POST /payments (requires payments:write)")
    r = make_agent_request(key, statement, "POST", "/payments")
    print(f"   Status: {r.status_code}")
    print(f"   Body:   {r.json()}\n")

    print("4. GET /reports (requires reports:read — agent lacks this)")
    r = make_agent_request(key, statement, "GET", "/reports")
    print(f"   Status: {r.status_code}")
    print(f"   Body:   {r.json()}\n")

    print("5. GET /invoices with no agent headers (should be 401)")
    r = httpx.get(f"{BASE_URL}/invoices")
    print(f"   Status: {r.status_code}")
    print(f"   Body:   {r.json()}\n")


if __name__ == "__main__":
    run()
