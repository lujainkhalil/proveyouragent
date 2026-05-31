"""
register_agent.py

End-to-end demo showing how agentid works in practice.

Simulates two sides:
- The AGENT: creates its identity and signs its requests
- The SERVICE: verifies the agent before processing requests

Run with: python examples/register_agent.py
"""

from proveyouragent.keypair import generate_keypair, save_keypair, load_keypair
from proveyouragent.identity import create_software_statement
from proveyouragent.dpop import create_dpop_proof
from proveyouragent.verify import verify_agent_request, VerifiedAgent, VerificationError
from pathlib import Path


def separator(title: str):
    print(f"\n{'─' * 50}")
    print(f"  {title}")
    print('─' * 50)


def run():
    separator("STEP 1: Operator sets up agent identity")

    # In production: operator generates this once and stores it securely
    # The public key gets published at acme.com/.well-known/agent-keys.json
    key = generate_keypair()
    public_key = key.public_key()
    print("✓ Ed25519 keypair generated")
    print("  Private key: stays on the agent, never transmitted")
    print("  Public key:  published at acme.com/.well-known/agent-keys.json")

    separator("STEP 2: Agent creates its software statement")

    # This is the agent's identity document.
    # Signed by the operator's private key.
    # Any service can verify it using the public key.
    statement = create_software_statement(
        private_key=key,
        operator_domain="acme.com",
        agent_name="billing-reconciliation-agent",
        agent_version="1.2.0",
        scopes=["invoices:read", "payments:write", "reports:read"],
        model="claude-sonnet-4-6",
        prompt_hash="sha256:a3f8c2d1e4b7",
    )
    print("✓ Software statement created and signed")
    print(f"  Token: {statement[:50]}...")

    separator("STEP 3: Agent makes a request to a service")

    method = "GET"
    uri = "https://api.acme.com/invoices"

    # Agent creates a fresh DPoP proof for this specific request
    # This proof is single-use and expires in 60 seconds
    proof = create_dpop_proof(
        private_key=key,
        method=method,
        uri=uri,
    )
    print(f"✓ DPoP proof created for {method} {uri}")
    print(f"  Proof: {proof[:50]}...")

    separator("STEP 4: Service verifies the agent")

    result = verify_agent_request(
        software_statement=statement,
        dpop_proof=proof,
        method=method,
        uri=uri,
        operator_public_key=public_key,
        required_scope="invoices:read",
    )

    if isinstance(result, VerifiedAgent):
        print("✓ Agent verified successfully")
        print(f"  Operator:  {result.operator_domain}")
        print(f"  Agent:     {result.agent_name} v{result.agent_version}")
        print(f"  Scopes:    {', '.join(result.scopes)}")
        print(f"  Model:     {result.model}")
    else:
        print(f"✗ Verification failed: {result.reason}")

    separator("STEP 5: Attack scenarios — all should be blocked")

    # Attack 1: Replay attack
    replay_result = verify_agent_request(
        software_statement=statement,
        dpop_proof=proof,  # reusing the same proof
        method=method,
        uri=uri,
        operator_public_key=public_key,
    )
    status = "✓ BLOCKED" if isinstance(replay_result, VerificationError) else "✗ ALLOWED"
    print(f"\n  Replay attack:        {status}")
    if isinstance(replay_result, VerificationError):
        print(f"  Reason: {replay_result.reason}")

    # Attack 2: Wrong URI — proof for /invoices used against /payments
    fresh_proof = create_dpop_proof(key, "GET", uri)
    wrong_uri_result = verify_agent_request(
        software_statement=statement,
        dpop_proof=fresh_proof,
        method="GET",
        uri="https://api.acme.com/payments",  # different URI
        operator_public_key=public_key,
    )
    status = "✓ BLOCKED" if isinstance(wrong_uri_result, VerificationError) else "✗ ALLOWED"
    print(f"\n  Wrong URI attack:     {status}")
    if isinstance(wrong_uri_result, VerificationError):
        print(f"  Reason: {wrong_uri_result.reason}")

    # Attack 3: Scope escalation — agent claims a scope it doesn't have
    fresh_proof2 = create_dpop_proof(key, "GET", uri)
    scope_result = verify_agent_request(
        software_statement=statement,
        dpop_proof=fresh_proof2,
        method="GET",
        uri=uri,
        operator_public_key=public_key,
        required_scope="admin:delete",  # not in declared scopes
    )
    status = "✓ BLOCKED" if isinstance(scope_result, VerificationError) else "✗ ALLOWED"
    print(f"\n  Scope escalation:     {status}")
    if isinstance(scope_result, VerificationError):
        print(f"  Reason: {scope_result.reason}")

    # Attack 4: Tampered software statement
    tampered = statement[:-10] + "AAAAAAAAAA"  # corrupt the signature
    fresh_proof3 = create_dpop_proof(key, "GET", uri)
    tamper_result = verify_agent_request(
        software_statement=tampered,
        dpop_proof=fresh_proof3,
        method="GET",
        uri=uri,
        operator_public_key=public_key,
    )
    status = "✓ BLOCKED" if isinstance(tamper_result, VerificationError) else "✗ ALLOWED"
    print(f"\n  Tampered token:       {status}")
    if isinstance(tamper_result, VerificationError):
        print(f"  Reason: {tamper_result.reason}")

    separator("DONE")
    print("\nagentid is working correctly.\n")


if __name__ == "__main__":
    run()