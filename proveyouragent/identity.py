"""
identity.py

A software statement is a signed JWT that declares:
- who owns this agent (the operator)
- what this agent is (name, version, purpose)
- what it's allowed to do (scopes)
- where to find its public key

It's how an agent introduces itself to a service it's never met before.
The service can verify the signature without calling anyone — just by
fetching the operator's public key from the well-known URL.
"""

import json
import time
import uuid
import base64
from typing import Optional
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from proveyouragent.keypair import public_key_to_b64


def create_software_statement(
    private_key: Ed25519PrivateKey,
    operator_domain: str,
    agent_name: str,
    agent_version: str,
    scopes: list[str],
    prompt_hash: Optional[str] = None,
    model: Optional[str] = None,
    ttl_seconds: int = 3600,
) -> str:
    """
    Create a signed software statement JWT for this agent.

    This is the agent's identity document. Sign it with the operator's
    private key so any service can verify it using the public key
    published at operator_domain/.well-known/agent-keys.json

    Args:
        private_key:      The operator's Ed25519 private key
        operator_domain:  e.g. "acme.com" — who is accountable for this agent
        agent_name:       e.g. "billing-reconciliation-agent"
        agent_version:    e.g. "1.4.2"
        scopes:           e.g. ["invoices:read", "payments:write"]
        prompt_hash:      SHA256 of the system prompt (optional, for versioning)
        model:            e.g. "claude-sonnet-4-6" (optional)
        ttl_seconds:      How long this statement is valid (default 1 hour)

    Returns:
        A signed JWT string the agent can present to any service.
    """
    now = int(time.time())

    payload = {
        # Standard JWT claims
        "iss": operator_domain,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": str(uuid.uuid4()),  # unique ID for this token

        # Agent identity claims
        "agent_id": f"{operator_domain}/{agent_name}",
        "agent_name": agent_name,
        "software_version": agent_version,
        "scope": " ".join(scopes),

        # Where to find the operator's public key
        "jwks_uri": f"https://{operator_domain}/.well-known/agent-keys.json",

        # Optional: fingerprint of the agent's current configuration
        # If prompt_hash changes, a new statement should be issued
        **({"prompt_hash": prompt_hash} if prompt_hash else {}),
        **({"model": model} if model else {}),
    }

    return _sign_jwt(payload, private_key)


def _sign_jwt(payload: dict, private_key: Ed25519PrivateKey) -> str:
    """
    Sign a JWT with an Ed25519 private key.

    We implement this manually because most JWT libraries
    don't fully support Ed25519 yet.
    """
    header = {
        "alg": "EdDSA",
        "typ": "JWT",
        "crv": "Ed25519",
    }

    def b64_encode(data: dict | bytes) -> str:
        if isinstance(data, dict):
            data = json.dumps(data, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    header_b64 = b64_encode(header)
    payload_b64 = b64_encode(payload)
    signing_input = f"{header_b64}.{payload_b64}".encode()

    signature = private_key.sign(signing_input)
    signature_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()

    return f"{header_b64}.{payload_b64}.{signature_b64}"


def decode_software_statement(token: str) -> dict:
    """
    Decode a software statement JWT without verifying the signature.
    Use verify_software_statement() if you need to verify.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format")

    def b64_decode(s: str) -> dict:
        # Add padding back
        padding = 4 - len(s) % 4
        s += "=" * (padding % 4)
        return json.loads(base64.urlsafe_b64decode(s))

    return {
        "header": b64_decode(parts[0]),
        "payload": b64_decode(parts[1]),
    }