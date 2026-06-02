"""
dpop.py

DPoP (Demonstrating Proof of Possession) — RFC 9449.

The problem it solves: if an agent gets a bearer token and someone
steals it, they can impersonate the agent. DPoP binds the token to
the agent's private key. Every request must include a fresh proof
signed by that key. A stolen token without the private key is useless.

How it works:
- Agent generates a keypair (done in keypair.py)
- For every HTTP request, agent creates a DPoP proof JWT:
    - signed with its private key
    - contains the HTTP method + URI of this specific request
    - contains a timestamp and unique ID (prevents replay)
- The service verifies:
    - signature is valid
    - method + URI match the actual request
    - timestamp is fresh (within 60 seconds)
    - jti hasn't been seen before (prevents replay)
"""

import json
import time
import uuid
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from proveyouragent.keypair import public_key_to_b64


def create_dpop_proof(
    private_key: Ed25519PrivateKey,
    method: str,
    uri: str,
    access_token: str | None = None,
    nonce: str | None = None,
) -> str:
    """
    Create a DPoP proof JWT for a specific HTTP request.

    Call this immediately before making an HTTP request.
    Each proof is single-use and expires in 60 seconds.

    Args:
        private_key:    The agent's Ed25519 private key
        method:         HTTP method e.g. "GET", "POST"
        uri:            Full URI e.g. "https://api.acme.com/invoices"
        access_token:   If present, binds this proof to a specific token
        nonce:          Server-issued nonce for replay protection without
                        relying on clock synchronisation. Obtain from the
                        server's nonce endpoint or DPoP-Nonce response header.

    Returns:
        A DPoP proof JWT to include as the DPoP header in the request.
    """
    public_key = private_key.public_key()
    pub_b64 = public_key_to_b64(public_key)

    # Header includes the public key so the verifier can check the signature
    # without a separate key lookup
    header = {
        "alg": "EdDSA",
        "typ": "dpop+jwt",
        "jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": pub_b64,
        },
    }

    payload = {
        "jti": str(uuid.uuid4()),   # unique ID — prevents replay attacks
        "htm": method.upper(),       # HTTP method bound to this proof
        "htu": uri,                  # URI bound to this proof
        "iat": int(time.time()),     # issued at — verifier checks freshness
    }

    # If we have an access token, bind the proof to it
    # This means the proof is only valid for requests using this token
    if access_token:
        import hashlib
        token_hash = hashlib.sha256(access_token.encode()).digest()
        payload["ath"] = base64.urlsafe_b64encode(
            token_hash
        ).rstrip(b"=").decode()

    # Include server-issued nonce when provided.
    # The server will validate that it issued this nonce and that it hasn't
    # been used before, replacing timestamp-based freshness checks.
    if nonce:
        payload["nonce"] = nonce

    return _sign_dpop_jwt(header, payload, private_key)


def _sign_dpop_jwt(
    header: dict,
    payload: dict,
    private_key: Ed25519PrivateKey,
) -> str:
    """Sign a DPoP JWT with an Ed25519 private key."""

    def b64_encode(data: dict | bytes) -> str:
        if isinstance(data, dict):
            data = json.dumps(data, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    header_b64 = b64_encode(header)
    payload_b64 = b64_encode(payload)
    signing_input = f"{header_b64}.{payload_b64}".encode()

    signature = private_key.sign(signing_input)
    sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()

    return f"{header_b64}.{payload_b64}.{sig_b64}"


def extract_public_key_from_dpop(dpop_proof: str) -> Ed25519PublicKey:
    """
    Extract the public key embedded in a DPoP proof header.
    Used by the verifier to check the signature.
    """
    parts = dpop_proof.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid DPoP proof format")

    padding = 4 - len(parts[0]) % 4
    header = json.loads(
        base64.urlsafe_b64decode(parts[0] + "=" * (padding % 4))
    )

    jwk = header.get("jwk")
    if not jwk:
        raise ValueError("No JWK in DPoP header")

    pub_bytes_b64 = jwk["x"]
    padding = 4 - len(pub_bytes_b64) % 4
    pub_bytes = base64.urlsafe_b64decode(
        pub_bytes_b64 + "=" * (padding % 4)
    )

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    # Load Ed25519 public key from raw bytes
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)