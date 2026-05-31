"""
keypair.py

Every agent gets an Ed25519 keypair at creation time.
Private key stays on the agent. Never shared. Never transmitted.
Public key gets published so services can verify the agent's signatures.
"""

import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    PrivateFormat,
    NoEncryption,
)
import base64


def generate_keypair() -> Ed25519PrivateKey:
    """Generate a new Ed25519 keypair for an agent."""
    return Ed25519PrivateKey.generate()


def private_key_to_bytes(private_key: Ed25519PrivateKey) -> bytes:
    """Serialize private key to raw bytes for storage."""
    return private_key.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )


def public_key_to_bytes(public_key: Ed25519PublicKey) -> bytes:
    """Serialize public key to raw bytes for publishing."""
    return public_key.public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )


def public_key_to_b64(public_key: Ed25519PublicKey) -> str:
    """Base64url-encode the public key for use in JWTs and JSON."""
    return base64.urlsafe_b64encode(
        public_key_to_bytes(public_key)
    ).rstrip(b"=").decode()


def load_private_key(raw_bytes: bytes) -> Ed25519PrivateKey:
    """Load a private key from raw bytes."""
    return Ed25519PrivateKey.from_private_bytes(raw_bytes)


def save_keypair(private_key: Ed25519PrivateKey, path: str = ".agentid") -> None:
    """
    Save keypair to disk. In production you'd use a secrets manager.
    For now: a local file that never gets committed to git.
    """
    p = Path(path)
    p.mkdir(exist_ok=True)

    priv_bytes = private_key_to_bytes(private_key)
    pub_bytes = public_key_to_bytes(private_key.public_key())

    (p / "private.key").write_bytes(priv_bytes)
    (p / "public.key").write_bytes(pub_bytes)

    pub_b64 = base64.urlsafe_b64encode(pub_bytes).rstrip(b"=").decode()
    (p / "public.json").write_text(json.dumps({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": pub_b64,
    }, indent=2))

    print(f"Keypair saved to {path}/")
    print(f"Public key (share this): {pub_b64}")


def load_keypair(path: str = ".agentid") -> Ed25519PrivateKey:
    """Load a previously saved keypair from disk."""
    p = Path(path)
    priv_bytes = (p / "private.key").read_bytes()
    return Ed25519PrivateKey.from_private_bytes(priv_bytes)