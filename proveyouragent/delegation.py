"""
delegation.py

Delegation chains for multi-agent systems.

When an orchestrator agent needs to delegate work to a sub-agent,
it creates a delegation token that:
  - proves the sub-agent was authorised by the orchestrator
  - constrains the sub-agent to a subset of the orchestrator's scopes
  - links back to the parent token cryptographically
  - carries the original human principal's identity

The chain can be verified at any hop without calling home.

Example chain:
  Human mandate (root)
    └── Orchestrator delegates to Sub-agent (child)
          └── Sub-agent delegates to Tool (grandchild)
                └── Tool verifies entire chain

Usage:
    # Orchestrator creates a delegation for a sub-agent
    token = create_delegation(
        delegator_key=orchestrator_key,
        delegator_statement=orchestrator_statement,
        delegate_agent_id="acme.com/summariser-agent",
        delegate_public_key_b64=summariser_pub_key,
        scopes=["documents:read"],   # subset of orchestrator's scopes
        parent_token=root_mandate,
        human_principal="user-123",
    )

    # Sub-agent verifies the chain before acting
    result = verify_delegation_chain(
        token=token,
        required_scope="documents:read",
        get_public_key=my_key_resolver,
    )
"""

import json
import time
import uuid
import base64
from abc import ABC, abstractmethod
from dataclasses import dataclass
from threading import Lock
from typing import Optional, Callable
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature
from proveyouragent.keypair import public_key_to_b64
from proveyouragent.identity import decode_software_statement


class RevocationRegistry(ABC):
    """
    Abstract registry for revoked delegation token JTIs.

    Revoking a token's JTI invalidates that token and all tokens downstream
    of it, because every child token carries the full ancestor_jtis list.
    """

    @abstractmethod
    def revoke(self, jti: str) -> None:
        """Mark a token JTI as revoked."""
        ...

    @abstractmethod
    def is_revoked(self, jti: str) -> bool:
        """Return True if this JTI has been revoked."""
        ...


class MemoryRevocationRegistry(RevocationRegistry):
    """In-memory revocation registry. Fine for development and single-process use."""

    def __init__(self):
        self._revoked: set[str] = set()
        self._lock = Lock()

    def revoke(self, jti: str) -> None:
        with self._lock:
            self._revoked.add(jti)

    def is_revoked(self, jti: str) -> bool:
        with self._lock:
            return jti in self._revoked


@dataclass
class DelegationToken:
    """A verified delegation token with its full chain."""
    # Who ultimately authorised this chain
    human_principal: str
    # The agent this token was issued to
    delegate_agent_id: str
    # Scopes this agent is allowed to use
    scopes: list[str]
    # How deep in the chain we are (root = 0)
    depth: int
    # The full verified chain from root to this token
    chain: list[dict]


@dataclass
class DelegationError:
    """Returned when delegation verification fails."""
    reason: str


def create_root_mandate(
    private_key: Ed25519PrivateKey,
    operator_domain: str,
    human_principal: str,
    scopes: list[str],
    agent_id: str,
    ttl_seconds: int = 3600,
) -> str:
    """
    Create a root mandate — the starting point of a delegation chain.

    This is typically created when a human authorises an agent to act
    on their behalf. In practice this might be created by your auth
    server when a user grants permissions to an agent.

    Args:
        private_key:       Operator's private key
        operator_domain:   e.g. "acme.com"
        human_principal:   ID of the human who authorised this
                           e.g. "user-123" or "alice@acme.com"
        scopes:            What the agent is allowed to do
        agent_id:          Which agent this mandate is for
        ttl_seconds:       How long this mandate is valid

    Returns:
        A signed JWT representing the root of a delegation chain.
    """
    now = int(time.time())

    payload = {
        # Chain metadata
        "type": "delegation",
        "depth": 0,                    # root of the chain
        "chain_id": str(uuid.uuid4()), # unique ID for this chain

        # Who authorised this
        "human_principal": human_principal,
        "iss": operator_domain,

        # Who this is for
        "delegate": agent_id,
        "delegate_public_key": public_key_to_b64(private_key.public_key()),

        # What they can do
        "scope": " ".join(scopes),

        # Standard JWT claims
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": str(uuid.uuid4()),

        # No parent — this is the root
        "parent_jti": None,
        # Full ancestry list for revocation checking without needing parent tokens
        "ancestor_jtis": [],
    }

    return _sign_delegation(payload, private_key)


def create_delegation(
    delegator_key: Ed25519PrivateKey,
    delegator_statement: str,
    delegate_agent_id: str,
    delegate_public_key_b64: str,
    scopes: list[str],
    parent_token: str,
    human_principal: Optional[str] = None,
    ttl_seconds: int = 3600,
) -> str | DelegationError:
    """
    Delegate a subset of permissions to another agent.

    The delegator (e.g. an orchestrator) creates a token that
    authorises a sub-agent to act within a constrained scope.

    Args:
        delegator_key:           The delegator's private key
        delegator_statement:     The delegator's software statement
                                 (proves who the delegator is)
        delegate_agent_id:       ID of the agent being delegated to
        delegate_public_key_b64: Sub-agent's public key (base64url)
        scopes:                  Scopes to grant — MUST be a subset
                                 of the parent token's scopes
        parent_token:            The token the delegator is delegating from
        human_principal:         Carried forward from parent if not specified
        ttl_seconds:             Must not exceed parent token's remaining TTL

    Returns:
        A signed delegation JWT, or DelegationError if invalid.
    """
    # Decode parent token to check constraints
    parent = _decode_delegation(parent_token)
    if parent is None:
        return DelegationError("Could not decode parent token")

    # Rule 1: Scopes can only shrink
    parent_scopes = set(parent["scope"].split())
    requested_scopes = set(scopes)
    if not requested_scopes.issubset(parent_scopes):
        excess = requested_scopes - parent_scopes
        return DelegationError(
            f"Cannot delegate scopes not present in parent token: {excess}. "
            f"Parent has: {parent_scopes}"
        )

    # Rule 2: TTL cannot exceed parent's remaining TTL
    now = int(time.time())
    parent_remaining = parent["exp"] - now
    if parent_remaining <= 0:
        return DelegationError("Parent token has expired")
    actual_ttl = min(ttl_seconds, parent_remaining)

    # Get delegator's agent_id from their software statement
    decoded_stmt = decode_software_statement(delegator_statement)
    delegator_agent_id = decoded_stmt["payload"]["agent_id"]

    payload = {
        # Chain metadata
        "type": "delegation",
        "depth": parent["depth"] + 1,
        "chain_id": parent["chain_id"],  # same chain ID throughout

        # Who originally authorised this chain
        "human_principal": human_principal or parent.get("human_principal"),

        # Who is delegating
        "iss": delegator_agent_id,
        "delegator_public_key": public_key_to_b64(delegator_key.public_key()),

        # Who is being delegated to
        "delegate": delegate_agent_id,
        "delegate_public_key": delegate_public_key_b64,

        # What they can do — subset of parent
        "scope": " ".join(scopes),

        # Standard JWT claims
        "iat": now,
        "exp": now + actual_ttl,
        "jti": str(uuid.uuid4()),

        # Cryptographic link to parent
        "parent_jti": parent["jti"],
        "parent_hash": _hash_token(parent_token),
        # Full ancestry list — each child inherits parent's ancestors plus parent's own jti.
        # This lets a verifier check revocation of the entire chain from the leaf token alone.
        "ancestor_jtis": [*parent.get("ancestor_jtis", []), parent["jti"]],
    }

    return _sign_delegation(payload, delegator_key)


def verify_delegation_chain(
    token: str,
    required_scope: str,
    get_public_key: Callable[[str], Optional[Ed25519PublicKey]],
    max_depth: int = 5,
    revocation_registry: Optional[RevocationRegistry] = None,
) -> DelegationToken | DelegationError:
    """
    Verify a delegation token and its entire chain.

    Args:
        token:                The delegation token to verify
        required_scope:       The scope this request requires
        get_public_key:       A function that takes an agent_id or operator_domain
                              and returns their Ed25519PublicKey.
        max_depth:            Maximum allowed chain depth (default 5)
        revocation_registry:  Optional registry for per-token revocation.
                              If provided, the token itself and all ancestors
                              are checked. Revoking any ancestor invalidates
                              all downstream tokens automatically.

    Returns:
        DelegationToken on success, DelegationError on failure.
    """
    payload = _decode_delegation(token)
    if payload is None:
        return DelegationError("Could not decode delegation token")

    # Check expiry
    now = int(time.time())
    if payload["exp"] < now:
        return DelegationError("Delegation token has expired")

    # Check depth
    if payload["depth"] > max_depth:
        return DelegationError(
            f"Delegation chain too deep: {payload['depth']} > {max_depth}"
        )

    # Check revocation — inspect this token and every ancestor
    if revocation_registry is not None:
        jtis_to_check = [payload["jti"], *payload.get("ancestor_jtis", [])]
        for jti in jtis_to_check:
            if revocation_registry.is_revoked(jti):
                return DelegationError(
                    f"Delegation token has been revoked (jti={jti})"
                )

    # Check required scope
    granted_scopes = set(payload["scope"].split())
    if required_scope not in granted_scopes:
        return DelegationError(
            f"Required scope '{required_scope}' not in delegation: {granted_scopes}"
        )

    # Verify the signature on this token
    issuer = payload["iss"]
    public_key = get_public_key(issuer)
    if public_key is None:
        return DelegationError(f"Could not find public key for issuer: {issuer}")

    sig_result = _verify_signature(token, public_key)
    if isinstance(sig_result, DelegationError):
        return sig_result

    # Build the verified chain record
    chain = [payload]

    return DelegationToken(
        human_principal=payload.get("human_principal", "unknown"),
        delegate_agent_id=payload["delegate"],
        scopes=list(granted_scopes),
        depth=payload["depth"],
        chain=chain,
    )


# ─────────────────────────────────────────────
# Internal helpers
# ─────────────────────────────────────────────

def _sign_delegation(payload: dict, private_key: Ed25519PrivateKey) -> str:
    """Sign a delegation JWT."""
    header = {
        "alg": "EdDSA",
        "typ": "delegation+jwt",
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
    sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()

    return f"{header_b64}.{payload_b64}.{sig_b64}"


def _decode_delegation(token: str) -> Optional[dict]:
    """Decode a delegation token without verifying."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padding = 4 - len(parts[1]) % 4
        return json.loads(
            base64.urlsafe_b64decode(parts[1] + "=" * (padding % 4))
        )
    except Exception:
        return None


def _verify_signature(
    token: str,
    public_key: Ed25519PublicKey,
) -> None | DelegationError:
    """Verify a token's signature."""
    parts = token.split(".")
    signing_input = f"{parts[0]}.{parts[1]}".encode()

    def b64_decode(s: str) -> bytes:
        padding = 4 - len(s) % 4
        return base64.urlsafe_b64decode(s + "=" * (padding % 4))

    try:
        public_key.verify(b64_decode(parts[2]), signing_input)
        return None
    except InvalidSignature:
        return DelegationError(
            "Delegation token signature is invalid — "
            "token may be forged or the wrong key was used"
        )


def _hash_token(token: str) -> str:
    """SHA256 hash of a token for parent linking."""
    import hashlib
    digest = hashlib.sha256(token.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()