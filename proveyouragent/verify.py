"""
verify.py

Service-side verification. When an agent presents its identity,
this is what the service uses to decide whether to trust it.

Two things get verified:

1. Software statement — is this agent who it claims to be?
   Is the operator's signature valid? Is it expired? Are the
   requested scopes within what was declared?

2. DPoP proof — did this specific request come from the agent
   that holds the private key? Is it fresh? Has it been seen before?

Both must pass. A valid software statement with an invalid DPoP proof
means someone stole the token. A valid DPoP proof with an invalid
software statement means someone is trying to impersonate an agent.
"""

import json
import time
import base64
from dataclasses import dataclass
from typing import Optional
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from proveyouragent.dpop import extract_public_key_from_dpop
from proveyouragent.cache import ReplayCache, MemoryCache, NonceStore
from proveyouragent.http_sig import verify_request_signature


# Default cache — memory-based, fine for development
# In production, replace with RedisCache:
#   from proveyouragent.cache import RedisCache
#   _default_cache = RedisCache(url="redis://localhost:6379")
_default_cache = MemoryCache()


@dataclass
class VerifiedAgent:
    """
    Returned when verification succeeds.
    Contains everything the service needs to know about the agent.
    """
    operator_domain: str
    agent_name: str
    agent_version: str
    scopes: list[str]
    agent_id: str
    model: Optional[str] = None
    prompt_hash: Optional[str] = None


@dataclass
class VerificationError:
    """Returned when verification fails. Always includes a reason."""
    reason: str


def verify_agent_request(
    software_statement: str,
    dpop_proof: str,
    method: str,
    uri: str,
    operator_public_key: Ed25519PublicKey,
    required_scope: Optional[str] = None,
    max_age_seconds: int = 60,
    cache: Optional[ReplayCache] = None,
    body: Optional[bytes] = None,
    signature_input: Optional[str] = None,
    signature: Optional[str] = None,
    content_digest_header: Optional[str] = None,
    nonce_store: Optional[NonceStore] = None,
) -> VerifiedAgent | VerificationError:
    """
    Verify an incoming agent request.

    Call this on every request from an agent. Returns a VerifiedAgent
    if everything checks out, or a VerificationError with a reason.

    Args:
        software_statement:   The JWT from the agent's identity.py
        dpop_proof:           The JWT from the agent's dpop.py
        method:               HTTP method of this request e.g. "GET"
        uri:                  Full URI of this request
        operator_public_key:  The operator's public key (fetched from
                              their well-known URL or cached)
        required_scope:       If set, agent must have declared this scope
        max_age_seconds:      How fresh the DPoP proof must be (default 60s)
        cache:                Replay cache. Defaults to in-memory cache.
                              Pass a RedisCache in production.
        body:                 Raw request body bytes. If provided alongside
                              signature_input / signature / content_digest_header,
                              the RFC 9421 HTTP Message Signature is verified.
        signature_input:      Value of the Signature-Input header (RFC 9421)
        signature:            Value of the Signature header (RFC 9421)
        content_digest_header: Value of the Content-Digest header (RFC 9530)
        nonce_store:          If provided, the DPoP proof must contain a "nonce"
                              claim that was issued by this store and hasn't been
                              consumed yet. Replaces timestamp-based freshness
                              so replay protection works correctly with clock drift.

    Returns:
        VerifiedAgent on success, VerificationError on failure.
    """
    replay_cache = cache or _default_cache

    # Step 1: Verify the software statement signature
    stmt_result = _verify_software_statement(
        software_statement, operator_public_key
    )
    if isinstance(stmt_result, VerificationError):
        return stmt_result

    # Step 2: Check the software statement hasn't expired
    now = int(time.time())
    if stmt_result["exp"] < now:
        return VerificationError("Software statement has expired")

    # Step 3: Check required scope if specified
    if required_scope:
        declared_scopes = stmt_result.get("scope", "").split()
        if required_scope not in declared_scopes:
            return VerificationError(
                f"Agent does not have required scope: {required_scope}"
            )

    # Step 4: Verify the DPoP proof
    dpop_result = _verify_dpop_proof(
        dpop_proof, method, uri, max_age_seconds, replay_cache, nonce_store
    )
    if isinstance(dpop_result, VerificationError):
        return dpop_result

    # Step 5: Verify RFC 9421 body signature if the client supplied one.
    # All four values must be present to enable body verification.
    if body is not None and signature_input is not None and signature is not None and content_digest_header is not None:
        # Extract the agent's public key from the DPoP proof — the same key
        # must have signed the HTTP Message Signature.
        try:
            agent_pub_key = extract_public_key_from_dpop(dpop_proof)
        except Exception as e:
            return VerificationError(f"Could not extract agent key for body verification: {e}")

        body_sig_error = verify_request_signature(
            public_key=agent_pub_key,
            method=method,
            uri=uri,
            body=body,
            signature_input=signature_input,
            signature=signature,
            content_digest_header=content_digest_header,
            max_age_seconds=max_age_seconds,
        )
        if body_sig_error:
            return VerificationError(body_sig_error)

    # Step 6: All checks passed — return verified agent info
    scopes = stmt_result.get("scope", "").split()
    return VerifiedAgent(
        operator_domain=stmt_result["iss"],
        agent_name=stmt_result["agent_name"],
        agent_version=stmt_result["software_version"],
        scopes=scopes,
        agent_id=stmt_result["agent_id"],
        model=stmt_result.get("model"),
        prompt_hash=stmt_result.get("prompt_hash"),
    )


def _verify_software_statement(
    token: str,
    public_key: Ed25519PublicKey,
) -> dict | VerificationError:
    """Verify the software statement signature and return the payload."""
    parts = token.split(".")
    if len(parts) != 3:
        return VerificationError("Invalid software statement format")

    signing_input = f"{parts[0]}.{parts[1]}".encode()

    def b64_decode(s: str) -> bytes:
        padding = 4 - len(s) % 4
        return base64.urlsafe_b64decode(s + "=" * (padding % 4))

    try:
        signature = b64_decode(parts[2])
        public_key.verify(signature, signing_input)
    except InvalidSignature:
        return VerificationError(
            "Software statement signature is invalid — "
            "token may be forged or tampered with"
        )
    except Exception as e:
        return VerificationError(f"Signature verification failed: {e}")

    try:
        payload = json.loads(b64_decode(parts[1]))
    except Exception:
        return VerificationError("Could not decode software statement payload")

    return payload


def _verify_dpop_proof(
    dpop_proof: str,
    method: str,
    uri: str,
    max_age_seconds: int,
    cache: ReplayCache,
    nonce_store: Optional[NonceStore] = None,
) -> dict | VerificationError:
    """Verify a DPoP proof JWT."""
    parts = dpop_proof.split(".")
    if len(parts) != 3:
        return VerificationError("Invalid DPoP proof format")

    # Extract public key from the proof header
    try:
        public_key = extract_public_key_from_dpop(dpop_proof)
    except Exception as e:
        return VerificationError(
            f"Could not extract public key from DPoP proof: {e}"
        )

    # Verify the signature
    signing_input = f"{parts[0]}.{parts[1]}".encode()

    def b64_decode(s: str) -> bytes:
        padding = 4 - len(s) % 4
        return base64.urlsafe_b64decode(s + "=" * (padding % 4))

    try:
        signature = b64_decode(parts[2])
        public_key.verify(signature, signing_input)
    except InvalidSignature:
        return VerificationError(
            "DPoP proof signature is invalid — "
            "request may not have come from the claimed agent"
        )

    # Decode payload
    try:
        payload = json.loads(b64_decode(parts[1]))
    except Exception:
        return VerificationError("Could not decode DPoP proof payload")

    # Check method matches
    if payload.get("htm", "").upper() != method.upper():
        return VerificationError(
            f"DPoP proof is for {payload.get('htm')} "
            f"but request is {method}"
        )

    # Check URI matches
    if payload.get("htu") != uri:
        return VerificationError(
            f"DPoP proof is for {payload.get('htu')} "
            f"but request is to {uri}"
        )

    # Check freshness
    now = int(time.time())
    iat = payload.get("iat", 0)
    if now - iat >= max_age_seconds:
        return VerificationError(
            f"DPoP proof is too old ({now - iat}s, max {max_age_seconds}s)"
        )

    # Check replay — atomic check-and-mark
    jti = payload.get("jti")
    if not jti:
        return VerificationError("DPoP proof missing jti claim")

    is_replay = cache.check_and_mark(jti, ttl_seconds=max_age_seconds)
    if is_replay:
        return VerificationError(
            "DPoP proof has already been used — possible replay attack"
        )

    # Check server-issued nonce when a nonce store is provided.
    # The nonce claim replaces timestamp-based freshness: the server knows
    # the request is fresh because it issued the nonce itself, so clock
    # drift between nodes cannot create false positives or bypass the check.
    if nonce_store is not None:
        nonce = payload.get("nonce")
        if not nonce:
            return VerificationError(
                "DPoP proof missing nonce claim — "
                "obtain a nonce from the server before making this request"
            )
        if not nonce_store.consume_nonce(nonce):
            return VerificationError(
                "DPoP proof nonce is invalid, already used, or expired — "
                "request a fresh nonce from the server"
            )

    return payload