"""
http_sig.py

Minimal RFC 9421 HTTP Message Signatures — body integrity for agent requests.

DPoP covers HTTP method + URI but not the request body. An on-path attacker
could swap out the payload without invalidating the DPoP proof. This module
adds a cryptographic signature over the body (via Content-Digest) so any
modification in transit is caught.

What we sign (covered components):
  "@method"          — the HTTP verb
  "@target-uri"      — the full URI
  "content-digest"   — SHA-256 of the request body (RFC 9530)

The result is two extra request headers:
  Content-Digest:   sha-256=:<base64url-of-sha256(body)>:
  Signature-Input:  sig1=("@method" "@target-uri" "content-digest");...
  Signature:        sig1=:<base64url-of-signature>:

Usage (client side):
    body = b'{"task": "summarise"}'
    headers = sign_request(private_key, "POST", uri, body, key_id="my-agent")
    # headers contains Content-Digest, Signature-Input, Signature
    # merge into your request headers

Usage (server side):
    error = verify_request_signature(
        public_key, "POST", uri, body,
        signature_input=request.headers["Signature-Input"],
        signature=request.headers["Signature"],
        content_digest=request.headers["Content-Digest"],
    )
    if error:
        return 401, error
"""

import base64
import hashlib
import re
import time
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature


def content_digest(body: bytes) -> str:
    """
    Compute a Content-Digest header value per RFC 9530.

    Returns a string like: sha-256=:<base64url>:
    """
    digest = hashlib.sha256(body).digest()
    encoded = base64.b64encode(digest).decode()  # RFC 9530 uses standard base64
    return f"sha-256=:{encoded}:"


def sign_request(
    private_key: Ed25519PrivateKey,
    method: str,
    uri: str,
    body: bytes,
    key_id: str = "",
    created: Optional[int] = None,
) -> dict[str, str]:
    """
    Create RFC 9421 HTTP Message Signature headers for a request with a body.

    Args:
        private_key:  Agent's Ed25519 private key
        method:       HTTP method e.g. "POST"
        uri:          Full URI e.g. "https://api.acme.com/tasks"
        body:         Raw request body bytes
        key_id:       Identifies the key — used by the verifier to look it up
        created:      Unix timestamp (defaults to now)

    Returns:
        Dict with three headers to merge into your request:
          "Content-Digest", "Signature-Input", "Signature"
    """
    ts = created if created is not None else int(time.time())
    digest_value = content_digest(body)

    sig_base = _build_signature_base(
        method=method,
        uri=uri,
        digest_value=digest_value,
        key_id=key_id,
        created=ts,
    )

    signature = private_key.sign(sig_base.encode())
    sig_b64 = base64.b64encode(signature).decode()

    sig_params = _build_sig_params(key_id=key_id, created=ts)

    return {
        "Content-Digest": digest_value,
        "Signature-Input": f"sig1={sig_params}",
        "Signature": f"sig1=:{sig_b64}:",
    }


def verify_request_signature(
    public_key: Ed25519PublicKey,
    method: str,
    uri: str,
    body: bytes,
    signature_input: str,
    signature: str,
    content_digest_header: str,
    max_age_seconds: int = 60,
) -> Optional[str]:
    """
    Verify an RFC 9421 HTTP Message Signature.

    Args:
        public_key:             Agent's Ed25519 public key
        method:                 HTTP method from the request
        uri:                    Full URI from the request
        body:                   Raw request body bytes
        signature_input:        Value of the Signature-Input header
        signature:              Value of the Signature header
        content_digest_header:  Value of the Content-Digest header
        max_age_seconds:        Maximum age of the signature (default 60s)

    Returns:
        None if signature is valid, or an error string describing the failure.
    """
    # 1. Verify Content-Digest matches actual body
    expected_digest = content_digest(body)
    if content_digest_header != expected_digest:
        return (
            f"Content-Digest mismatch: header claims {content_digest_header!r} "
            f"but body hashes to {expected_digest!r}"
        )

    # 2. Parse Signature-Input to extract sig params
    params = _parse_sig_params(signature_input)
    if params is None:
        return "Could not parse Signature-Input header"

    # 3. Check freshness
    created = params.get("created")
    if created is not None:
        age = int(time.time()) - int(created)
        if age > max_age_seconds:
            return f"Signature is too old ({age}s, max {max_age_seconds}s)"
        if age < -5:
            return f"Signature timestamp is in the future ({-age}s)"

    # 4. Parse key_id from params (informational — caller must map to public_key)
    key_id = params.get("keyid", "")

    # 5. Reconstruct signature base
    sig_base = _build_signature_base(
        method=method,
        uri=uri,
        digest_value=content_digest_header,
        key_id=key_id,
        created=int(created) if created is not None else 0,
    )

    # 6. Extract and verify the signature bytes
    sig_value = _extract_sig_value(signature)
    if sig_value is None:
        return "Could not parse Signature header"

    try:
        public_key.verify(sig_value, sig_base.encode())
    except InvalidSignature:
        return (
            "HTTP message signature is invalid — "
            "body may have been modified in transit"
        )

    return None


# ─────────────────────────────────────────────
# Internal helpers
# ─────────────────────────────────────────────

_COVERED_COMPONENTS = ["@method", "@target-uri", "content-digest"]


def _build_sig_params(key_id: str, created: int) -> str:
    """Build the @signature-params value."""
    components = " ".join(f'"{c}"' for c in _COVERED_COMPONENTS)
    params = f'({components});created={created};alg="ed25519"'
    if key_id:
        params += f';keyid="{key_id}"'
    return params


def _build_signature_base(
    method: str,
    uri: str,
    digest_value: str,
    key_id: str,
    created: int,
) -> str:
    """
    Build the RFC 9421 signature base string.

    Each covered component is formatted as:
        "<component-id>": <value>\n
    followed by the @signature-params line.
    """
    sig_params = _build_sig_params(key_id=key_id, created=created)
    lines = [
        f'"@method": {method.upper()}',
        f'"@target-uri": {uri}',
        f'"content-digest": {digest_value}',
        f'"@signature-params": {sig_params}',
    ]
    return "\n".join(lines)


def _parse_sig_params(signature_input: str) -> Optional[dict]:
    """
    Parse a Signature-Input header into a dict of parameters.
    Handles: sig1=("@method" "@target-uri" "content-digest");created=...;keyid="...";alg="..."
    """
    # Strip "sig1=" prefix
    match = re.match(r'sig1=(.+)', signature_input.strip())
    if not match:
        return None
    params_str = match.group(1)

    result = {}
    # Extract created (integer)
    m = re.search(r';created=(\d+)', params_str)
    if m:
        result["created"] = m.group(1)
    # Extract keyid (quoted string)
    m = re.search(r';keyid="([^"]*)"', params_str)
    if m:
        result["keyid"] = m.group(1)
    # Extract alg (quoted string)
    m = re.search(r';alg="([^"]*)"', params_str)
    if m:
        result["alg"] = m.group(1)

    return result


def _extract_sig_value(signature: str) -> Optional[bytes]:
    """
    Extract raw bytes from a Signature header value.
    Format: sig1=:<base64>:
    """
    match = re.match(r'sig1=:([A-Za-z0-9+/=]+):', signature.strip())
    if not match:
        return None
    try:
        return base64.b64decode(match.group(1))
    except Exception:
        return None
