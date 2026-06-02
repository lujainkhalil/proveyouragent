from proveyouragent.keypair import generate_keypair, save_keypair, load_keypair
from proveyouragent.identity import create_software_statement, decode_software_statement
from proveyouragent.dpop import create_dpop_proof
from proveyouragent.verify import verify_agent_request, VerifiedAgent, VerificationError
from proveyouragent.http_sig import sign_request, verify_request_signature, content_digest
from proveyouragent.cache import NonceStore, MemoryNonceStore
from proveyouragent.delegation import (
    create_root_mandate,
    create_delegation,
    verify_delegation_chain,
    RevocationRegistry,
    MemoryRevocationRegistry,
    DelegationToken,
    DelegationError,
)

__version__ = "0.1.0"
__all__ = [
    "generate_keypair",
    "save_keypair",
    "load_keypair",
    "create_software_statement",
    "decode_software_statement",
    "create_dpop_proof",
    "verify_agent_request",
    "VerifiedAgent",
    "VerificationError",
    "sign_request",
    "verify_request_signature",
    "content_digest",
    "create_root_mandate",
    "create_delegation",
    "verify_delegation_chain",
    "RevocationRegistry",
    "MemoryRevocationRegistry",
    "DelegationToken",
    "DelegationError",
    "NonceStore",
    "MemoryNonceStore",
]
