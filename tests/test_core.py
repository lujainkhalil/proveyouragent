"""
test_core.py

Tests for agentid core primitives.
Run with: pytest tests/ -v
"""

import time
import pytest
from proveyouragent.keypair import generate_keypair, save_keypair, load_keypair
from proveyouragent.identity import create_software_statement, decode_software_statement
from proveyouragent.dpop import create_dpop_proof, extract_public_key_from_dpop
from proveyouragent.verify import verify_agent_request, VerifiedAgent, VerificationError


# ─────────────────────────────────────────────
# Fixtures — reusable setup across tests
# ─────────────────────────────────────────────

@pytest.fixture
def keypair():
    """A fresh keypair for each test."""
    return generate_keypair()


@pytest.fixture
def public_key(keypair):
    return keypair.public_key()


@pytest.fixture
def statement(keypair):
    """A valid software statement."""
    return create_software_statement(
        private_key=keypair,
        operator_domain="acme.com",
        agent_name="test-agent",
        agent_version="1.0.0",
        scopes=["invoices:read", "payments:write"],
        model="claude-sonnet-4-6",
    )


@pytest.fixture
def method():
    return "GET"


@pytest.fixture
def uri():
    return "https://api.acme.com/invoices"


@pytest.fixture
def proof(keypair, method, uri):
    """A fresh DPoP proof for each test."""
    return create_dpop_proof(keypair, method, uri)


# ─────────────────────────────────────────────
# Keypair tests
# ─────────────────────────────────────────────

class TestKeypair:

    def test_generate_returns_private_key(self, keypair):
        assert keypair is not None

    def test_two_keypairs_are_different(self):
        k1 = generate_keypair()
        k2 = generate_keypair()
        from proveyouragent.keypair import public_key_to_b64
        assert public_key_to_b64(k1.public_key()) != public_key_to_b64(k2.public_key())

    def test_save_and_load_roundtrip(self, keypair, tmp_path):
        path = str(tmp_path / ".agentid")
        save_keypair(keypair, path)
        loaded = load_keypair(path)
        # Verify by signing with original and verifying with loaded
        from proveyouragent.keypair import public_key_to_b64
        original_pub = public_key_to_b64(keypair.public_key())
        loaded_pub = public_key_to_b64(loaded.public_key())
        assert original_pub == loaded_pub

    def test_public_key_is_32_bytes(self, keypair):
        from proveyouragent.keypair import public_key_to_bytes
        pub_bytes = public_key_to_bytes(keypair.public_key())
        assert len(pub_bytes) == 32  # Ed25519 public keys are always 32 bytes

    def test_private_key_is_32_bytes(self, keypair):
        from proveyouragent.keypair import private_key_to_bytes
        priv_bytes = private_key_to_bytes(keypair)
        assert len(priv_bytes) == 32  # Ed25519 private keys are always 32 bytes


# ─────────────────────────────────────────────
# Software statement tests
# ─────────────────────────────────────────────

class TestSoftwareStatement:

    def test_creates_valid_jwt(self, statement):
        parts = statement.split(".")
        assert len(parts) == 3

    def test_decode_returns_correct_operator(self, statement):
        decoded = decode_software_statement(statement)
        assert decoded["payload"]["iss"] == "acme.com"

    def test_decode_returns_correct_agent_name(self, statement):
        decoded = decode_software_statement(statement)
        assert decoded["payload"]["agent_name"] == "test-agent"

    def test_decode_returns_correct_scopes(self, statement):
        decoded = decode_software_statement(statement)
        assert decoded["payload"]["scope"] == "invoices:read payments:write"

    def test_decode_returns_correct_version(self, statement):
        decoded = decode_software_statement(statement)
        assert decoded["payload"]["software_version"] == "1.0.0"

    def test_statement_has_expiry(self, statement):
        decoded = decode_software_statement(statement)
        assert decoded["payload"]["exp"] > int(time.time())

    def test_statement_has_unique_jti(self, keypair):
        s1 = create_software_statement(
            keypair, "acme.com", "agent", "1.0.0", ["read"]
        )
        s2 = create_software_statement(
            keypair, "acme.com", "agent", "1.0.0", ["read"]
        )
        d1 = decode_software_statement(s1)
        d2 = decode_software_statement(s2)
        assert d1["payload"]["jti"] != d2["payload"]["jti"]

    def test_statement_includes_jwks_uri(self, statement):
        decoded = decode_software_statement(statement)
        assert "jwks_uri" in decoded["payload"]
        assert "acme.com" in decoded["payload"]["jwks_uri"]

    def test_optional_prompt_hash(self, keypair):
        s = create_software_statement(
            keypair, "acme.com", "agent", "1.0.0", ["read"],
            prompt_hash="sha256:abc123"
        )
        decoded = decode_software_statement(s)
        assert decoded["payload"]["prompt_hash"] == "sha256:abc123"

    def test_optional_model(self, keypair):
        s = create_software_statement(
            keypair, "acme.com", "agent", "1.0.0", ["read"],
            model="claude-sonnet-4-6"
        )
        decoded = decode_software_statement(s)
        assert decoded["payload"]["model"] == "claude-sonnet-4-6"

    def test_different_operators_produce_different_tokens(self):
        k = generate_keypair()
        s1 = create_software_statement(k, "acme.com", "agent", "1.0.0", ["read"])
        s2 = create_software_statement(k, "other.com", "agent", "1.0.0", ["read"])
        assert s1 != s2


# ─────────────────────────────────────────────
# DPoP tests
# ─────────────────────────────────────────────

class TestDPoP:

    def test_creates_valid_jwt(self, proof):
        parts = proof.split(".")
        assert len(parts) == 3

    def test_extracts_public_key(self, proof):
        pub_key = extract_public_key_from_dpop(proof)
        assert pub_key is not None

    def test_two_proofs_are_unique(self, keypair, method, uri):
        p1 = create_dpop_proof(keypair, method, uri)
        p2 = create_dpop_proof(keypair, method, uri)
        assert p1 != p2  # different jti each time

    def test_different_methods_produce_different_proofs(self, keypair, uri):
        p1 = create_dpop_proof(keypair, "GET", uri)
        p2 = create_dpop_proof(keypair, "POST", uri)
        assert p1 != p2

    def test_different_uris_produce_different_proofs(self, keypair, method):
        p1 = create_dpop_proof(keypair, method, "https://api.acme.com/invoices")
        p2 = create_dpop_proof(keypair, method, "https://api.acme.com/payments")
        assert p1 != p2

    def test_proof_contains_correct_method(self, keypair):
        import base64, json
        proof = create_dpop_proof(keypair, "POST", "https://api.acme.com/data")
        parts = proof.split(".")
        padding = 4 - len(parts[1]) % 4
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (padding % 4)))
        assert payload["htm"] == "POST"

    def test_proof_contains_correct_uri(self, keypair):
        import base64, json
        uri = "https://api.acme.com/specific-endpoint"
        proof = create_dpop_proof(keypair, "GET", uri)
        parts = proof.split(".")
        padding = 4 - len(parts[1]) % 4
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (padding % 4)))
        assert payload["htu"] == uri

    def test_proof_has_fresh_timestamp(self, proof):
        import base64, json
        parts = proof.split(".")
        padding = 4 - len(parts[1]) % 4
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (padding % 4)))
        assert abs(int(time.time()) - payload["iat"]) < 5


# ─────────────────────────────────────────────
# Verification tests
# ─────────────────────────────────────────────

class TestVerification:

    def test_valid_request_succeeds(
        self, keypair, public_key, statement, proof, method, uri
    ):
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
        )
        assert isinstance(result, VerifiedAgent)

    def test_verified_agent_has_correct_fields(
        self, keypair, public_key, statement, proof, method, uri
    ):
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
        )
        assert isinstance(result, VerifiedAgent)
        assert result.operator_domain == "acme.com"
        assert result.agent_name == "test-agent"
        assert result.agent_version == "1.0.0"
        assert "invoices:read" in result.scopes
        assert "payments:write" in result.scopes

    def test_replay_attack_blocked(
        self, keypair, public_key, statement, proof, method, uri
    ):
        # First use succeeds
        verify_agent_request(statement, proof, method, uri, public_key)
        # Second use with same proof is blocked
        result = verify_agent_request(statement, proof, method, uri, public_key)
        assert isinstance(result, VerificationError)
        assert "replay" in result.reason.lower()

    def test_wrong_uri_blocked(
        self, keypair, public_key, statement, proof, method
    ):
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method=method,
            uri="https://api.acme.com/different-endpoint",  # wrong URI
            operator_public_key=public_key,
        )
        assert isinstance(result, VerificationError)

    def test_wrong_method_blocked(
        self, keypair, public_key, statement, proof, uri
    ):
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method="POST",  # proof was for GET
            uri=uri,
            operator_public_key=public_key,
        )
        assert isinstance(result, VerificationError)

    def test_tampered_statement_blocked(
        self, keypair, public_key, statement, proof, method, uri
    ):
        tampered = statement[:-10] + "AAAAAAAAAA"
        result = verify_agent_request(
            software_statement=tampered,
            dpop_proof=proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
        )
        assert isinstance(result, VerificationError)
        assert "invalid" in result.reason.lower()

    def test_wrong_public_key_blocked(
        self, keypair, statement, proof, method, uri
    ):
        wrong_key = generate_keypair().public_key()  # different keypair
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method=method,
            uri=uri,
            operator_public_key=wrong_key,
        )
        assert isinstance(result, VerificationError)

    def test_required_scope_present_succeeds(
        self, keypair, public_key, statement, proof, method, uri
    ):
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
            required_scope="invoices:read",
        )
        assert isinstance(result, VerifiedAgent)

    def test_required_scope_missing_blocked(
        self, keypair, public_key, statement, method, uri
    ):
        fresh_proof = create_dpop_proof(keypair, method, uri)
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=fresh_proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
            required_scope="admin:delete",
        )
        assert isinstance(result, VerificationError)
        assert "scope" in result.reason.lower()

    def test_expired_statement_blocked(self, keypair, public_key, method, uri):
        # Create a statement that expired 10 seconds ago
        expired = create_software_statement(
            private_key=keypair,
            operator_domain="acme.com",
            agent_name="test-agent",
            agent_version="1.0.0",
            scopes=["invoices:read"],
            ttl_seconds=-10,  # already expired
        )
        fresh_proof = create_dpop_proof(keypair, method, uri)
        result = verify_agent_request(
            software_statement=expired,
            dpop_proof=fresh_proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
        )
        assert isinstance(result, VerificationError)
        assert "expired" in result.reason.lower()

    def test_stale_dpop_proof_blocked(
        self, keypair, public_key, statement, method, uri
    ):
        proof = create_dpop_proof(keypair, method, uri)
        # Verify with a very tight max_age — proof is already too old
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
            max_age_seconds=0,  # nothing is fresh enough
        )
        assert isinstance(result, VerificationError)
        assert "old" in result.reason.lower()

# ─────────────────────────────────────────────
# HTTP Message Signature tests (RFC 9421)
# ─────────────────────────────────────────────

class TestHTTPMessageSignature:

    @pytest.fixture
    def kp(self):
        return generate_keypair()

    @pytest.fixture
    def body(self):
        return b'{"task": "summarise document"}'

    @pytest.fixture
    def sig_headers(self, kp, body):
        from proveyouragent.http_sig import sign_request
        return sign_request(kp, "POST", "https://api.acme.com/tasks", body, key_id="test-agent")

    def test_sign_produces_three_headers(self, sig_headers):
        assert "Content-Digest" in sig_headers
        assert "Signature-Input" in sig_headers
        assert "Signature" in sig_headers

    def test_content_digest_format(self, sig_headers):
        assert sig_headers["Content-Digest"].startswith("sha-256=:")
        assert sig_headers["Content-Digest"].endswith(":")

    def test_signature_input_contains_covered_components(self, sig_headers):
        si = sig_headers["Signature-Input"]
        assert "@method" in si
        assert "@target-uri" in si
        assert "content-digest" in si

    def test_valid_signature_verifies(self, kp, body, sig_headers):
        from proveyouragent.http_sig import verify_request_signature
        error = verify_request_signature(
            public_key=kp.public_key(),
            method="POST",
            uri="https://api.acme.com/tasks",
            body=body,
            signature_input=sig_headers["Signature-Input"],
            signature=sig_headers["Signature"],
            content_digest_header=sig_headers["Content-Digest"],
        )
        assert error is None

    def test_tampered_body_detected(self, kp, body, sig_headers):
        from proveyouragent.http_sig import verify_request_signature
        error = verify_request_signature(
            public_key=kp.public_key(),
            method="POST",
            uri="https://api.acme.com/tasks",
            body=b'{"task": "delete everything"}',  # tampered
            signature_input=sig_headers["Signature-Input"],
            signature=sig_headers["Signature"],
            content_digest_header=sig_headers["Content-Digest"],
        )
        assert error is not None
        assert "mismatch" in error.lower() or "digest" in error.lower()

    def test_tampered_signature_detected(self, kp, body, sig_headers):
        from proveyouragent.http_sig import verify_request_signature
        bad_sig = sig_headers["Signature"][:-4] + "AAAA:"
        error = verify_request_signature(
            public_key=kp.public_key(),
            method="POST",
            uri="https://api.acme.com/tasks",
            body=body,
            signature_input=sig_headers["Signature-Input"],
            signature=bad_sig,
            content_digest_header=sig_headers["Content-Digest"],
        )
        assert error is not None

    def test_wrong_method_detected(self, kp, body, sig_headers):
        from proveyouragent.http_sig import verify_request_signature
        # Signature was for POST; verifier receives GET
        error = verify_request_signature(
            public_key=kp.public_key(),
            method="GET",
            uri="https://api.acme.com/tasks",
            body=body,
            signature_input=sig_headers["Signature-Input"],
            signature=sig_headers["Signature"],
            content_digest_header=sig_headers["Content-Digest"],
        )
        assert error is not None

    def test_wrong_uri_detected(self, kp, body, sig_headers):
        from proveyouragent.http_sig import verify_request_signature
        error = verify_request_signature(
            public_key=kp.public_key(),
            method="POST",
            uri="https://api.acme.com/other-endpoint",
            body=body,
            signature_input=sig_headers["Signature-Input"],
            signature=sig_headers["Signature"],
            content_digest_header=sig_headers["Content-Digest"],
        )
        assert error is not None

    def test_wrong_key_detected(self, kp, body, sig_headers):
        from proveyouragent.http_sig import verify_request_signature
        wrong_pub = generate_keypair().public_key()
        error = verify_request_signature(
            public_key=wrong_pub,
            method="POST",
            uri="https://api.acme.com/tasks",
            body=body,
            signature_input=sig_headers["Signature-Input"],
            signature=sig_headers["Signature"],
            content_digest_header=sig_headers["Content-Digest"],
        )
        assert error is not None

    def test_verify_agent_request_with_body_passes(self, kp, body, sig_headers):
        stmt = create_software_statement(
            kp, "acme.com", "test-agent", "1.0.0", ["tasks:write"]
        )
        proof = create_dpop_proof(kp, "POST", "https://api.acme.com/tasks")
        from proveyouragent.cache import MemoryCache
        result = verify_agent_request(
            software_statement=stmt,
            dpop_proof=proof,
            method="POST",
            uri="https://api.acme.com/tasks",
            operator_public_key=kp.public_key(),
            cache=MemoryCache(),
            body=body,
            signature_input=sig_headers["Signature-Input"],
            signature=sig_headers["Signature"],
            content_digest_header=sig_headers["Content-Digest"],
        )
        assert isinstance(result, VerifiedAgent)

    def test_verify_agent_request_with_tampered_body_blocked(self, kp, body, sig_headers):
        stmt = create_software_statement(
            kp, "acme.com", "test-agent", "1.0.0", ["tasks:write"]
        )
        proof = create_dpop_proof(kp, "POST", "https://api.acme.com/tasks")
        from proveyouragent.cache import MemoryCache
        result = verify_agent_request(
            software_statement=stmt,
            dpop_proof=proof,
            method="POST",
            uri="https://api.acme.com/tasks",
            operator_public_key=kp.public_key(),
            cache=MemoryCache(),
            body=b'{"task": "malicious payload"}',  # tampered after signing
            signature_input=sig_headers["Signature-Input"],
            signature=sig_headers["Signature"],
            content_digest_header=sig_headers["Content-Digest"],
        )
        assert isinstance(result, VerificationError)

    def test_verify_agent_request_without_body_still_works(self, kp):
        stmt = create_software_statement(
            kp, "acme.com", "test-agent", "1.0.0", ["invoices:read"]
        )
        proof = create_dpop_proof(kp, "GET", "https://api.acme.com/invoices")
        from proveyouragent.cache import MemoryCache
        result = verify_agent_request(
            software_statement=stmt,
            dpop_proof=proof,
            method="GET",
            uri="https://api.acme.com/invoices",
            operator_public_key=kp.public_key(),
            cache=MemoryCache(),
            # No body / signature args — body signing is optional
        )
        assert isinstance(result, VerifiedAgent)


# ─────────────────────────────────────────────
# Cache tests
# ─────────────────────────────────────────────

class TestMemoryCache:

    def test_new_jti_is_not_seen(self):
        from proveyouragent.cache import MemoryCache
        cache = MemoryCache()
        assert cache.is_seen("abc123") is False

    def test_marked_jti_is_seen(self):
        from proveyouragent.cache import MemoryCache
        cache = MemoryCache()
        cache.mark_seen("abc123", ttl_seconds=60)
        assert cache.is_seen("abc123") is True

    def test_check_and_mark_returns_false_first_time(self):
        from proveyouragent.cache import MemoryCache
        cache = MemoryCache()
        assert cache.check_and_mark("abc123", ttl_seconds=60) is False

    def test_check_and_mark_returns_true_second_time(self):
        from proveyouragent.cache import MemoryCache
        cache = MemoryCache()
        cache.check_and_mark("abc123", ttl_seconds=60)
        assert cache.check_and_mark("abc123", ttl_seconds=60) is True

    def test_expired_entry_is_not_seen(self):
        from proveyouragent.cache import MemoryCache
        cache = MemoryCache()
        cache.mark_seen("abc123", ttl_seconds=-1)  # already expired
        assert cache.is_seen("abc123") is False

    def test_cache_size_grows_and_shrinks(self):
        from proveyouragent.cache import MemoryCache
        cache = MemoryCache()
        cache.mark_seen("a", ttl_seconds=60)
        cache.mark_seen("b", ttl_seconds=60)
        assert cache.size() == 2
        cache.mark_seen("c", ttl_seconds=-1)  # expired immediately
        assert cache.size() == 2  # expired entry removed

    def test_each_test_gets_fresh_cache(
        self, keypair, public_key, statement, method, uri
    ):
        # Verify that passing a fresh cache to verify_agent_request
        # lets us reuse a proof (within the same test)
        from proveyouragent.cache import MemoryCache
        proof = create_dpop_proof(keypair, method, uri)
        cache1 = MemoryCache()
        cache2 = MemoryCache()

        # First request with cache1 — should succeed
        r1 = verify_agent_request(
            statement, proof, method, uri, public_key, cache=cache1
        )
        assert isinstance(r1, VerifiedAgent)

        # Same proof with cache2 (fresh cache) — should also succeed
        # because cache2 has never seen this jti
        r2 = verify_agent_request(
            statement, proof, method, uri, public_key, cache=cache2
        )
        assert isinstance(r2, VerifiedAgent)

# ─────────────────────────────────────────────
# Nonce store tests
# ─────────────────────────────────────────────

class TestNonce:

    def test_issue_returns_non_empty_string(self):
        from proveyouragent.cache import MemoryNonceStore
        store = MemoryNonceStore()
        nonce = store.issue_nonce()
        assert isinstance(nonce, str) and len(nonce) > 0

    def test_two_nonces_are_unique(self):
        from proveyouragent.cache import MemoryNonceStore
        store = MemoryNonceStore()
        assert store.issue_nonce() != store.issue_nonce()

    def test_consume_valid_nonce_returns_true(self):
        from proveyouragent.cache import MemoryNonceStore
        store = MemoryNonceStore()
        nonce = store.issue_nonce()
        assert store.consume_nonce(nonce) is True

    def test_consume_removes_nonce(self):
        from proveyouragent.cache import MemoryNonceStore
        store = MemoryNonceStore()
        nonce = store.issue_nonce()
        store.consume_nonce(nonce)
        assert store.consume_nonce(nonce) is False

    def test_consume_unknown_nonce_returns_false(self):
        from proveyouragent.cache import MemoryNonceStore
        store = MemoryNonceStore()
        assert store.consume_nonce("not-a-real-nonce") is False

    def test_expired_nonce_returns_false(self):
        from proveyouragent.cache import MemoryNonceStore
        store = MemoryNonceStore()
        nonce = store.issue_nonce(ttl_seconds=-1)  # already expired
        assert store.consume_nonce(nonce) is False

    def test_pending_count_decrements_after_consume(self):
        from proveyouragent.cache import MemoryNonceStore
        store = MemoryNonceStore()
        n1 = store.issue_nonce()
        store.issue_nonce()
        assert store.pending_count() == 2
        store.consume_nonce(n1)
        assert store.pending_count() == 1

    def test_dpop_proof_with_nonce_accepted(self, keypair, public_key, statement, method, uri):
        from proveyouragent.cache import MemoryNonceStore, MemoryCache
        store = MemoryNonceStore()
        nonce = store.issue_nonce()
        proof = create_dpop_proof(keypair, method, uri, nonce=nonce)
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
            cache=MemoryCache(),
            nonce_store=store,
        )
        assert isinstance(result, VerifiedAgent)

    def test_dpop_proof_without_nonce_blocked_when_required(
        self, keypair, public_key, statement, method, uri
    ):
        from proveyouragent.cache import MemoryNonceStore, MemoryCache
        store = MemoryNonceStore()
        store.issue_nonce()  # server issued one, but client didn't use it
        proof = create_dpop_proof(keypair, method, uri)  # no nonce
        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=proof,
            method=method,
            uri=uri,
            operator_public_key=public_key,
            cache=MemoryCache(),
            nonce_store=store,
        )
        assert isinstance(result, VerificationError)
        assert "nonce" in result.reason.lower()

    def test_replayed_nonce_blocked(self, keypair, public_key, statement, method, uri):
        from proveyouragent.cache import MemoryNonceStore, MemoryCache
        store = MemoryNonceStore()
        nonce = store.issue_nonce()
        proof = create_dpop_proof(keypair, method, uri, nonce=nonce)

        # First request succeeds and consumes the nonce
        r1 = verify_agent_request(
            statement, proof, method, uri, public_key,
            cache=MemoryCache(), nonce_store=store,
        )
        assert isinstance(r1, VerifiedAgent)

        # Second request with same nonce (and same proof) is blocked
        r2 = verify_agent_request(
            statement, proof, method, uri, public_key,
            cache=MemoryCache(),  # fresh jti cache so only nonce stops it
            nonce_store=store,
        )
        assert isinstance(r2, VerificationError)
        assert "nonce" in r2.reason.lower()

    def test_fabricated_nonce_blocked(self, keypair, public_key, statement, method, uri):
        from proveyouragent.cache import MemoryNonceStore, MemoryCache
        store = MemoryNonceStore()
        # Client fabricates a nonce without getting one from the server
        proof = create_dpop_proof(keypair, method, uri, nonce="i-made-this-up")
        result = verify_agent_request(
            statement, proof, method, uri, public_key,
            cache=MemoryCache(), nonce_store=store,
        )
        assert isinstance(result, VerificationError)
        assert "nonce" in result.reason.lower()

    def test_no_nonce_store_ignores_nonce_claim(self, keypair, public_key, statement, method, uri):
        from proveyouragent.cache import MemoryCache
        # nonce in proof is harmless if server isn't checking it
        proof = create_dpop_proof(keypair, method, uri, nonce="some-nonce")
        result = verify_agent_request(
            statement, proof, method, uri, public_key,
            cache=MemoryCache(),
            # no nonce_store — backwards-compatible behaviour
        )
        assert isinstance(result, VerifiedAgent)


# ─────────────────────────────────────────────
# Delegation chain tests
# ─────────────────────────────────────────────

class TestDelegation:

    @pytest.fixture
    def orch_key(self):
        return generate_keypair()

    @pytest.fixture
    def sub_key(self):
        return generate_keypair()

    @pytest.fixture
    def orch_stmt(self, orch_key):
        return create_software_statement(
            orch_key, "acme.com", "orchestrator", "1.0.0",
            ["invoices:read", "payments:write", "reports:read"],
        )

    @pytest.fixture
    def root(self, orch_key):
        from proveyouragent.delegation import create_root_mandate
        return create_root_mandate(
            private_key=orch_key,
            operator_domain="acme.com",
            human_principal="alice@acme.com",
            scopes=["invoices:read", "payments:write", "reports:read"],
            agent_id="acme.com/orchestrator",
        )

    @pytest.fixture
    def key_resolver(self, orch_key, sub_key):
        from proveyouragent.keypair import public_key_to_b64
        def get_key(agent_id: str):
            return {
                "acme.com": orch_key.public_key(),
                "acme.com/orchestrator": orch_key.public_key(),
                "acme.com/sub-agent": sub_key.public_key(),
            }.get(agent_id)
        return get_key

    def test_root_mandate_creates_valid_token(self, root):
        parts = root.split(".")
        assert len(parts) == 3

    def test_root_mandate_has_depth_zero(self, root):
        from proveyouragent.delegation import _decode_delegation
        payload = _decode_delegation(root)
        assert payload["depth"] == 0

    def test_root_mandate_has_correct_human_principal(self, root):
        from proveyouragent.delegation import _decode_delegation
        payload = _decode_delegation(root)
        assert payload["human_principal"] == "alice@acme.com"

    def test_root_mandate_has_correct_scopes(self, root):
        from proveyouragent.delegation import _decode_delegation
        payload = _decode_delegation(root)
        scopes = set(payload["scope"].split())
        assert scopes == {"invoices:read", "payments:write", "reports:read"}

    def test_delegation_creates_child_token(
        self, orch_key, sub_key, orch_stmt, root
    ):
        from proveyouragent.delegation import create_delegation
        from proveyouragent.keypair import public_key_to_b64
        result = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )
        assert isinstance(result, str)

    def test_delegation_depth_increments(
        self, orch_key, sub_key, orch_stmt, root
    ):
        from proveyouragent.delegation import create_delegation, _decode_delegation
        from proveyouragent.keypair import public_key_to_b64
        token = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )
        payload = _decode_delegation(token)
        assert payload["depth"] == 1

    def test_delegation_inherits_chain_id(
        self, orch_key, sub_key, orch_stmt, root
    ):
        from proveyouragent.delegation import create_delegation, _decode_delegation
        from proveyouragent.keypair import public_key_to_b64
        root_payload = _decode_delegation(root)
        token = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )
        child_payload = _decode_delegation(token)
        assert child_payload["chain_id"] == root_payload["chain_id"]

    def test_scope_escalation_blocked(
        self, orch_key, sub_key, orch_stmt, root
    ):
        from proveyouragent.delegation import create_delegation, DelegationError
        from proveyouragent.keypair import public_key_to_b64
        result = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read", "admin:delete"],  # admin:delete not in parent
            parent_token=root,
        )
        assert isinstance(result, DelegationError)
        assert "admin:delete" in result.reason

    def test_cannot_delegate_more_than_you_have(
        self, orch_key, sub_key, orch_stmt, root
    ):
        from proveyouragent.delegation import create_delegation, DelegationError
        from proveyouragent.keypair import public_key_to_b64
        result = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read", "payments:write", "reports:read", "extra:scope"],
            parent_token=root,
        )
        assert isinstance(result, DelegationError)

    def test_verify_chain_succeeds(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import create_delegation, verify_delegation_chain, DelegationToken
        from proveyouragent.keypair import public_key_to_b64
        token = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )
        result = verify_delegation_chain(
            token=token,
            required_scope="invoices:read",
            get_public_key=key_resolver,
        )
        assert isinstance(result, DelegationToken)

    def test_verify_returns_human_principal(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import create_delegation, verify_delegation_chain, DelegationToken
        from proveyouragent.keypair import public_key_to_b64
        token = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )
        result = verify_delegation_chain(
            token=token,
            required_scope="invoices:read",
            get_public_key=key_resolver,
        )
        assert isinstance(result, DelegationToken)
        assert result.human_principal == "alice@acme.com"

    def test_verify_missing_scope_blocked(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import create_delegation, verify_delegation_chain, DelegationError
        from proveyouragent.keypair import public_key_to_b64
        token = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )
        result = verify_delegation_chain(
            token=token,
            required_scope="payments:write",  # not delegated
            get_public_key=key_resolver,
        )
        assert isinstance(result, DelegationError)
        assert "payments:write" in result.reason

    def test_tampered_delegation_blocked(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import create_delegation, verify_delegation_chain, DelegationError
        from proveyouragent.keypair import public_key_to_b64
        token = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )
        tampered = token[:-10] + "AAAAAAAAAA"
        result = verify_delegation_chain(
            token=tampered,
            required_scope="invoices:read",
            get_public_key=key_resolver,
        )
        assert isinstance(result, DelegationError)

    def test_expired_delegation_blocked(
        self, orch_key, sub_key, orch_stmt, key_resolver
    ):
        from proveyouragent.delegation import create_root_mandate, create_delegation, verify_delegation_chain, DelegationError
        from proveyouragent.keypair import public_key_to_b64
        expired_root = create_root_mandate(
            private_key=orch_key,
            operator_domain="acme.com",
            human_principal="alice@acme.com",
            scopes=["invoices:read"],
            agent_id="acme.com/orchestrator",
            ttl_seconds=-10,  # already expired
        )
        result = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=expired_root,
        )
        assert isinstance(result, DelegationError)
        assert "expired" in result.reason.lower()

    def test_chain_depth_limit_enforced(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import create_delegation, verify_delegation_chain, DelegationError
        from proveyouragent.keypair import public_key_to_b64
        token = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )
        result = verify_delegation_chain(
            token=token,
            required_scope="invoices:read",
            get_public_key=key_resolver,
            max_depth=0,  # depth 1 exceeds max of 0
        )
        assert isinstance(result, DelegationError)
        assert "deep" in result.reason.lower()

    # ── Revocation tests ──────────────────────────────────────────────────────

    def _make_child_token(self, orch_key, sub_key, orch_stmt, root):
        from proveyouragent.delegation import create_delegation
        from proveyouragent.keypair import public_key_to_b64
        return create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/sub-agent",
            delegate_public_key_b64=public_key_to_b64(sub_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )

    def test_no_registry_passes_without_revocation(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import verify_delegation_chain, DelegationToken
        token = self._make_child_token(orch_key, sub_key, orch_stmt, root)
        result = verify_delegation_chain(token, "invoices:read", key_resolver)
        assert isinstance(result, DelegationToken)

    def test_revoking_leaf_token_blocks_it(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import (
            verify_delegation_chain, _decode_delegation,
            DelegationError, MemoryRevocationRegistry,
        )
        registry = MemoryRevocationRegistry()
        token = self._make_child_token(orch_key, sub_key, orch_stmt, root)
        jti = _decode_delegation(token)["jti"]
        registry.revoke(jti)
        result = verify_delegation_chain(
            token, "invoices:read", key_resolver, revocation_registry=registry
        )
        assert isinstance(result, DelegationError)
        assert "revoked" in result.reason.lower()

    def test_revoking_root_blocks_child(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import (
            verify_delegation_chain, _decode_delegation,
            DelegationError, MemoryRevocationRegistry,
        )
        registry = MemoryRevocationRegistry()
        token = self._make_child_token(orch_key, sub_key, orch_stmt, root)
        # Revoke the ROOT mandate — child's ancestor_jtis includes root's jti
        root_jti = _decode_delegation(root)["jti"]
        registry.revoke(root_jti)
        result = verify_delegation_chain(
            token, "invoices:read", key_resolver, revocation_registry=registry
        )
        assert isinstance(result, DelegationError)
        assert "revoked" in result.reason.lower()

    def test_revocation_does_not_affect_sibling_chain(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import (
            create_delegation, verify_delegation_chain, _decode_delegation,
            DelegationToken, DelegationError, MemoryRevocationRegistry,
        )
        from proveyouragent.keypair import generate_keypair, public_key_to_b64
        registry = MemoryRevocationRegistry()

        sibling_key = generate_keypair()
        token_a = self._make_child_token(orch_key, sub_key, orch_stmt, root)
        token_b = create_delegation(
            delegator_key=orch_key,
            delegator_statement=orch_stmt,
            delegate_agent_id="acme.com/other-agent",
            delegate_public_key_b64=public_key_to_b64(sibling_key.public_key()),
            scopes=["invoices:read"],
            parent_token=root,
            human_principal="alice@acme.com",
        )

        # Revoke token_a's jti
        jti_a = _decode_delegation(token_a)["jti"]
        registry.revoke(jti_a)

        # token_a is blocked
        r_a = verify_delegation_chain(
            token_a, "invoices:read", key_resolver, revocation_registry=registry
        )
        assert isinstance(r_a, DelegationError)

        # token_b (sibling, different chain) is unaffected
        key_resolver_extended = lambda aid: {
            "acme.com": orch_key.public_key(),
            "acme.com/orchestrator": orch_key.public_key(),
            "acme.com/sub-agent": sub_key.public_key(),
            "acme.com/other-agent": sibling_key.public_key(),
        }.get(aid)
        r_b = verify_delegation_chain(
            token_b, "invoices:read", key_resolver_extended, revocation_registry=registry
        )
        assert isinstance(r_b, DelegationToken)

    def test_child_carries_ancestor_jtis(
        self, orch_key, sub_key, orch_stmt, root
    ):
        from proveyouragent.delegation import _decode_delegation
        token = self._make_child_token(orch_key, sub_key, orch_stmt, root)
        root_jti = _decode_delegation(root)["jti"]
        child_payload = _decode_delegation(token)
        assert root_jti in child_payload["ancestor_jtis"]

    def test_unrevoked_token_passes_with_registry(
        self, orch_key, sub_key, orch_stmt, root, key_resolver
    ):
        from proveyouragent.delegation import (
            verify_delegation_chain, DelegationToken, MemoryRevocationRegistry,
        )
        registry = MemoryRevocationRegistry()  # nothing revoked
        token = self._make_child_token(orch_key, sub_key, orch_stmt, root)
        result = verify_delegation_chain(
            token, "invoices:read", key_resolver, revocation_registry=registry
        )
        assert isinstance(result, DelegationToken)                        