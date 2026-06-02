"""
cache.py

Replay cache for DPoP proof IDs (jti claims).

The cache must remember every jti it has seen for at least
max_age_seconds. If the same jti appears twice within that window,
it's a replay attack.

Two implementations:
- MemoryCache: for development and testing. Single process only.
- RedisCache: for production. Works across multiple processes and
  restarts. Requires a Redis instance.

Usage:
    # Development
    from proveyouragent.cache import MemoryCache
    cache = MemoryCache()

    # Production
    from proveyouragent.cache import RedisCache
    cache = RedisCache(url="redis://localhost:6379")
"""

import os
import time
from abc import ABC, abstractmethod
from threading import Lock


class ReplayCache(ABC):
    """
    Abstract base class for replay caches.
    Implement this to use any backend — Redis, Postgres, Memcached, etc.
    """

    @abstractmethod
    def is_seen(self, jti: str) -> bool:
        """
        Return True if this jti has been seen before.
        Return False if it's new.
        """
        ...

    @abstractmethod
    def mark_seen(self, jti: str, ttl_seconds: int) -> None:
        """
        Record this jti as seen.
        It should be remembered for at least ttl_seconds.
        After that it can be expired — the proof is too old to replay anyway.
        """
        ...

    def check_and_mark(self, jti: str, ttl_seconds: int) -> bool:
        """
        Atomic check-and-mark. Returns True if this is a replay.
        Override this in backends that support atomic operations (e.g. Redis SETNX).
        """
        if self.is_seen(jti):
            return True
        self.mark_seen(jti, ttl_seconds)
        return False


class MemoryCache(ReplayCache):
    """
    In-memory replay cache with TTL expiry.

    Safe for development and single-process production.
    NOT safe for multi-process deployments — each process
    has its own cache and won't see the other's entries.

    Entries expire automatically after ttl_seconds so the
    cache doesn't grow forever.
    """

    def __init__(self):
        # Maps jti -> expiry timestamp
        self._store: dict[str, float] = {}
        self._lock = Lock()

    def is_seen(self, jti: str) -> bool:
        with self._lock:
            self._evict_expired()
            return jti in self._store

    def mark_seen(self, jti: str, ttl_seconds: int) -> None:
        with self._lock:
            self._store[jti] = time.time() + ttl_seconds

    def check_and_mark(self, jti: str, ttl_seconds: int) -> bool:
        """Atomic check-and-mark under a lock."""
        with self._lock:
            self._evict_expired()
            if jti in self._store:
                return True  # replay
            self._store[jti] = time.time() + ttl_seconds
            return False  # first time seen

    def _evict_expired(self) -> None:
        """Remove entries that have passed their TTL."""
        now = time.time()
        expired = [jti for jti, exp in self._store.items() if exp < now]
        for jti in expired:
            del self._store[jti]

    def size(self) -> int:
        """How many entries are currently in the cache. Useful for testing."""
        with self._lock:
            self._evict_expired()
            return len(self._store)


class NonceStore(ABC):
    """
    Abstract store for server-issued DPoP nonces.

    Flow:
      1. Client asks the server for a nonce (or server sends one proactively
         in a WWW-Authenticate / DPoP-Nonce response header).
      2. Server calls issue_nonce() and returns the value to the client.
      3. Client includes the nonce in its DPoP proof's "nonce" claim.
      4. Server calls consume_nonce(nonce) — returns True if the nonce was
         issued and hasn't been used yet (and marks it used). Returns False
         otherwise (not issued, already consumed, or expired).

    This replaces timestamp-based freshness: the nonce IS the proof that
    this is a fresh request, so clock drift between nodes is irrelevant.
    """

    @abstractmethod
    def issue_nonce(self, ttl_seconds: int = 300) -> str:
        """
        Generate and store a new single-use nonce.
        Returns the nonce string the client should embed in its DPoP proof.
        """
        ...

    @abstractmethod
    def consume_nonce(self, nonce: str) -> bool:
        """
        Validate and consume a nonce.
        Returns True if the nonce was valid and unused (and marks it used).
        Returns False if the nonce is unknown, already used, or expired.
        """
        ...


class MemoryNonceStore(NonceStore):
    """
    In-memory nonce store for development and single-process deployments.

    Each nonce is a 32-byte cryptographically random hex string.
    Nonces are single-use and expire after ttl_seconds.
    """

    def __init__(self):
        # Maps nonce -> expiry timestamp
        self._pending: dict[str, float] = {}
        self._lock = Lock()

    def issue_nonce(self, ttl_seconds: int = 300) -> str:
        nonce = os.urandom(32).hex()
        with self._lock:
            self._evict_expired()
            self._pending[nonce] = time.time() + ttl_seconds
        return nonce

    def consume_nonce(self, nonce: str) -> bool:
        with self._lock:
            self._evict_expired()
            if nonce not in self._pending:
                return False
            del self._pending[nonce]
            return True

    def _evict_expired(self) -> None:
        now = time.time()
        expired = [n for n, exp in self._pending.items() if exp < now]
        for n in expired:
            del self._pending[n]

    def pending_count(self) -> int:
        """How many nonces are outstanding. Useful for testing."""
        with self._lock:
            self._evict_expired()
            return len(self._pending)


class RedisCache(ReplayCache):
    """
    Redis-backed replay cache.

    Safe for multi-process and multi-server deployments.
    Uses Redis SETNX (set if not exists) for atomic check-and-mark.
    Redis handles TTL expiry natively.

    Requires: pip install redis

    Usage:
        cache = RedisCache(url="redis://localhost:6379")
        # or with auth:
        cache = RedisCache(url="redis://:password@localhost:6379/0")
    """

    def __init__(self, url: str = "redis://localhost:6379", prefix: str = "agentid:jti:"):
        try:
            import redis
        except ImportError:
            raise ImportError(
                "Redis support requires the redis package.\n"
                "Install it with: pip install redis"
            )
        self._redis = redis.from_url(url, decode_responses=True)
        self._prefix = prefix

    def _key(self, jti: str) -> str:
        return f"{self._prefix}{jti}"

    def is_seen(self, jti: str) -> bool:
        return self._redis.exists(self._key(jti)) > 0

    def mark_seen(self, jti: str, ttl_seconds: int) -> None:
        self._redis.setex(self._key(jti), ttl_seconds, "1")

    def check_and_mark(self, jti: str, ttl_seconds: int) -> bool:
        """
        Atomic check-and-mark using Redis SETNX.
        SETNX sets the key only if it doesn't exist.
        Returns True (replay) if the key already existed.
        """
        key = self._key(jti)
        # SET key value EX ttl NX — atomic set-if-not-exists with expiry
        result = self._redis.set(key, "1", ex=ttl_seconds, nx=True)
        # result is None if key already existed (replay), True if newly set
        return result is None