"""PBKDF2-HMAC-SHA256 password hashing and verification (Phase 3).

Stored format (versioned so iterations can be raised later):

    pbkdf2_sha256$600000$<b64 salt>$<b64 hash>

Parameters: 600,000 iterations, random 16-byte salt, 32-byte derived key
(NIST SP 800-132). Unknown usernames run a real dummy verification on unlocked
paths. Cold dummy initialization and lockout short-circuits have timing limits
documented in docs/REVIEW.md. Status: implemented (Phase 3).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

ALGORITHM = "pbkdf2_sha256"
ITERATIONS = 600_000
SALT_BYTES = 16
KEY_BYTES = 32

_dummy_encoded: str | None = None


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def hash_password(password: str) -> str:
    """Hash `password`; returns the versioned storage string."""
    salt = secrets.token_bytes(SALT_BYTES)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS, dklen=KEY_BYTES
    )
    return f"{ALGORITHM}${ITERATIONS}${_b64(salt)}${_b64(derived)}"


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time verification of `password` against a stored hash string."""
    try:
        algorithm, iterations_text, salt_b64, hash_b64 = encoded.split("$")
        iterations = int(iterations_text)
        if algorithm != ALGORITHM or iterations < 1:
            return False
        salt = _unb64(salt_b64)
        expected = _unb64(hash_b64)
        if len(salt) != SALT_BYTES or len(expected) != KEY_BYTES:
            return False
    except (ValueError, TypeError):
        return False
    try:
        derived = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations, dklen=KEY_BYTES
        )
    except (ValueError, OverflowError):
        return False
    return hmac.compare_digest(derived, expected)


def dummy_verify(password: str) -> None:
    """Run one real PBKDF2 verification against a throwaway stored hash.

    Used for unknown usernames so the failure path costs the same as a real
    verification. The dummy hash is not a secret (random salt+hash, generated
    lazily in memory; nothing about it authenticates anyone).
    """
    global _dummy_encoded
    if _dummy_encoded is None:
        _dummy_encoded = hash_password(secrets.token_urlsafe(18))
    verify_password(password, _dummy_encoded)
