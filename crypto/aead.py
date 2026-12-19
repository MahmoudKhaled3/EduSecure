"""AES-256-GCM record encryption with AAD context binding.

Guarantees:
  * fresh random 96-bit nonce per encryption (os.urandom) — a key+nonce pair
    is never reused;
  * AAD binds ciphertext to its record context (e.g. b"file|id=17|course=3"
    or b"grade|student=42|course=3"), so moving ciphertext between records —
    or even replaying it with a different record context under the same key —
    fails the tag check;
  * decrypt raises cryptography.exceptions.InvalidTag on ANY mismatch.

Status: implemented (Phase 4).
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag  # noqa: F401 (re-exported for callers)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES = 12  # 96-bit
KEY_BYTES = 32    # 256-bit


def encrypt_record(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt `plaintext`; returns (nonce, ciphertext). Fresh nonce every call."""
    if len(key) != KEY_BYTES:
        raise ValueError("record keys must be 256-bit")
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_record(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Decrypt and verify; raises InvalidTag on any tamper/AAD/context mismatch."""
    if len(key) != KEY_BYTES:
        raise ValueError("record keys must be 256-bit")
    if len(nonce) != NONCE_BYTES:
        raise ValueError("nonce must be 96-bit")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
