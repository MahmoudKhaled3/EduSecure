"""RSA-3072-OAEP (SHA-256, MGF1-SHA256) wrapping of per-record AES keys.

The master private key is an encrypted PKCS#8 PEM whose passphrase comes from
the EDUSEC_MASTER_KEY_PASSPHRASE env var (never hard-coded; file mode 600 —
see docs/key_plan.md). Only the wrapped key touches the database.

Status: implemented (Phase 4).
"""
from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def wrap_key(master_public_key: rsa.RSAPublicKey, aes_key: bytes) -> bytes:
    """Wrap a 256-bit record key under the master public key."""
    if len(aes_key) != 32:
        raise ValueError("record keys must be 256-bit")
    return master_public_key.encrypt(aes_key, _OAEP)


def unwrap_key(master_private_key: rsa.RSAPrivateKey, wrapped: bytes) -> bytes:
    """Unwrap a record key; raises ValueError on any decryption failure."""
    return master_private_key.decrypt(wrapped, _OAEP)
