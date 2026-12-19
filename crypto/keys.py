"""Key/secret generation, HKDF subkey derivation, and PEM file helpers.

Key-separation rule (docs/key_plan.md): every purpose gets its own key.
Symmetric secrets (cookie HMAC, webhook HMAC) are derived from one 256-bit
root secret with HKDF-SHA256 and DISTINCT labels — the same label must never
be reused for two purposes.

Status: implemented (Phase 1). The app consumes derive_key() from Phase 3 on.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HKDF_SALT = b"EduSecure-HKDF-v1"
HKDF_PREFIX = b"edusecure/"

# Canonical label registry — add new labels here only, never inline a label.
LABEL_COOKIE_HMAC = "cookie-session-v1"
LABEL_WEBHOOK_HMAC = "webhook-v1"


def generate_root_secret(nbytes: int = 32) -> bytes:
    """256-bit random root secret (CSPRNG)."""
    return secrets.token_bytes(nbytes)


def derive_key(root_secret: bytes, label: str, length: int = 32) -> bytes:
    """Derive a purpose-specific subkey from the root secret via HKDF-SHA256.

    info = b"edusecure/" + label. Distinct labels yield independent keys.
    """
    if not label:
        raise ValueError("HKDF label required")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=HKDF_SALT,
        info=HKDF_PREFIX + label.encode("ascii"),
    )
    return hkdf.derive(root_secret)


def generate_rsa_master_key(bits: int = 3072) -> rsa.RSAPrivateKey:
    """RSA-3072 master keypair (wraps per-record AES keys)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def write_secret_file(path, data: bytes) -> None:
    """Write bytes and tighten permissions.

    POSIX: chmod 0600. Windows: os.chmod only toggles the read-only flag —
    the file inherits the user-profile NTFS ACL; see docs/key_plan.md.
    """
    p = Path(path)
    p.write_bytes(data)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def write_private_pem(path, key, passphrase: str | None = None) -> None:
    """Write a PKCS#8 PEM private key; encrypted when a passphrase is given."""
    if passphrase is not None:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()
    data = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption,
    )
    write_secret_file(path, data)


def write_public_pem(path, key) -> None:
    """Write a SubjectPublicKeyInfo PEM public key."""
    data = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    Path(path).write_bytes(data)


def load_private_pem(path, passphrase: str | None = None):
    """Load a PKCS#8 PEM private key (passphrase required if it is encrypted)."""
    password = passphrase.encode("utf-8") if passphrase is not None else None
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=password)


def load_public_pem(path):
    return serialization.load_pem_public_key(Path(path).read_bytes())
