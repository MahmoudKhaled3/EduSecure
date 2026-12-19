"""ECDSA P-256 signing over canonical JSON bytes.

Used for payment receipts (Phase 5) and completion certificates (Phase 6).
Signing key = the dedicated document-signing leaf (never a CA/TLS key).
Signs the EXACT canonical-JSON bytes via ec.ECDSA(hashes.SHA256()) — no
pre-hashing. The library manages ECDSA nonces; deterministic signing is not
enabled, so repeated signatures need not be identical.

Status: implemented (Phase 5).
"""
from __future__ import annotations

from base64 import b64decode, b64encode

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def sign_bytes(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> str:
    """Sign `data` with ECDSA-P256/SHA-256; returns the base64 signature."""
    signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    return b64encode(signature).decode("ascii")


def verify_bytes(public_key: ec.EllipticCurvePublicKey, data: bytes, signature_b64: str) -> None:
    """Verify a base64 ECDSA signature over `data`; raises ValueError on failure."""
    try:
        public_key.verify(b64decode(signature_b64), data, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("signature verification failed") from exc
