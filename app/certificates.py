"""Completion certificates (Phase 6).

Document shape:
  payload        = canonical-JSON dict (integers only — grades are ints)
  certificate_id = SHA-256 over the EXACT canonical payload bytes
  signature      = ECDSA-P256/SHA-256 (no pre-hash) over the canonical payload,
                   signed by the SIGNING LEAF key (never the TLS key, never the
                   Issuer private key)

Verification (verify_document) recomputes the id, checks the chain
signing leaf -> Issuer -> PINNED root (dates, pathlen, KeyUsage — the root
comes from the caller's pinned file, never from the envelope), and verifies
the signature. Any failure raises ValueError (generic).
"""
from __future__ import annotations

import hashlib
import secrets
import time

from cryptography import x509

from crypto import canonical, signing
from crypto.certs import verify_chain


def build_payload(student_username: str, student_id: int, course_id: int,
                  course_title: str, grade_value: int) -> dict:
    """Certificate payload — integers only, canonical-JSON friendly."""
    return {
        "type": "completion-certificate",
        "serial": secrets.token_hex(8),
        "student_name": student_username,
        "user_id": int(student_id),
        "course_id": int(course_id),
        "course_title": course_title,
        "grade": int(grade_value),  # integer grades only (no floats, ever)
        "issued_at": int(time.time()),
    }


def compute_id(payload: dict) -> str:
    """SHA-256 over the exact canonical payload bytes."""
    return hashlib.sha256(canonical.canonical_json(payload)).hexdigest()


def verify_document(payload: dict, certificate_id: str, signature_b64: str,
                    signing_cert_pem: bytes, issuer_cert_pem: bytes,
                    root_cert: x509.Certificate) -> None:
    """Verify a certificate document end to end; raises ValueError on any failure."""
    if compute_id(payload) != certificate_id:
        raise ValueError("certificate verification failed")
    signing_cert = x509.load_pem_x509_certificate(signing_cert_pem)
    issuer_cert = x509.load_pem_x509_certificate(issuer_cert_pem)
    # The deployed document leaf has digitalSignature and no EKU. TLS and
    # channel leaves have purpose-restricted EKUs and must never sign documents.
    try:
        ku = signing_cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise ValueError("certificate verification failed") from None
    if not ku.digital_signature or ku.key_cert_sign or ku.crl_sign:
        raise ValueError("certificate verification failed")
    try:
        signing_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        pass  # Document profile: no EKU; absence of BC likewise grants no CA authority.
    else:
        raise ValueError("certificate verification failed")
    # chain: signing leaf -> Issuer -> PINNED root (dates, pathlen, KeyUsage)
    verify_chain([signing_cert, issuer_cert], root_cert)
    signing.verify_bytes(signing_cert.public_key(),
                         canonical.canonical_json(payload), signature_b64)
