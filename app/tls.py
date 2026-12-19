"""TLS server configuration: TLS 1.2+ only, AEAD cipher suites, own PKI.

Notes (docs/algorithms.md):
  * set_ciphers() governs TLS 1.2 and below; the restricted list keeps only
    AEAD ECDHE-ECDSA suites.
  * TLS 1.3 suites are governed by OpenSSL defaults (Python does not expose
    set_ciphersuites); TLS_AES_256_GCM_SHA384 is among them and is what a
    modern client negotiates.

Status: implemented (Phase 2).
"""
from __future__ import annotations

import ssl
from pathlib import Path

# TLS 1.2 AEAD suites with ephemeral ECDH and our ECDSA certificate.
TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-CHACHA20-POLY1305"
)


def build_ssl_context(cert_chain: Path, key_file: Path) -> ssl.SSLContext:
    """Server SSLContext: minimum TLS 1.2, AEAD suites, our leaf+issuer chain."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(TLS12_CIPHERS)
    context.load_cert_chain(certfile=str(cert_chain), keyfile=str(key_file))
    return context
