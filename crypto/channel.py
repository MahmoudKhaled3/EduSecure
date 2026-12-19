"""Custom X25519 ECDHE channel (Phase 8) — ACADEMIC DEMONSTRATION.

Honest framing: this duplicates what TLS already provides (authenticated key
exchange + AEAD record layer). Production would rely on TLS only; this exists
so each cryptographic building block is demonstrated explicitly for the course.
docs/limits_and_production.md and docs/cryptanalysis.md carry the remaining-risk
discussion.

Protocol (docs/algorithms.md row 3):

  handshake
    client -> server: {"client_pubkey": b64(32B), "client_nonce": b64(32B)}
    server -> client: {"session_id", "server_pubkey", "server_nonce",
                       "signature", "signing_cert_pem", "issuer_cert_pem"}
    transcript = b"EduSecure-channel-v1\\x00" || client_pubkey || server_pubkey
                 || client_nonce || server_nonce     (fixed-length fields:
                 X25519 pubkeys are 32 bytes, nonces 32 bytes — unambiguous)
    the server signs the transcript with the dedicated CHANNEL leaf
    (ECDSA-P256/SHA-256, no pre-hash); the client verifies the chain
    channel-leaf -> Issuer -> PINNED root file (dates, pathlen, KU), the leaf's
    channel EKU + CA:FALSE, then the signature.

  key derivation
    HKDF-SHA256(salt = client_nonce || server_nonce, shared = X25519) with two
    DISTINCT info labels -> one AES-256-GCM key per direction.

  records
    counter-based 96-bit nonces (big-endian counter — never random, never
    repeating for a key); AAD = "EduSecure-channel-v1/record/<direction>/<seq>"
    (direction label AND sequence number in the AAD); strict sequencing —
    replayed, duplicated, out-of-order or reflected records are rejected;
    all-zero X25519 shared secrets are rejected (RFC 7748 small-subgroup input);
    sessions expire server-side and are wiped on ANY failure.

Key separation (docs/key_plan.md): the transcript is signed by the dedicated
CHANNEL leaf — NOT the offline Issuer CA key and NOT the receipts/certificates
signing leaf. The transcript prefix + fixed-length fields make a channel
signature unambiguous.

Status: implemented (Phase 8).
"""
from __future__ import annotations

import base64
import hmac

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto.certs import CHANNEL_EKU_OID, verify_chain

TRANSCRIPT_PREFIX = b"EduSecure-channel-v1\x00"
PUBKEY_LEN = 32
NONCE_LEN = 32
RECORD_NONCE_LEN = 12  # 96-bit, counter-based
SESSION_TTL_SECONDS = 300
DIRECTION_C2S = "client-to-server"
DIRECTION_S2C = "server-to-client"
INFO_C2S = b"EduSecure-channel-v1 keys/client-to-server"
INFO_S2C = b"EduSecure-channel-v1 keys/server-to-client"


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def new_ephemeral() -> X25519PrivateKey:
    """Fresh ephemeral X25519 keypair (one per handshake, never reused)."""
    return X25519PrivateKey.generate()


def raw_public(private_key: X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes_raw()


def check_shared_secret(secret: bytes) -> None:
    """Reject all-zero X25519 outputs (RFC 7748 small-subgroup input)."""
    if len(secret) != 32:
        raise ValueError("X25519 shared secret must be 32 bytes")
    if hmac.compare_digest(secret, b"\x00" * 32):
        raise ValueError("all-zero X25519 shared secret rejected")


def shared_secret(private_key: X25519PrivateKey, peer_pubkey: bytes) -> bytes:
    """X25519 shared secret with the all-zero rejection."""
    if len(peer_pubkey) != PUBKEY_LEN:
        raise ValueError("X25519 peer public key must be 32 bytes")
    secret = private_key.exchange(X25519PublicKey.from_public_bytes(peer_pubkey))
    check_shared_secret(secret)
    return secret


def transcript(client_pubkey: bytes, server_pubkey: bytes,
               client_nonce: bytes, server_nonce: bytes) -> bytes:
    """Domain-separated, fixed-length transcript — unambiguous to parse."""
    for value in (client_pubkey, server_pubkey, client_nonce, server_nonce):
        if len(value) != 32:  # X25519 pubkeys and nonces are all exactly 32 bytes
            raise ValueError("channel transcript fields must be 32 bytes")
    return TRANSCRIPT_PREFIX + client_pubkey + server_pubkey + client_nonce + server_nonce


def derive_keys(shared: bytes, client_nonce: bytes, server_nonce: bytes) -> tuple[bytes, bytes]:
    """Two independent AES-256-GCM keys (one per direction) via HKDF-SHA256
    with DISTINCT info labels; salt = client_nonce || server_nonce."""
    if len(shared) != 32 or len(client_nonce) != NONCE_LEN or len(server_nonce) != NONCE_LEN:
        raise ValueError("channel key derivation inputs have the wrong length")
    salt = client_nonce + server_nonce
    c2s = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO_C2S).derive(shared)
    s2c = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO_S2C).derive(shared)
    if hmac.compare_digest(c2s, s2c):  # labels must separate the directions
        raise ValueError("direction keys collided")
    return c2s, s2c


def record_nonce(sequence: int) -> bytes:
    """Counter-based 96-bit nonce — deterministic, never random, never repeats
    for a given key because the counter strictly increases."""
    if sequence < 1:
        raise ValueError("record sequence starts at 1")
    return sequence.to_bytes(RECORD_NONCE_LEN, "big")


def record_aad(direction: str, sequence: int) -> bytes:
    """AAD binds every record to its direction AND sequence number."""
    if direction not in (DIRECTION_C2S, DIRECTION_S2C):
        raise ValueError("unknown channel direction")
    if sequence < 1:
        raise ValueError("record sequence starts at 1")
    return f"EduSecure-channel-v1/record/{direction}/{sequence}".encode("ascii")


def encrypt_record(key: bytes, direction: str, sequence: int, plaintext: bytes):
    nonce = record_nonce(sequence)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, record_aad(direction, sequence))


def decrypt_record(key: bytes, direction: str, sequence: int, nonce: bytes, ciphertext: bytes) -> bytes:
    if nonce != record_nonce(sequence):
        raise ValueError("record nonce does not match the counter value")
    return AESGCM(key).decrypt(nonce, ciphertext, record_aad(direction, sequence))


def verify_handshake(response: dict, client_private_key: X25519PrivateKey,
                     client_pubkey: bytes, client_nonce: bytes, root_cert: x509.Certificate) -> tuple[bytes, bytes]:
    """Client-side handshake verification. Returns (c2s_key, s2c_key).

    Checks: chain channel-leaf -> Issuer -> PINNED root (dates, pathlen, KU);
    leaf EKU == channel OID; transcript signature over the domain-separated
    bytes with the channel leaf's public key; all-zero shared rejection."""
    server_pubkey = b64d(response["server_pubkey"])
    server_nonce = b64d(response["server_nonce"])
    channel_cert = x509.load_pem_x509_certificate(response["signing_cert_pem"].encode("ascii"))
    issuer_cert = x509.load_pem_x509_certificate(response["issuer_cert_pem"].encode("ascii"))

    verify_chain([channel_cert, issuer_cert], root_cert)
    try:
        eku = channel_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        raise ValueError("channel handshake verification failed") from None
    if CHANNEL_EKU_OID not in eku:
        raise ValueError("channel handshake verification failed")

    data = transcript(client_pubkey, server_pubkey, client_nonce, server_nonce)
    try:
        channel_cert.public_key().verify(
            b64d(response["signature"]), data, ec.ECDSA(hashes.SHA256())
        )
    except (InvalidSignature, ValueError, TypeError):
        raise ValueError("channel handshake verification failed") from None

    shared = shared_secret(client_private_key, server_pubkey)
    return derive_keys(shared, client_nonce, server_nonce)
