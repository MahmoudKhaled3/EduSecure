"""Vault helpers (Phase 4): random ciphertext filenames and the master key.

Vault files are named `<128-bit random hex>.bin` — never the user filename —
and the name is validated against that strict shape before any path is built,
so user input can never influence the storage location (path-traversal safe
by construction; the user-supplied name is metadata only).
"""
from __future__ import annotations

import re
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from flask import current_app

from crypto import keys as crypto_keys

_VAULT_NAME_RE = re.compile(r"^[0-9a-f]{32}\.bin$")


def new_vault_name() -> str:
    """Random 128-bit hex id + .bin — user filenames never touch the vault."""
    return secrets.token_hex(16) + ".bin"


def is_valid_vault_name(name: str | None) -> bool:
    return bool(name) and bool(_VAULT_NAME_RE.match(name))


def vault_path(settings, vault_name: str | None) -> Path:
    """Build the vault path for a server-generated name (rejects anything else)."""
    if not is_valid_vault_name(vault_name):
        raise ValueError("invalid vault name")
    base = Path(settings.vault_dir).resolve()
    path = (base / vault_name).resolve()
    if base not in path.parents:
        raise ValueError("vault path traversal rejected")
    return path


def get_master_private_key(app) -> rsa.RSAPrivateKey:
    """Load (and cache per app process) the RSA-3072 master private key.

    The PEM is encrypted; the passphrase comes from the environment only
    (Settings.master_key_passphrase <- EDUSEC_MASTER_KEY_PASSPHRASE).
    """
    if "master_private" not in app.extensions:
        settings = app.config["EDUSEC"]
        app.extensions["master_private"] = crypto_keys.load_private_pem(
            settings.keys_dir / "master_private.pem",
            settings.master_key_passphrase,
        )
    return app.extensions["master_private"]


def get_signing_key(app):
    """Load (and cache) the signing-leaf private key — signs receipts (Phase 5)
    and completion certificates (Phase 6). Key separation: this is a dedicated
    document-signing leaf issued by the Issuer CA; the Issuer PRIVATE key is
    never loaded at runtime (docs/key_plan.md)."""
    if "signing_key" not in app.extensions:
        settings = app.config["EDUSEC"]
        app.extensions["signing_key"] = crypto_keys.load_private_pem(
            settings.keys_dir / "signing_leaf_key.pem"
        )
    return app.extensions["signing_key"]


def signing_cert_pem(app) -> bytes:
    """The signing leaf certificate PEM (embedded in receipts/certificates so
    verifiers can check signing leaf -> Issuer -> pinned Root)."""
    settings = app.config["EDUSEC"]
    return (settings.keys_dir / "signing_leaf_cert.pem").read_bytes()


def get_channel_key(app):
    """Load (and cache) the channel-leaf private key — signs ECDHE channel
    handshakes (Phase 8). Third dedicated leaf; the Issuer private key stays
    offline and the receipts/certificates signing leaf is never reused."""
    if "channel_key" not in app.extensions:
        settings = app.config["EDUSEC"]
        app.extensions["channel_key"] = crypto_keys.load_private_pem(
            settings.keys_dir / "channel_leaf_key.pem"
        )
    return app.extensions["channel_key"]


def channel_leaf_cert_pem(app) -> bytes:
    """The channel leaf certificate PEM (sent in handshakes so clients can
    verify channel leaf -> Issuer -> pinned Root)."""
    settings = app.config["EDUSEC"]
    return (settings.keys_dir / "channel_leaf_cert.pem").read_bytes()


def issuer_cert_pem(app) -> bytes:
    """The issuer certificate PEM, embedded in receipts/certificates so any
    verifier can check the chain to the pinned root CA."""
    settings = app.config["EDUSEC"]
    return (settings.keys_dir / "issuer_cert.pem").read_bytes()
