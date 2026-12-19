"""Custom ECDHE channel endpoints (Phase 8) — academic demonstration of what
TLS provides; see crypto/channel.py for the protocol and honest framing.

Session handling: handshake state lives in app.extensions["channel_sessions"]
(expiry enforced, sessions wiped on ANY record failure — fail closed). These
endpoints are CSRF-exempt like /webhook: no cookie/session is involved and
authentication is the transcript signature + encrypted records.
"""
from __future__ import annotations

import secrets
import threading
import time

from cryptography.exceptions import InvalidTag
from flask import Blueprint, abort, current_app, jsonify, request

from .. import models  # noqa: F401  (keeps import symmetry with other routes)
from ..vault import channel_leaf_cert_pem, get_channel_key
from crypto import channel, signing

bp = Blueprint("channel", __name__)


def _sessions() -> dict:
    if "channel_sessions" not in current_app.extensions:
        current_app.extensions["channel_sessions"] = {"lock": threading.Lock(), "map": {}}
    return current_app.extensions["channel_sessions"]


@bp.post("/channel/handshake")
def handshake():
    data = request.get_json(silent=True) or {}
    try:
        client_pubkey = channel.b64d(data["client_pubkey"])
        client_nonce = channel.b64d(data["client_nonce"])
    except (KeyError, ValueError, TypeError):
        abort(400, description="invalid handshake fields")
    if len(client_pubkey) != channel.PUBKEY_LEN or len(client_nonce) != channel.NONCE_LEN:
        abort(400, description="handshake fields must be 32 bytes")

    server_private = channel.new_ephemeral()
    server_pubkey = channel.raw_public(server_private)
    server_nonce = secrets.token_bytes(channel.NONCE_LEN)
    try:
        shared = channel.shared_secret(server_private, client_pubkey)
        c2s_key, s2c_key = channel.derive_keys(shared, client_nonce, server_nonce)
    except ValueError:
        abort(400, description="key exchange rejected")  # includes all-zero secret

    session_id = secrets.token_urlsafe(32)
    store = _sessions()
    with store["lock"]:
        store["map"][session_id] = {
            "c2s": c2s_key, "s2c": s2c_key,
            "c2s_seq": 0, "s2c_seq": 0,
            "expires_at": time.time() + channel.SESSION_TTL_SECONDS,
        }

    signature = signing.sign_bytes(
        get_channel_key(current_app),
        channel.transcript(client_pubkey, server_pubkey, client_nonce, server_nonce),
    )
    return jsonify({
        "session_id": session_id,
        "server_pubkey": channel.b64e(server_pubkey),
        "server_nonce": channel.b64e(server_nonce),
        "signature": signature,
        "signing_cert_pem": channel_leaf_cert_pem(current_app).decode("ascii"),
        "issuer_cert_pem": _issuer_cert_pem().decode("ascii"),
    })


def _issuer_cert_pem() -> bytes:
    settings = current_app.config["EDUSEC"]
    return (settings.keys_dir / "issuer_cert.pem").read_bytes()


@bp.post("/channel/record")
def record():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        abort(400, description="invalid channel record")
    store = _sessions()
    session_id = data.get("session_id", "")
    if not isinstance(session_id, str):
        abort(400, description="invalid channel record")
    with store["lock"]:
        session = store["map"].get(session_id)
        if session is None:
            abort(400, description="invalid channel record")
        if session["expires_at"] <= time.time():
            store["map"].pop(session_id, None)  # expired -> wiped
            abort(400, description="invalid channel record")

        try:
            raw_sequence = data["sequence"]
            if isinstance(raw_sequence, float) and not raw_sequence.is_integer():
                raise ValueError("sequence must be integral")
            sequence = int(raw_sequence)
            nonce = channel.b64d(data["nonce"])
            ciphertext = channel.b64d(data["ciphertext"])
        except (KeyError, ValueError, TypeError):
            store["map"].pop(session_id, None)
            abort(400, description="invalid channel record")

        # strict sequencing: only the next expected client->server record
        if sequence != session["c2s_seq"] + 1:
            store["map"].pop(session_id, None)  # replay / duplicate / out-of-order -> wiped
            abort(400, description="invalid channel record")

        try:
            plaintext = channel.decrypt_record(
                session["c2s"], channel.DIRECTION_C2S, sequence, nonce, ciphertext
            )
        except (InvalidTag, ValueError):
            store["map"].pop(session_id, None)  # tampered record -> wiped (fail closed)
            abort(400, description="invalid channel record")

        session["c2s_seq"] = sequence
        reply = ("EduSecure channel OK: " + plaintext.decode("utf-8", "replace")).encode("utf-8")
        session["s2c_seq"] += 1
        reply_sequence = session["s2c_seq"]
        nonce2, ciphertext2 = channel.encrypt_record(
            session["s2c"], channel.DIRECTION_S2C, reply_sequence, reply
        )
    return jsonify({
        "session_id": session_id,
        "sequence": reply_sequence,
        "nonce": channel.b64e(nonce2),
        "ciphertext": channel.b64e(ciphertext2),
    })
