"""Shared HMAC wire helpers for the app <-> gateway_sim channel (Phase 5).

Message authentication format (docs/algorithms.md row 7):

    signature = HMAC-SHA256(key, f"{timestamp}." + raw_body_bytes)

Headers: X-GW-Timestamp (unix epoch seconds), X-GW-Signature (hex digest).
BOTH sides verify over the RAW bytes BEFORE parsing any JSON — the app for
incoming webhooks, gateway_sim for incoming API calls. Used by both processes;
the key is the derived webhook key (label "webhook-v1") that gateway_sim
receives directly — it never sees the root secret.

Status: implemented (Phase 5).
"""
from __future__ import annotations

import hashlib
import hmac
import time

TIMESTAMP_WINDOW_SECONDS = 300  # reject too old AND too far in the future


def sign_message(key: bytes, timestamp: str, body: bytes) -> str:
    """HMAC-SHA256 over f"{timestamp}." + raw bytes; returns hex digest."""
    mac = hmac.new(key, timestamp.encode("ascii") + b"." + body, hashlib.sha256)
    return mac.hexdigest()


def verify_message(key: bytes, timestamp: str, body: bytes, signature_hex: str) -> bool:
    """Constant-time verification over the RAW bytes. Malformed signatures fail."""
    if not timestamp or not signature_hex:
        return False
    try:
        provided = bytes.fromhex(signature_hex)
        timestamp_bytes = timestamp.encode("ascii")
    except ValueError:
        return False
    expected = hmac.new(key, timestamp_bytes + b"." + body, hashlib.sha256).digest()
    return hmac.compare_digest(expected, provided)


def timestamp_fresh(timestamp: str, now: float | None = None) -> bool:
    """True iff `timestamp` is numeric and within ±TIMESTAMP_WINDOW_SECONDS of now
    (rejects both replayed-old and suspiciously-future timestamps)."""
    if not timestamp or not timestamp.isascii() or not timestamp.isdigit():
        return False
    if now is None:
        now = time.time()
    try:
        return abs(now - int(timestamp)) <= TIMESTAMP_WINDOW_SECONDS
    except (ValueError, OverflowError):
        return False


def headers_for(key: bytes, timestamp: str, body: bytes) -> dict:
    """Build the X-GW-* header set for an outgoing signed request."""
    return {
        "X-GW-Timestamp": timestamp,
        "X-GW-Signature": sign_message(key, timestamp, body),
        "Content-Type": "application/json",
    }
