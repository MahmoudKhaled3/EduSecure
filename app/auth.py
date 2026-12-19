"""Session cookies (HMAC-SHA256 signed), CSRF tokens, and access-control guards.

Design (docs/algorithms.md rows 5-6, docs/key_plan.md "Cookie HMAC key"):

  cookie value = "<sid>|<expiry-epoch>.<base64url(HMAC-SHA256(cookie_key, payload))>"
  * cookie_key = HKDF(root_secret, label "cookie-session-v1") — RAM only;
  * the sid is checked against the DB `sessions` table (revocable; rotated on
    every login — old session ids are revoked immediately);
  * flags: HttpOnly + Secure + SameSite=Lax;
  * CSRF token per session = HMAC-SHA256(cookie_key, b"csrf|" + sid), verified
    with hmac.compare_digest; anonymous (pre-login) visitors get a signed
    random sid cookie so login/register forms are CSRF-protected too;
  * lockout: 5 consecutive failures lock the account AND the source IP for
    5 minutes; a successful login resets both counters.

Status: implemented (Phase 3).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from functools import wraps

from flask import abort, current_app, g, redirect, request, url_for

COOKIE_NAME = "edusec_session"
SESSION_TTL_SECONDS = 8 * 3600
LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 300


# --- cookie signing ---------------------------------------------------------


def _cookie_key() -> bytes:
    return current_app.extensions["cookie_key"]


def _mac(payload: bytes) -> str:
    digest = hmac.new(_cookie_key(), payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def make_cookie_value(sid: str, expiry_epoch: float) -> str:
    payload = f"{sid}|{int(expiry_epoch)}".encode("ascii")
    return f"{payload.decode('ascii')}.{_mac(payload)}"


def read_cookie_value(value: str | None) -> str | None:
    """Return the sid iff the MAC verifies (constant time) and it is unexpired.

    DB-side checks (revocation, user) are done by the caller.
    """
    if not value or not value.isascii() or value.count(".") != 1:
        return None
    payload, mac = value.rsplit(".", 1)
    expected = _mac(payload.encode("ascii"))
    if not hmac.compare_digest(mac.encode("ascii"), expected.encode("ascii")):
        return None
    sid, sep, expiry_text = payload.partition("|")
    if not sep or not expiry_text.isdigit():
        return None
    if int(expiry_text) < time.time():
        return None
    return sid


# --- CSRF -------------------------------------------------------------------


def csrf_token() -> str:
    sid = g.get("sid") or ""
    return hmac.new(_cookie_key(), b"csrf|" + sid.encode("ascii"), hashlib.sha256).hexdigest()


def csrf_valid(submitted: str | None) -> bool:
    sid = g.get("sid") or ""
    expected = hmac.new(_cookie_key(), b"csrf|" + sid.encode("ascii"), hashlib.sha256).hexdigest()
    if not isinstance(submitted, str) or not submitted.isascii():
        return False
    return hmac.compare_digest(submitted or "", expected)


# --- session lifecycle --------------------------------------------------------


def open_session(db, user_id: int, ip: str, *, reset_ip_failures: bool = True) -> str:
    """Create a fresh session, revoke the user's previous ones (rotation), and
    reset the per-account counter. Only a successful login resets the IP counter;
    registration passes reset_ip_failures=False."""
    now = time.time()
    sid = secrets.token_urlsafe(32)
    db.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0", (user_id,))
    db.execute(
        "INSERT INTO sessions (sid, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (sid, user_id, now, now + SESSION_TTL_SECONDS),
    )
    db.execute(
        "UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user_id,)
    )
    if reset_ip_failures:
        db.execute(
            "INSERT INTO ip_failures (ip, count, locked_until) VALUES (?, 0, 0) "
            "ON CONFLICT(ip) DO UPDATE SET count = 0, locked_until = 0",
            (ip,),
        )
    return sid


def register_failed_login(db, user, ip: str, now: float) -> None:
    """Count one failure per account AND per IP; lock both at the threshold."""
    if user is not None:
        db.execute(
            "UPDATE users SET failed_logins = failed_logins + 1, locked_until = CASE "
            "WHEN locked_until > ? THEN locked_until "
            "WHEN failed_logins + 1 >= ? THEN ? ELSE locked_until END WHERE id = ?",
            (now, LOCKOUT_THRESHOLD, now + LOCKOUT_SECONDS, user["id"]),
        )
    db.execute(
        "INSERT INTO ip_failures (ip, count, locked_until) VALUES (?, 1, 0) "
        "ON CONFLICT(ip) DO UPDATE SET count = ip_failures.count + 1, locked_until = CASE "
        "WHEN ip_failures.locked_until > ? THEN ip_failures.locked_until "
        "WHEN ip_failures.count + 1 >= ? THEN ? ELSE ip_failures.locked_until END",
        (ip, now, LOCKOUT_THRESHOLD, now + LOCKOUT_SECONDS),
    )


def apply_session_cookie(response, sid: str) -> None:
    response.set_cookie(
        COOKIE_NAME,
        make_cookie_value(sid, time.time() + SESSION_TTL_SECONDS),
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=True,
        samesite="Lax",
        path="/",
    )


def close_session(db, sid: str) -> None:
    db.execute("UPDATE sessions SET revoked = 1 WHERE sid = ?", (sid,))


# --- access-control guards ----------------------------------------------------


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def instructor_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login", next=request.path))
        if g.user["role"] != "instructor":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def safe_next_target(target: str | None) -> str:
    """Only same-site relative paths are accepted as post-login targets."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return "/"
