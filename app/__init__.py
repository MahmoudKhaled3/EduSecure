"""Flask application factory.

Implemented (Phases 2-7): security headers on every response — HSTS, strict CSP,
nosniff, referrer policy, frame options — and TLS 1.2+ serving via app/tls.py
and run.py; PBKDF2 password auth, per-account AND per-IP lockout, HMAC-signed
sessions with rotation, per-session CSRF (constant-time compare), roles and
server-side access control; AES-256-GCM encrypted storage with RSA-3072-OAEP
key wrapping and digest-before-release downloads; verified payment webhooks
with gateway_sim and ECDSA-signed receipts; completion certificates with a
public verify page; the public security page.
Phase 8 (optional, approved): custom X25519 ECDHE channel — see crypto/channel.py.
"""
from __future__ import annotations

import secrets
import time

from flask import Flask, abort, g, request

from . import auth, models
from .auth import COOKIE_NAME

# Sent on every response (docs/threat_model.md, TB1 mitigations).
SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


def _egp(piasters) -> str:
    """Integer piasters -> "250.00" (no floats anywhere in money handling)."""
    return f"{int(piasters) // 100}.{int(piasters) % 100:02d}"


def create_app(settings=None) -> Flask:
    """Application factory. `settings` defaults to load_settings() (from .env)."""
    app = Flask(__name__)
    if settings is None:
        from .config import load_settings

        settings = load_settings()
    app.config["EDUSEC"] = settings  # secrets: memory only, never rendered or logged

    from crypto import keys as crypto_keys

    app.extensions["cookie_key"] = crypto_keys.derive_key(
        settings.root_secret, crypto_keys.LABEL_COOKIE_HMAC
    )
    app.extensions["webhook_key"] = crypto_keys.derive_key(
        settings.root_secret, crypto_keys.LABEL_WEBHOOK_HMAC
    )

    models.init_db(settings.database)
    app.teardown_appcontext(models.close_db)
    app.add_template_filter(_egp, "egp")
    settings.vault_dir.mkdir(parents=True, exist_ok=True)
    app.config["MAX_UPLOAD_BYTES"] = 10 * 1024 * 1024  # upload size limit (Phase 4)

    @app.before_request
    def load_session_user():
        g.user = None
        g.sid = None
        g.fresh_session = False
        sid = auth.read_cookie_value(request.cookies.get(COOKIE_NAME))
        if sid:
            row = (
                models.get_db()
                .execute(
                    "SELECT u.id, u.username, u.role, s.sid, s.expires_at "
                    "FROM sessions s JOIN users u ON u.id = s.user_id "
                    "WHERE s.sid = ? AND s.revoked = 0",
                    (sid,),
                )
                .fetchone()
            )
            if row and row["expires_at"] > time.time():
                g.user = row
                g.sid = sid
                return None
            # Valid signed cookie but no live session row: keep the anonymous
            # pre-session sid (stable across requests so CSRF tokens match).
            g.sid = sid
            return None
        # No valid cookie at all: start a fresh anonymous pre-session.
        g.sid = secrets.token_urlsafe(16)
        g.fresh_session = True
        return None

    @app.before_request
    def csrf_protect():
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if request.path == "/webhook" or request.path.startswith("/channel/"):
                # /webhook: HMAC-verified payment events (Phase 5).
                # /channel: cookie-less CLI endpoints (Phase 8) — no browser
                # session exists to forge; authentication is the transcript
                # signature plus encrypted, sequenced records.
                return None
            if not auth.csrf_valid(request.form.get("csrf_token")):
                abort(403, description="CSRF validation failed")
        return None

    @app.after_request
    def finalize_response(response):
        if g.get("fresh_session"):
            response.set_cookie(
                COOKIE_NAME,
                auth.make_cookie_value(g.sid, time.time() + auth.SESSION_TTL_SECONDS),
                max_age=auth.SESSION_TTL_SECONDS,
                httponly=True,
                secure=True,
                samesite="Lax",
                path="/",
            )
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    app.context_processor(lambda: {"csrf_token": auth.csrf_token})

    from .routes.auth import bp as auth_bp
    from .routes.certificates import bp as certificates_bp
    from .routes.channel import bp as channel_bp
    from .routes.core import bp as core_bp
    from .routes.courses import bp as courses_bp
    from .routes.webhook import bp as webhook_bp

    app.register_blueprint(core_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(courses_bp)
    app.register_blueprint(webhook_bp)
    app.register_blueprint(certificates_bp)
    app.register_blueprint(channel_bp)
    return app
