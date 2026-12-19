#!/usr/bin/env python3
"""Run EduSecure over HTTPS (TLS 1.2+ with our own CA).

Usage: python run.py   (serves EDUSEC_HOST:EDUSEC_PORT from .env, default 127.0.0.1:8443)
Requires provisioning first: python setup.py
Note: Flask's built-in (werkzeug) server is used for this local project; a
production deployment would front the WSGI app with a hardened server
(see docs/limits_and_production.md).
"""
from app import create_app
from app.config import load_settings
from app.tls import build_ssl_context


def main() -> None:
    settings = load_settings()
    app = create_app(settings)
    context = build_ssl_context(
        settings.keys_dir / "tls_chain.pem",
        settings.keys_dir / "tls_leaf_key.pem",
    )
    print(f"EduSecure: https://{settings.host}:{settings.port} (TLS 1.2+, own CA)")
    app.run(host=settings.host, port=settings.port, ssl_context=context,
            debug=False, threaded=True)


if __name__ == "__main__":
    main()
