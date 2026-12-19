"""Phase 2 tests: HTTPS transport with our own PKI.

Hermetic: a throwaway PKI is generated in a temp dir and the real app is
served over a real TLS socket on an ephemeral port — same code path as
run.py (app.tls.build_ssl_context), no dependency on setup.py output.
"""
import http.client
import logging
import socket
import ssl
import threading

import pytest
from werkzeug.serving import make_server

from app import create_app
from app.config import Settings
from app.tls import build_ssl_context
from crypto import certs
from crypto.keys import write_private_pem

logging.getLogger("werkzeug").setLevel(logging.ERROR)


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("pki")
    root_key = certs.generate_ecdsa_key()
    root = certs.generate_root_ca(root_key, org="EduSecure", ou="Test")
    issuer_key = certs.generate_ecdsa_key()
    issuer = certs.generate_issuer(issuer_key, root, root_key, org="EduSecure", ou="Test")
    leaf_key = certs.generate_ecdsa_key()
    leaf = certs.generate_tls_leaf(leaf_key, issuer, issuer_key, org="EduSecure", ou="Test")

    (tmp / "root.pem").write_bytes(certs.cert_to_pem(root))
    chain = tmp / "chain.pem"
    chain.write_bytes(certs.cert_to_pem(leaf) + certs.cert_to_pem(issuer))
    leaf_key_pem = tmp / "leaf_key.pem"
    write_private_pem(leaf_key_pem, leaf_key)

    settings = Settings(
        root=tmp, host="127.0.0.1", port=0, keys_dir=tmp,
        database=tmp / "test.db", vault_dir=tmp / "vault",
        root_secret=b"\x01" * 32, master_key_passphrase="test-passphrase",
    )
    ctx = build_ssl_context(chain, leaf_key_pem)
    srv = make_server("127.0.0.1", 0, create_app(settings), threaded=True, ssl_context=ctx)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield {"host": "127.0.0.1", "port": port, "root_pem": str(tmp / "root.pem")}
    srv.shutdown()
    srv.server_close()


def test_trusted_ca_200_with_security_headers(server):
    ctx = ssl.create_default_context(cafile=server["root_pem"])
    conn = http.client.HTTPSConnection(server["host"], server["port"], context=ctx, timeout=10)
    conn.request("GET", "/")
    resp = conn.getresponse()
    body = resp.read()
    assert resp.status == 200
    assert resp.headers["Strict-Transport-Security"].startswith("max-age=")
    csp = resp.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert b"EduSecure" in body


def test_untrusted_ca_rejected(server):
    ctx = ssl.create_default_context()  # system trust store only: our CA is unknown
    conn = http.client.HTTPSConnection(server["host"], server["port"], context=ctx, timeout=10)
    with pytest.raises(ssl.SSLError):
        conn.request("GET", "/")
        conn.getresponse()


def test_tls12_negotiates_aead_suite(server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=server["root_pem"])
    with socket.create_connection((server["host"], server["port"]), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            assert tls.version() == "TLSv1.2"
            assert tls.cipher()[0] in {
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-ECDSA-CHACHA20-POLY1305",
            }


@pytest.mark.filterwarnings("ignore::DeprecationWarning")  # TLSv1_1 constants, used on purpose
def test_tls11_rejected(server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_1
    ctx.maximum_version = ssl.TLSVersion.TLSv1_1
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        raw = socket.create_connection((server["host"], server["port"]), timeout=10)
        try:
            ctx.wrap_socket(raw, server_hostname="localhost")
        finally:
            raw.close()
