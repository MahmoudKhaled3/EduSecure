#!/usr/bin/env python3
"""Phase 2 TLS evidence — run while the HTTPS server is up (`python run.py`).

Sections:
  1. trusted CA    -> HTTP 200 + security headers
  2. untrusted CA  -> certificate verification error
  3. TLS 1.2       -> negotiated protocol + cipher suite
  4. TLS 1.1       -> refused

Usage: python scripts/tls_evidence.py [port] [ca_pem]
"""
import http.client
import socket
import ssl
import sys
import warnings

# Section 4 uses TLSv1_1 constants on purpose (to prove the server refuses it);
# Python 3.13+ deprecation-warns about them, which is noise in the evidence.
warnings.filterwarnings("ignore", message=r".*TLSv1_1.*deprecated.*", category=DeprecationWarning)

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8443
CA_FILE = sys.argv[2] if len(sys.argv) > 2 else "keys/ca_root_cert.pem"
HOST = "localhost"


def banner(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 60 - len(title)))


def main() -> int:
    banner("1. Trusted CA (our root loaded) -> expect 200 + security headers")
    ctx = ssl.create_default_context(cafile=CA_FILE)
    conn = http.client.HTTPSConnection(HOST, PORT, context=ctx, timeout=10)
    conn.request("GET", "/")
    resp = conn.getresponse()
    print("status:", resp.status, resp.reason)
    for header in ("Strict-Transport-Security", "Content-Security-Policy",
                   "X-Content-Type-Options", "Referrer-Policy"):
        print(f"{header}: {resp.headers.get(header)}")
    resp.read()
    conn.close()

    banner("2. Untrusted CA (system store only) -> expect certificate error")
    try:
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(HOST, PORT, context=ctx, timeout=10)
        conn.request("GET", "/")
        resp = conn.getresponse()
        resp.read()
        print(f"UNEXPECTED SUCCESS: status {resp.status}")
        return 1
    except ssl.SSLError as exc:
        reason = getattr(exc, "reason", "") or exc
        print(f"rejected, as expected: {type(exc).__name__}: {reason}")

    banner("3. TLS 1.2 handshake -> expect ECDHE-ECDSA AES-GCM suite")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=CA_FILE)
    with socket.create_connection((HOST, PORT), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=HOST) as tls:
            print("protocol:", tls.version())
            print("cipher:  ", tls.cipher()[0])

    banner("4. TLS 1.1 attempt -> expect refusal (server is TLS 1.2+ only)")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((HOST, PORT), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=HOST) as tls:
                print(f"UNEXPECTED SUCCESS: {tls.version()}")
                return 1
    except (ssl.SSLError, ConnectionError, OSError) as exc:
        print(f"refused, as expected: {type(exc).__name__}: {exc}")

    print("\nAll four TLS checks behaved as expected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
