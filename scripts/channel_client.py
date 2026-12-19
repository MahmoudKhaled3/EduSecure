#!/usr/bin/env python3
"""EduSecure custom ECDHE channel — CLI client (Phase 8, academic demo).

Connects to the running EduSecure server, performs the X25519 handshake,
verifies the server's channel leaf against the PINNED root file (chain, EKU,
KU, CA:FALSE), verifies the transcript signature, derives the two directional
AES-256-GCM keys, sends one encrypted record and decrypts the reply.

Usage:
    python scripts/channel_client.py --message "hello over my own channel" \
        [--host https://127.0.0.1:8443] [--root keys/ca_root_cert.pem]

Exit codes: 0 = handshake + record round trip succeeded, 1 = verification or
protocol failure, 2 = usage/transport error.

This channel duplicates TLS and exists as an academic demonstration;
production would rely on TLS only.
"""
from __future__ import annotations

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crypto import channel  # noqa: E402
from crypto.certs import cert_fingerprint, load_cert_pem  # noqa: E402


def post_json(url: str, payload: dict, context: ssl.SSLContext | None) -> tuple[int, dict]:
    # bandit B310 accepted-with-justification: the host is operator CLI input
    # (--host), scheme validated here before any open.
    if not url.startswith(("http://", "https://")):
        raise ValueError("host scheme must be http:// or https://")
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, context=context, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, {}


def main() -> int:
    parser = argparse.ArgumentParser(description="EduSecure ECDHE channel client (demo).")
    parser.add_argument("--message", default="hello over my own channel")
    parser.add_argument("--host", default="https://127.0.0.1:8443",
                        help="base URL of the EduSecure server")
    parser.add_argument("--root", default="keys/ca_root_cert.pem",
                        help="pinned Root CA certificate file")
    args = parser.parse_args()

    host = args.host.rstrip("/")
    if not host.startswith(("http://", "https://")):
        print("ERROR: --host scheme must be http:// or https://")
        return 2
    try:
        root_cert = load_cert_pem(args.root)
    except OSError as exc:
        print(f"ERROR: cannot read pinned root {args.root}: {exc}")
        return 2
    print(f"pinned root: {args.root} ({cert_fingerprint(root_cert)})")

    context = ssl.create_default_context(cafile=args.root) if host.startswith("https:") else None

    client_private = channel.new_ephemeral()
    client_pubkey = channel.raw_public(client_private)
    client_nonce = __import__("secrets").token_bytes(channel.NONCE_LEN)
    print(f"client ephemeral pubkey: {channel.b64e(client_pubkey)}")

    status, response = post_json(f"{host}/channel/handshake",
                                 {"client_pubkey": channel.b64e(client_pubkey),
                                  "client_nonce": channel.b64e(client_nonce)}, context)
    if status != 200:
        print(f"FAILED: handshake rejected (HTTP {status})")
        return 1

    try:
        c2s_key, s2c_key = channel.verify_handshake(
            response, client_private, client_pubkey, client_nonce, root_cert
        )
    except ValueError as exc:
        print(f"FAILED: {exc}")
        return 1
    print("handshake verified: chain channel leaf -> Issuer -> PINNED root; "
          "leaf EKU/KU/CA:FALSE ok; transcript signature ok; shared secret non-zero")
    print(f"keys derived (HKDF-SHA256, direction labels): "
          f"c2s={channel.b64e(c2s_key)[:12]}… s2c={channel.b64e(s2c_key)[:12]}…")

    sequence = 1
    nonce, ciphertext = channel.encrypt_record(c2s_key, channel.DIRECTION_C2S, sequence,
                                               args.message.encode("utf-8"))
    status, reply = post_json(f"{host}/channel/record",
                              {"session_id": response["session_id"], "sequence": sequence,
                               "nonce": channel.b64e(nonce), "ciphertext": channel.b64e(ciphertext)},
                              context)
    if status != 200:
        print(f"FAILED: record rejected (HTTP {status})")
        return 1
    try:
        plaintext = channel.decrypt_record(
            s2c_key, channel.DIRECTION_S2C, reply["sequence"],
            channel.b64d(reply["nonce"]), channel.b64d(reply["ciphertext"]),
        )
    except (ValueError, KeyError):
        print("FAILED: server reply failed record verification")
        return 1
    print(f"record round trip ok (seq {sequence} -> reply seq {reply['sequence']}): "
          f"{plaintext.decode('utf-8', 'replace')}")
    print("RESULT: the custom channel worked end to end.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
