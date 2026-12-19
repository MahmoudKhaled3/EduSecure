"""Phase 8 tests: the custom X25519 ECDHE channel — handshake, domain
separation, sequencing, reflection, tamper, session wiping, expiry, CLI.

Honest note (kept in the test docstring on purpose): there is no published
known-answer vector for OUR labelled HKDF construction (salt = client_nonce ||
server_nonce, info = "EduSecure-channel-v1 keys/..."). The HKDF-SHA256
primitive itself is pinned against RFC 5869 test case 1 in
test_phase1_crypto.py; here we pin determinism, label separation, and
sensitivity to every transcript element instead.

The fixture never writes the Issuer private key to disk — the channel leaf is
issued in memory at fixture time, exactly like production provisioning does
while the Issuer key is still held.
"""
import json
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from app import create_app
from app.certificates import verify_document
from app.config import Settings
from crypto import certs, channel, signing
from crypto.keys import write_private_pem

BASE = "https://localhost/"


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("p8")
    (tmp / "keys").mkdir()
    root_key = certs.generate_ecdsa_key()
    root = certs.generate_root_ca(root_key, org="EduSecure", ou="Test")
    issuer_key = certs.generate_ecdsa_key()  # IN MEMORY ONLY — never on disk
    issuer = certs.generate_issuer(issuer_key, root, root_key, org="EduSecure", ou="Test")
    channel_key = certs.generate_ecdsa_key()
    channel_cert = certs.generate_channel_leaf(channel_key, issuer, issuer_key, org="EduSecure", ou="Test")
    (tmp / "keys" / "ca_root_cert.pem").write_bytes(certs.cert_to_pem(root))
    (tmp / "keys" / "issuer_cert.pem").write_bytes(certs.cert_to_pem(issuer))
    (tmp / "keys" / "channel_leaf_cert.pem").write_bytes(certs.cert_to_pem(channel_cert))
    write_private_pem(tmp / "keys" / "channel_leaf_key.pem", channel_key)

    settings = Settings(
        root=tmp, host="127.0.0.1", port=0, keys_dir=tmp / "keys",
        database=tmp / "instance" / "test.db", vault_dir=tmp / "vault",
        root_secret=b"\x77" * 32, master_key_passphrase="p",
    )
    yield {
        "app": create_app(settings), "settings": settings,
        "root_pem": str(tmp / "keys" / "ca_root_cert.pem"),
        "root_cert": root,
        "issuer_pem": str(tmp / "keys" / "issuer_cert.pem"),
        "signing_pem": str(tmp / "keys" / "channel_leaf_cert.pem"),
        "issuer_key": issuer_key,
        "channel_key_obj": channel_key,
        "keys_dir": str(tmp / "keys"),
    }


@pytest.fixture()
def client(env):
    return env["app"].test_client()


# --- helpers -----------------------------------------------------------------


def handshake(env, client, client_pubkey=None):
    """Perform a handshake through the route; returns (resp_json, client_priv, client_pub, client_nonce)."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    import secrets as _secrets

    client_priv = X25519PrivateKey.generate()
    if client_pubkey is None:
        client_pubkey = client_priv.public_key().public_bytes_raw()
    client_nonce = _secrets.token_bytes(32)
    resp = client.post("/channel/handshake", json={
        "client_pubkey": channel.b64e(client_pubkey),
        "client_nonce": channel.b64e(client_nonce),
    })
    assert resp.status_code == 200
    return resp.get_json(), client_priv, client_pubkey, client_nonce


def verified_keys(env, response, client_priv, client_pub, client_nonce):
    return channel.verify_handshake(
        response, client_priv, client_pub, client_nonce, env["root_cert"]
    )


def send_record(client, session_id, direction_key, sequence, plaintext=b"hello"):
    nonce, ciphertext = channel.encrypt_record(direction_key, channel.DIRECTION_C2S,
                                               sequence, plaintext)
    return client.post("/channel/record", json={
        "session_id": session_id, "sequence": sequence,
        "nonce": channel.b64e(nonce), "ciphertext": channel.b64e(ciphertext),
    })


# --- handshake ------------------------------------------------------------------


def test_handshake_and_record_roundtrip(env, client):
    response, client_priv, client_pub, client_nonce = handshake(env, client)
    c2s, s2c = verified_keys(env, response, client_priv, client_pub, client_nonce)

    resp = send_record(client, response["session_id"], c2s, 1, b"hello channel")
    assert resp.status_code == 200
    reply = resp.get_json()
    plaintext = channel.decrypt_record(
        s2c, channel.DIRECTION_S2C, reply["sequence"],
        channel.b64d(reply["nonce"]), channel.b64d(reply["ciphertext"]),
    )
    assert b"hello channel" in plaintext


def test_handshake_rejects_all_zero_shared_secret(env, client):
    """An all-zero X25519 public key is a small-subgroup input; the shared
    secret comes out all-zero and the server must refuse the handshake."""
    resp = client.post("/channel/handshake", json={
        "client_pubkey": channel.b64e(b"\x00" * 32),
        "client_nonce": channel.b64e(b"\x11" * 32),
    })
    assert resp.status_code == 400
    with pytest.raises(ValueError):
        channel.check_shared_secret(b"\x00" * 32)


def test_channel_leaf_constraints_and_chain(env, client):
    response, _, _, _ = handshake(env, client)
    channel_cert = x509.load_pem_x509_certificate(response["signing_cert_pem"].encode("ascii"))
    issuer_cert = certs.load_cert_pem(env["issuer_pem"])
    assert not channel_cert.extensions.get_extension_for_class(
        x509.BasicConstraints).value.ca
    ku = channel_cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature and not ku.key_cert_sign
    from crypto.certs import CHANNEL_EKU_OID
    eku = channel_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert CHANNEL_EKU_OID in eku
    certs.verify_chain([channel_cert, issuer_cert], env["root_cert"])


def test_wrong_eku_leaf_rejected(env, client):
    """A leaf without the channel EKU (here: the receipts/certificates signing
    leaf) must fail the handshake verification."""
    # build a signing leaf (no channel EKU) signed by the in-memory issuer
    signing_key = certs.generate_ecdsa_key()
    signing_cert = certs.generate_signing_leaf(signing_key, certs.load_cert_pem(env["issuer_pem"]),
                                               env["issuer_key"], org="EduSecure", ou="Test")
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    import secrets as _secrets

    client_priv = X25519PrivateKey.generate()
    client_pub = client_priv.public_key().public_bytes_raw()
    client_nonce = _secrets.token_bytes(32)
    server_priv = channel.new_ephemeral()
    server_pub = channel.raw_public(server_priv)
    server_nonce = _secrets.token_bytes(32)
    signature = signing.sign_bytes(signing_key, channel.transcript(
        client_pub, server_pub, client_nonce, server_nonce))
    forged_response = {
        "server_pubkey": channel.b64e(server_pub),
        "server_nonce": channel.b64e(server_nonce),
        "signature": signature,
        "signing_cert_pem": certs.cert_to_pem(signing_cert).decode("ascii"),
        "issuer_cert_pem": Path(env["issuer_pem"]).read_text("ascii"),
    }
    with pytest.raises(ValueError):
        verified_keys(env, forged_response, client_priv, client_pub, client_nonce)


def test_expired_leaf_rejected(env, client):
    """A correctly signed but EXPIRED channel leaf fails the handshake."""
    issuer_cert = certs.load_cert_pem(env["issuer_pem"])
    expired_key = certs.generate_ecdsa_key()
    now = datetime.now(timezone.utc)
    expired_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expired Channel Leaf")]))
        .issuer_name(issuer_cert.subject)
        .public_key(expired_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now - timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([certs.CHANNEL_EKU_OID]), critical=False)
        .sign(env["issuer_key"], hashes.SHA256())
    )
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    import secrets as _secrets

    client_priv = X25519PrivateKey.generate()
    client_pub = client_priv.public_key().public_bytes_raw()
    client_nonce = _secrets.token_bytes(32)
    server_priv = channel.new_ephemeral()
    server_pub = channel.raw_public(server_priv)
    server_nonce = _secrets.token_bytes(32)
    signature = signing.sign_bytes(expired_key, channel.transcript(
        client_pub, server_pub, client_nonce, server_nonce))
    response = {
        "server_pubkey": channel.b64e(server_pub),
        "server_nonce": channel.b64e(server_nonce),
        "signature": signature,
        "signing_cert_pem": certs.cert_to_pem(expired_cert).decode("ascii"),
        "issuer_cert_pem": Path(env["issuer_pem"]).read_text("ascii"),
    }
    with pytest.raises(ValueError):
        verified_keys(env, response, client_priv, client_pub, client_nonce)


def test_wrong_root_rejected(env, client):
    """Same handshake, wrong pinned root -> verification fails (the root is
    the caller's pinned FILE, never a cert sent in the message)."""
    response, client_priv, client_pub, client_nonce = handshake(env, client)
    f_root_key = certs.generate_ecdsa_key()
    f_root = certs.generate_root_ca(f_root_key, org="ForeignCA", ou="Test")
    with pytest.raises(ValueError):
        channel.verify_handshake(response, client_priv, client_pub, client_nonce, f_root)


def test_transcript_substitution_rejected(env, client):
    """MITM swaps the client's X25519 key after the signature: the transcript
    no longer matches, so the signature check fails."""
    response, client_priv, client_pub, client_nonce = handshake(env, client)
    attacker_pub = channel.new_ephemeral().public_key().public_bytes_raw()
    with pytest.raises(ValueError):
        channel.verify_handshake(response, client_priv, attacker_pub, client_nonce,
                                 env["root_cert"])


# --- domain separation ---------------------------------------------------------


def test_channel_signature_is_not_a_receipt_signature(env):
    """A channel-transcript signature must not verify where receipts verify,
    and vice versa — different keys AND different signed bytes."""
    receipt_key = certs.generate_ecdsa_key()  # the receipts/certificates leaf, in memory
    receipt_cert = certs.generate_signing_leaf(receipt_key, certs.load_cert_pem(env["issuer_pem"]),
                                               env["issuer_key"], org="EduSecure", ou="Test")

    transcript = channel.transcript(b"\x01" * 32, b"\x02" * 32, b"\x03" * 32, b"\x04" * 32)
    channel_signature = signing.sign_bytes(env["channel_key_obj"], transcript)
    from crypto import canonical

    receipt_payload = {"type": "payment-receipt", "order_id": 1, "amount_piasters": 25000}
    receipt_signature = signing.sign_bytes(receipt_key, canonical.canonical_json(receipt_payload))

    # 1) channel signature over the transcript, checked where a receipt
    #    signature would be checked (receipts leaf key) -> fails
    with pytest.raises(ValueError):
        signing.verify_bytes(receipt_cert.public_key(), transcript, channel_signature)
    # 2) receipt-style signature (receipts leaf over canonical payload),
    #    presented as a channel handshake signature -> verify_handshake fails
    #    (the EKU check alone rejects the receipts leaf, and even swapping the
    #    leaf for the channel leaf would not validate the signature bytes)
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    import secrets as _secrets

    client_priv = X25519PrivateKey.generate()
    client_pub = client_priv.public_key().public_bytes_raw()
    client_nonce = _secrets.token_bytes(32)
    server_priv = channel.new_ephemeral()
    server_pub = channel.raw_public(server_priv)
    server_nonce = _secrets.token_bytes(32)
    forged_response = {
        "server_pubkey": channel.b64e(server_pub),
        "server_nonce": channel.b64e(server_nonce),
        "signature": receipt_signature,
        "signing_cert_pem": certs.cert_to_pem(receipt_cert).decode("ascii"),
        "issuer_cert_pem": Path(env["issuer_pem"]).read_text("ascii"),
    }
    with pytest.raises(ValueError):
        channel.verify_handshake(forged_response, client_priv, client_pub,
                                 client_nonce, env["root_cert"])
    # 3) the transcript PREFIX is load-bearing: without it, verification fails
    prefix_free = transcript[len(channel.TRANSCRIPT_PREFIX):]
    with pytest.raises(ValueError):
        signing.verify_bytes(env["channel_key_obj"].public_key(), prefix_free, channel_signature)


# --- records: sequencing, tamper, reflection, counters -------------------------------


def test_record_replay_and_out_of_order_rejected_with_wipe(env, client):
    response, client_priv, client_pub, client_nonce = handshake(env, client)
    c2s, _ = verified_keys(env, response, client_priv, client_pub, client_nonce)
    session_id = response["session_id"]

    resp1 = send_record(client, session_id, c2s, 1)
    assert resp1.status_code == 200
    # exact replay of record 1 -> rejected AND the session is wiped
    resp_replay = send_record(client, session_id, c2s, 1)
    assert resp_replay.status_code == 400
    resp_after = send_record(client, session_id, c2s, 2)
    assert resp_after.status_code == 400  # session no longer exists (fail closed)


def test_record_out_of_order_first(env, client):
    response, client_priv, client_pub, client_nonce = handshake(env, client)
    c2s, _ = verified_keys(env, response, client_priv, client_pub, client_nonce)
    session_id = response["session_id"]
    # jumping straight to sequence 2 (skipping 1) -> rejected, session wiped
    resp = send_record(client, session_id, c2s, 2)
    assert resp.status_code == 400
    resp = send_record(client, session_id, c2s, 1)
    assert resp.status_code == 400  # wiped


def test_record_tamper_rejected_and_wipes_session(env, client):
    response, client_priv, client_pub, client_nonce = handshake(env, client)
    c2s, _ = verified_keys(env, response, client_priv, client_pub, client_nonce)
    session_id = response["session_id"]
    nonce, ciphertext = channel.encrypt_record(c2s, channel.DIRECTION_C2S, 1, b"tamper me")
    bad = bytearray(ciphertext)
    bad[0] ^= 0x01
    resp = client.post("/channel/record", json={
        "session_id": session_id, "sequence": 1,
        "nonce": channel.b64e(nonce), "ciphertext": channel.b64e(bytes(bad)),
    })
    assert resp.status_code == 400
    resp = send_record(client, session_id, c2s, 2)  # session wiped -> rejected
    assert resp.status_code == 400


def test_record_reflection_rejected(env, client):
    """A client->server record must not be accepted in the server->client
    direction: different key AND different AAD (direction label)."""
    response, client_priv, client_pub, client_nonce = handshake(env, client)
    c2s, s2c = verified_keys(env, response, client_priv, client_pub, client_nonce)
    nonce, ciphertext = channel.encrypt_record(c2s, channel.DIRECTION_C2S, 1, b"reflected")
    with pytest.raises(Exception):
        channel.decrypt_record(s2c, channel.DIRECTION_S2C, 1, nonce, ciphertext)
    with pytest.raises(Exception):
        channel.decrypt_record(c2s, channel.DIRECTION_S2C, 1, nonce, ciphertext)  # direction swapped


def test_record_counter_nonces_never_repeat(env):
    key = channel.derive_keys(b"\x07" * 32, b"\x08" * 32, b"\x09" * 32)[0]
    nonces = {channel.record_nonce(i) for i in range(1, 1001)}
    assert len(nonces) == 1000  # strictly increasing counter -> no repeats
    assert all(len(n) == 12 for n in nonces)
    assert channel.record_nonce(1) == (1).to_bytes(12, "big")


def test_hkdf_label_and_salt_sensitivity():
    shared = b"\x0a" * 32
    cn, sn = b"\x0b" * 32, b"\x0c" * 32
    c2s1, s2c1 = channel.derive_keys(shared, cn, sn)
    c2s2, s2c2 = channel.derive_keys(shared, cn, sn)
    assert c2s1 == c2s2 and s2c1 == s2c2  # deterministic
    assert c2s1 != s2c1  # direction labels separate the keys
    c2s3, s2c3 = channel.derive_keys(shared, sn, cn)  # swapped salt halves
    assert (c2s3, s2c3) != (c2s1, s2c1)
    c2s4, _ = channel.derive_keys(b"\x0d" * 32, cn, sn)  # different shared secret
    assert c2s4 != c2s1


# --- session expiry + CSRF scope ------------------------------------------------------


def test_session_expiry_wipes_session(env, client):
    response, client_priv, client_pub, client_nonce = handshake(env, client)
    c2s, _ = verified_keys(env, response, client_priv, client_pub, client_nonce)
    session_id = response["session_id"]
    sessions = env["app"].extensions["channel_sessions"]["map"]
    sessions[session_id]["expires_at"] = time.time() - 1
    resp = send_record(client, session_id, c2s, 1)
    assert resp.status_code == 400
    assert session_id not in env["app"].extensions["channel_sessions"]["map"]


def test_channel_routes_csrf_exempt_but_other_posts_are_not(env, client):
    # a POST to /channel/* without any CSRF token reaches the handler (400 on
    # bad fields), NOT a 403 CSRF block:
    assert client.post("/channel/record", json={"session_id": "x"}).status_code == 400
    # everything else still requires CSRF:
    assert client.post("/logout", data={}).status_code == 403


# --- CLI over a real socket ------------------------------------------------------------


def test_channel_cli_end_to_end(env, tmp_path):
    from werkzeug.serving import make_server

    srv = make_server("127.0.0.1", 0, env["app"], threaded=True)
    port = srv.server_address[1]
    import threading

    thread = __import__("threading").Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        script = Path(__file__).resolve().parents[1] / "scripts" / "channel_client.py"
        proc = subprocess.run(
            [sys.executable, str(script), "--message", "phase 8 CLI", "--host",
             f"http://127.0.0.1:{port}", "--root", env["root_pem"]],
            capture_output=True, text=True,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "handshake verified" in proc.stdout
        assert "phase 8 CLI" in proc.stdout
        assert "RESULT: the custom channel worked end to end." in proc.stdout
    finally:
        srv.shutdown()
        srv.server_close()
