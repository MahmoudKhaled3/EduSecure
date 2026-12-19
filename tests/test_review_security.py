"""Review regressions, integrated one defect at a time.

The original draft is preserved outside collection in the review work folder.
Unsupported draft expectations are corrected explicitly below.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app.certificates import compute_id, verify_document
from crypto import canonical, certs, channel, signing
from test_phase3_auth import app, client, csrf_from, get, post, db_query
from test_phase8_channel import env, handshake, send_record


def test_unknown_logins_count_toward_ip_lockout(app, client):
    token = csrf_from(get(client, "/login"))
    for i in range(5):
        post(client, "/login", {"username": f"unknown{i}", "password": "bad",
                               "csrf_token": token}, ip="10.99.0.1")
    rows = db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip=?", ("10.99.0.1",))
    assert rows and rows[0][0] == 5 and rows[0][1] > time.time()
    # A valid account is also blocked at that IP; another source still works.
    from test_phase3_auth import make_user, login
    make_user(app, "reviewbuyer", "review-password")
    assert login(client, "reviewbuyer", "review-password", ip="10.99.0.1").status_code == 200
    assert login(client, "reviewbuyer", "review-password", ip="10.99.0.2").status_code == 302


def test_locked_account_failures_still_count_against_ip(app, client):
    from test_phase3_auth import make_user
    from app import models
    make_user(app, "lockedreview", "review-password")
    with app.app_context():
        db = models.get_db()
        db.execute("UPDATE users SET locked_until=? WHERE username=?",
                   (time.time() + 300, "lockedreview"))
        db.commit()
    token = csrf_from(get(client, "/login"))
    for _ in range(5):
        post(client, "/login", {"username": "lockedreview", "password": "bad",
                               "csrf_token": token}, ip="10.99.0.3")
    rows = db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip=?", ("10.99.0.3",))
    assert rows and rows[0][0] == 5 and rows[0][1] > time.time()


@pytest.mark.parametrize("purpose", ["channel", "tls"])
def test_document_rejects_other_leaf_purposes(env, purpose):
    issuer = certs.load_cert_pem(env["issuer_pem"])
    key = certs.generate_ecdsa_key()
    make = certs.generate_channel_leaf if purpose == "channel" else certs.generate_tls_leaf
    leaf = make(key, issuer, env["issuer_key"], org="EduSecure", ou="Test")
    payload = {"grade": 88}
    signature = signing.sign_bytes(key, canonical.canonical_json(payload))
    with pytest.raises(ValueError, match="^certificate verification failed$"):
        verify_document(payload, compute_id(payload), signature, certs.cert_to_pem(leaf),
                        certs.cert_to_pem(issuer), env["root_cert"])


@pytest.mark.parametrize("restriction", ["key_cert_sign", "crl_sign"])
def test_document_rejects_ca_key_usage_on_non_ca_leaf(env, restriction):
    issuer = certs.load_cert_pem(env["issuer_pem"])
    key = certs.generate_ecdsa_key()
    original = certs.generate_signing_leaf(key, issuer, env["issuer_key"], org="EduSecure", ou="Test")
    builder = (x509.CertificateBuilder().subject_name(original.subject).issuer_name(issuer.subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(original.not_valid_before_utc).not_valid_after(original.not_valid_after_utc))
    for ext in original.extensions:
        if isinstance(ext.value, x509.KeyUsage):
            value = x509.KeyUsage(digital_signature=True, content_commitment=False,
                                 key_encipherment=False, data_encipherment=False,
                                 key_agreement=False, key_cert_sign=restriction == "key_cert_sign",
                                 crl_sign=restriction == "crl_sign", encipher_only=False, decipher_only=False)
            builder = builder.add_extension(value, critical=True)
        else:
            builder = builder.add_extension(ext.value, ext.critical)
    leaf = builder.sign(env["issuer_key"], hashes.SHA256())
    payload = {"grade": 88}
    with pytest.raises(ValueError, match="^certificate verification failed$"):
        verify_document(payload, compute_id(payload), signing.sign_bytes(key, canonical.canonical_json(payload)),
                        certs.cert_to_pem(leaf), certs.cert_to_pem(issuer), env["root_cert"])


def test_chain_allows_non_ca_leaf_without_basic_constraints(env):
    """Corrected draft: absent BC grants no CA authority (RFC 5280 4.2.1.9)."""
    issuer = certs.load_cert_pem(env["issuer_pem"])
    key = certs.generate_ecdsa_key()
    leaf = certs.generate_signing_leaf(key, issuer, env["issuer_key"], org="EduSecure", ou="Test")
    builder = (x509.CertificateBuilder().subject_name(leaf.subject).issuer_name(issuer.subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(leaf.not_valid_before_utc).not_valid_after(leaf.not_valid_after_utc))
    for ext in leaf.extensions:
        if not isinstance(ext.value, x509.BasicConstraints):
            builder = builder.add_extension(ext.value, ext.critical)
    certs.verify_chain([builder.sign(env["issuer_key"], hashes.SHA256()), issuer], env["root_cert"])


def test_expired_abandoned_channel_rejected_on_use(env):
    """Corrected draft: expiry is checked on use, not an unspecified sweep trigger."""
    c = env["app"].test_client()
    response, private, public, nonce = handshake(env, c)
    c2s, _ = channel.verify_handshake(response, private, public, nonce, env["root_cert"])
    sessions = env["app"].extensions["channel_sessions"]["map"]
    sessions[response["session_id"]]["expires_at"] = time.time() - 1
    assert send_record(c, response["session_id"], c2s, 1).status_code == 400
    assert response["session_id"] not in sessions


@pytest.mark.parametrize("alias", [True, "1"])
def test_channel_exact_counter_alias_preserves_replay_rejection(env, alias):
    """Corrected draft: exact representations preserve sequence/AAD semantics."""
    c = env["app"].test_client()
    response, private, public, nonce = handshake(env, c)
    c2s, s2c = channel.verify_handshake(response, private, public, nonce, env["root_cert"])
    rn, ct = channel.encrypt_record(c2s, channel.DIRECTION_C2S, 1, b"hello")
    record = {"session_id": response["session_id"], "sequence": alias,
              "nonce": channel.b64e(rn), "ciphertext": channel.b64e(ct)}
    reply = c.post("/channel/record", json=record)
    assert reply.status_code == 200
    data = reply.get_json()
    assert channel.decrypt_record(s2c, channel.DIRECTION_S2C, data["sequence"],
                                  channel.b64d(data["nonce"]), channel.b64d(data["ciphertext"])) == b"EduSecure channel OK: hello"
    assert c.post("/channel/record", json=record).status_code == 400
    assert response["session_id"] not in env["app"].extensions["channel_sessions"]["map"]


def test_canonical_json_matches_spec_for_integer_key():
    """Corrected draft: the exact prescribed dumps recipe stringifies this key."""
    obj = {1: "ambiguous"}
    assert canonical.canonical_json(obj) == json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@pytest.mark.parametrize("bad", [1.5, float("inf"), float("nan")])
def test_channel_fractional_or_nonfinite_sequence_rejected_and_wipes(env, bad):
    c = env["app"].test_client()
    response, private, public, nonce = handshake(env, c)
    c2s, _ = channel.verify_handshake(response, private, public, nonce, env["root_cert"])
    rn, ct = channel.encrypt_record(c2s, channel.DIRECTION_C2S, 1, b"hello")
    r = c.post("/channel/record", json={"session_id": response["session_id"], "sequence": bad,
                                      "nonce": channel.b64e(rn), "ciphertext": channel.b64e(ct)})
    assert r.status_code == 400
    assert response["session_id"] not in env["app"].extensions["channel_sessions"]["map"]
    assert b"Traceback" not in r.data


def test_channel_integral_float_keeps_existing_behavior(env):
    c = env["app"].test_client()
    response, private, public, nonce = handshake(env, c)
    c2s, _ = channel.verify_handshake(response, private, public, nonce, env["root_cert"])
    rn, ct = channel.encrypt_record(c2s, channel.DIRECTION_C2S, 1, b"hello")
    assert c.post("/channel/record", json={"session_id": response["session_id"], "sequence": 1.0,
                                         "nonce": channel.b64e(rn), "ciphertext": channel.b64e(ct)}).status_code == 200


@pytest.mark.parametrize("token", ["\u00e9", "\u2603"])
def test_non_ascii_csrf_fails_closed(client, token, caplog):
    get(client, "/login")
    rejected = post(client, "/logout", {"csrf_token": token})
    assert rejected.status_code == 403
    assert rejected.data == post(client, "/logout", {"csrf_token": "bad-ascii-token"}).data
    assert b"Traceback" not in rejected.data
    assert not [record for record in caplog.records if record.levelno >= 40]


@pytest.mark.parametrize("value", ["\u00e9.abc", "abc.\u00e9"])
def test_non_ascii_cookie_fails_closed(client, value, caplog):
    client.set_cookie("edusec_session", value)
    rejected = get(client, "/dashboard")
    assert rejected.status_code == 302
    assert "/login" in rejected.headers["Location"]
    assert b"Traceback" not in rejected.data
    assert not [record for record in caplog.records if record.levelno >= 40]


@pytest.mark.parametrize("payload", [[1], {"session_id": []}, {"session_id": {}}, 12])
def test_channel_malformed_container_is_400(env, payload, caplog):
    c = env["app"].test_client()
    rejected = c.post("/channel/record", json=payload)
    assert rejected.status_code == 400
    assert rejected.data == c.post("/channel/record", json={"session_id": "unknown"}).data
    assert b"Traceback" not in rejected.data
    assert not [record for record in caplog.records if record.levelno >= 40]


def test_channel_malformed_base64_wipes_session(env, caplog):
    c = env["app"].test_client()
    response, *_ = handshake(env, c)
    rejected = c.post("/channel/record", json={"session_id": response["session_id"], "sequence": 1,
                                             "nonce": "\u2603", "ciphertext": "AA=="})
    assert rejected.status_code == 400
    assert response["session_id"] not in env["app"].extensions["channel_sessions"]["map"]
    assert not [record for record in caplog.records if record.levelno >= 40]


def _review_cli(path, root):
    return subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] /
                           "scripts/verify_certificate.py"), str(path), "--root", str(root)],
                          capture_output=True, text=True)


@pytest.mark.parametrize("bad", [12, None, [], {}])
def test_cli_malformed_envelope_returns_invalid(env, tmp_path, bad):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"certificate": {}, "certificate_id": compute_id({}),
                               "signature": "", "signing_cert_pem": bad, "issuer_cert_pem": ""}), encoding="utf-8")
    result = _review_cli(path, env["root_pem"])
    assert result.returncode == 1 and result.stdout == "INVALID: certificate verification failed.\n" and not result.stderr


def test_cli_invalid_json_generic(env, tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{private input detail", encoding="utf-8")
    result = _review_cli(path, env["root_pem"])
    assert result.returncode == 1 and result.stdout == "INVALID: certificate verification failed.\n" and not result.stderr


def test_cli_malformed_root_clean_usage_error(env, tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{}", encoding="utf-8")
    root = tmp_path / "bad-root.pem"
    root.write_text("invalid root", encoding="utf-8")
    result = _review_cli(path, root)
    assert result.returncode == 2 and result.stdout == "ERROR: cannot load pinned root.\n" and not result.stderr


def test_cli_signed_payload_missing_display_fields_invalid(env, tmp_path):
    issuer = certs.load_cert_pem(env["issuer_pem"])
    key = certs.generate_ecdsa_key()
    leaf = certs.generate_signing_leaf(key, issuer, env["issuer_key"], org="EduSecure", ou="Test")
    payload = {"grade": 88}
    path = tmp_path / "missing.json"
    path.write_text(json.dumps({"certificate": payload, "certificate_id": compute_id(payload),
                               "signature": signing.sign_bytes(key, canonical.canonical_json(payload)),
                               "signing_cert_pem": certs.cert_to_pem(leaf).decode("ascii"),
                               "issuer_cert_pem": certs.cert_to_pem(issuer).decode("ascii")}), encoding="utf-8")
    result = _review_cli(path, env["root_pem"])
    assert result.returncode == 1 and result.stdout == "INVALID: certificate verification failed.\n" and not result.stderr
