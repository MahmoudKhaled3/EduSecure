"""Phase 6 tests: completion certificates — canonical JSON + ECDSA-P256/SHA256
(no pre-hash) signed by the dedicated SIGNING LEAF; certificate_id = SHA-256
over the canonical payload; public verify page whose chain check runs against
the PINNED root FILE (dates, pathlen, KeyUsage); tamper and wrong-CA
rejection; Jinja autoescaping; enrollment/grade/ownership gates; integer
grades only.

The fixture deliberately NEVER writes the Issuer private key to disk —
receipts and certificates must work without it at runtime.
"""
import json
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from app import create_app
from app.certificates import build_payload, compute_id, verify_document
from app.config import Settings
from crypto import canonical, certs, signing
from crypto.keys import write_private_pem
from tests.test_phase3_auth import BASE, csrf_from, db_query, get, post
from tests.test_phase4_storage import ensure_course, ensure_login, enroll_db


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("p6")
    (tmp / "keys").mkdir()
    root_key = certs.generate_ecdsa_key()
    root = certs.generate_root_ca(root_key, org="EduSecure", ou="Test")
    issuer_key = certs.generate_ecdsa_key()  # IN MEMORY ONLY — never written to disk
    issuer = certs.generate_issuer(issuer_key, root, root_key, org="EduSecure", ou="Test")
    signing_key = certs.generate_ecdsa_key()
    signing_cert = certs.generate_signing_leaf(signing_key, issuer, issuer_key, org="EduSecure", ou="Test")
    (tmp / "keys" / "ca_root_cert.pem").write_bytes(certs.cert_to_pem(root))
    (tmp / "keys" / "issuer_cert.pem").write_bytes(certs.cert_to_pem(issuer))
    (tmp / "keys" / "signing_leaf_cert.pem").write_bytes(certs.cert_to_pem(signing_cert))
    write_private_pem(tmp / "keys" / "signing_leaf_key.pem", signing_key)
    # the grade-encryption path needs the master RSA key (records are read back
    # for the "requires a grade" and certificate-payload flows)
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_module

    from crypto.keys import write_public_pem

    master = rsa_module.generate_private_key(public_exponent=65537, key_size=3072)
    write_private_pem(tmp / "keys" / "master_private.pem", master, passphrase="p")
    write_public_pem(tmp / "keys" / "master_public.pem", master)

    settings = Settings(
        root=tmp, host="127.0.0.1", port=0, keys_dir=tmp / "keys",
        database=tmp / "instance" / "test.db", vault_dir=tmp / "vault",
        root_secret=b"\x66" * 32, master_key_passphrase="p",
    )
    yield {
        "app": create_app(settings), "settings": settings,
        "root_pem": str(tmp / "keys" / "ca_root_cert.pem"),
        "issuer_pem": str(tmp / "keys" / "issuer_cert.pem"),
        "signing_pem": str(tmp / "keys" / "signing_leaf_cert.pem"),
        "keys_dir": str(tmp / "keys"),
        "issuer_key": issuer_key,      # in-memory handle for building test chains
        "root_key": root_key,
        "signing_key_obj": signing_key,
    }


@pytest.fixture()
def client(env):
    return env["app"].test_client()


# --- helpers -----------------------------------------------------------------


def set_grade(env, client, course_id, username, grade):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    token = csrf_from(get(client, f"/courses/{course_id}/roster"))
    return post(client, f"/courses/{course_id}/grade",
                {"username": username, "grade": grade, "csrf_token": token})


def issue_certificate(client, course_id):
    token = csrf_from(get(client, f"/courses/{course_id}"))
    return post(client, f"/courses/{course_id}/certificate", {"csrf_token": token})


def cert_row(env, course_id, username):
    rows = db_query(
        env["app"],
        "SELECT * FROM certificates WHERE course_id = ? AND "
        "student_id = (SELECT id FROM users WHERE username = ?)",
        (course_id, username),
    )
    return rows[0]


# --- issuance and verification --------------------------------------------------


def test_certificate_issued_and_verifies(env, client):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    course_id = ensure_course(env["app"], "Phase6 cert course", "teacher6")
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")
    enroll_db(env["app"], "stud6a", course_id)
    set_grade(env, client, course_id, "stud6a", 92)
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")  # set_grade re-logged in as the instructor

    resp = issue_certificate(client, course_id)
    assert resp.status_code == 302
    certificate_id = resp.headers["Location"].rstrip("/").rsplit("/", 1)[1]

    page = get(client, f"/verify/{certificate_id}")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert 'class="ok"' in body and "VALID" in body  # ok-banner, not INVALID
    assert "stud6a" in body and "92" in body and "Phase6 cert course" in body

    # id recomputation + signature with the signing leaf's public key
    row = cert_row(env, course_id, "stud6a")
    payload = json.loads(row[4])
    assert row[1] == compute_id(payload)
    signing_cert = certs.load_cert_pem(env["signing_pem"])
    signing.verify_bytes(signing_cert.public_key(),
                         canonical.canonical_json(payload), row[5])
    # the signing leaf chains to the pinned root through the Issuer
    issuer_cert = certs.load_cert_pem(env["issuer_pem"])
    root_cert = certs.load_cert_pem(env["root_pem"])
    certs.verify_chain([signing_cert, issuer_cert], root_cert)

    # course page shows the owner their download/verify links
    course_page = get(client, f"/courses/{course_id}")
    assert f"/verify/{certificate_id}" in course_page.get_data(as_text=True)
    assert "download" in course_page.get_data(as_text=True)


def test_certificate_download_is_owner_only_document(env, client):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    course_id = ensure_course(env["app"], "Phase6 owner course", "teacher6")
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")
    enroll_db(env["app"], "stud6a", course_id)
    set_grade(env, client, course_id, "stud6a", 88)
    issue_certificate(client, course_id)

    # another enrolled student (no grade, no cert) gets nothing of stud6a's
    ensure_login(env["app"], client, "stud6b", "stud6b-pass-1")
    enroll_db(env["app"], "stud6b", course_id)
    page_b = get(client, f"/courses/{course_id}").get_data(as_text=True)
    assert "/verify/" not in page_b  # A's certificate link never appears for B
    resp = get(client, f"/courses/{course_id}/certificate/download")
    assert resp.status_code == 404  # B has no certificate of their own


def test_certificate_requires_enrollment(env, client):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    course_id = ensure_course(env["app"], "Phase6 enroll-gate course", "teacher6")
    ensure_login(env["app"], client, "outsider6", "outsider6-pass-1")
    resp = issue_certificate(client, course_id)
    assert resp.status_code == 403


def test_certificate_requires_grade(env, client):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    course_id = ensure_course(env["app"], "Phase6 grade-gate course", "teacher6")
    ensure_login(env["app"], client, "stud6c", "stud6c-pass-1")
    enroll_db(env["app"], "stud6c", course_id)
    resp = issue_certificate(client, course_id)
    assert resp.status_code == 400


def test_grade_must_be_integer(env, client):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    course_id = ensure_course(env["app"], "Phase6 int course", "teacher6")
    ensure_login(env["app"], client, "stud6d", "stud6d-pass-1")
    enroll_db(env["app"], "stud6d", course_id)
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    for bad in ("88.5", "abc", ""):
        token = csrf_from(get(client, f"/courses/{course_id}/roster"))
        resp = post(client, f"/courses/{course_id}/grade",
                    {"username": "stud6d", "grade": bad, "csrf_token": token})
        assert resp.status_code == 400


# --- tamper and wrong-CA rejection ----------------------------------------------


def test_verify_page_tamper_fails(env, client):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    course_id = ensure_course(env["app"], "Phase6 tamper course", "teacher6")
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")
    enroll_db(env["app"], "stud6a", course_id)
    set_grade(env, client, course_id, "stud6a", 91)
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")  # back to the student session
    resp = issue_certificate(client, course_id)
    certificate_id = resp.headers["Location"].rstrip("/").rsplit("/", 1)[1]
    assert 'class="ok"' in get(client, f"/verify/{certificate_id}").get_data(as_text=True)

    # (a) edited payload, id NOT updated -> id check fails
    row = cert_row(env, course_id, "stud6a")
    payload = json.loads(row[4])
    payload["grade"] = 99
    conn = sqlite3.connect(env["app"].config["EDUSEC"].database)
    try:
        conn.execute("UPDATE certificates SET payload = ? WHERE certificate_id = ?",
                     (canonical.canonical_json(payload).decode("utf-8"), certificate_id))
        conn.commit()
    finally:
        conn.close()
    assert 'class="error"' in get(client, f"/verify/{certificate_id}").get_data(as_text=True)

    # (b) edited payload AND recomputed id -> signature check fails
    tampered_id = compute_id(payload)
    conn = sqlite3.connect(env["app"].config["EDUSEC"].database)
    try:
        conn.execute("UPDATE certificates SET certificate_id = ? WHERE certificate_id = ?",
                     (tampered_id, certificate_id))
        conn.commit()
    finally:
        conn.close()
    body = get(client, f"/verify/{tampered_id}").get_data(as_text=True)
    assert 'class="error"' in body and 'class="ok"' not in body


def test_verify_page_wrong_ca_fails(env, client):
    """A certificate produced by a COMPLETE foreign chain (foreign root ->
    foreign issuer -> foreign signing leaf) fails the chain check against our
    pinned root; the same document verifies when the caller pins THAT root —
    proving the trust anchor comes from the pinned root file, not the envelope."""
    f_root_key = certs.generate_ecdsa_key()
    f_root = certs.generate_root_ca(f_root_key, org="ForeignCA", ou="Test")
    f_issuer_key = certs.generate_ecdsa_key()
    f_issuer = certs.generate_issuer(f_issuer_key, f_root, f_root_key, org="ForeignCA", ou="Test")
    f_signing_key = certs.generate_ecdsa_key()
    f_signing = certs.generate_signing_leaf(f_signing_key, f_issuer, f_issuer_key, org="ForeignCA", ou="Test")

    payload = build_payload("stud6a", 1, 999, "Foreign Course", 77)
    certificate_id = compute_id(payload)
    signature = signing.sign_bytes(f_signing_key, canonical.canonical_json(payload))

    # unit level: our verifier with OUR root rejects the foreign chain
    with pytest.raises(ValueError):
        verify_document(payload, certificate_id, signature,
                        certs.cert_to_pem(f_signing), certs.cert_to_pem(f_issuer),
                        certs.load_cert_pem(env["root_pem"]))
    # and with the FOREIGN root pinned it would verify (root is the caller's anchor)
    verify_document(payload, certificate_id, signature,
                    certs.cert_to_pem(f_signing), certs.cert_to_pem(f_issuer),
                    f_root)

    # route level: store the foreign-signed document; the public page rejects it
    conn = sqlite3.connect(env["app"].config["EDUSEC"].database)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO certificates (certificate_id, student_id, course_id, "
            "payload, signature, signing_cert_pem, issuer_cert_pem, created_at) "
            "VALUES (?, 1, 999, ?, ?, ?, ?, ?)",
            (certificate_id, canonical.canonical_json(payload).decode("utf-8"), signature,
             certs.cert_to_pem(f_signing).decode("ascii"),
             certs.cert_to_pem(f_issuer).decode("ascii"), time.time()),
        )
        conn.commit()
    finally:
        conn.close()
    body = get(client, f"/verify/{certificate_id}").get_data(as_text=True)
    assert 'class="error"' in body and 'class="ok"' not in body


# --- chain hardening (dates, pathlen, KeyUsage) ------------------------------------


def _leaf_with_ku(issuer_key, issuer_cert, *, digital_signature, include_ku):
    key = certs.generate_ecdsa_key()
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KU Probe Leaf")]))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if include_ku:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=digital_signature, content_commitment=False,
                key_encipherment=not digital_signature, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    return builder.sign(issuer_key, hashes.SHA256())


def test_chain_ku_enforced(env):
    issuer_cert = certs.load_cert_pem(env["issuer_pem"])
    root_cert = certs.load_cert_pem(env["root_pem"])
    # the real signing leaf passes
    signing_cert = certs.load_cert_pem(env["signing_pem"])
    certs.verify_chain([signing_cert, issuer_cert], root_cert)
    # a leaf without digitalSignature KU is rejected
    no_ds = _leaf_with_ku(env["issuer_key"], issuer_cert, digital_signature=False, include_ku=True)
    with pytest.raises(ValueError):
        certs.verify_chain([no_ds, issuer_cert], root_cert)
    # a leaf with NO KU extension at all is rejected
    no_ku = _leaf_with_ku(env["issuer_key"], issuer_cert, digital_signature=False, include_ku=False)
    with pytest.raises(ValueError):
        certs.verify_chain([no_ku, issuer_cert], root_cert)


def test_signing_leaf_constraints(env):
    signing_cert = certs.load_cert_pem(env["signing_pem"])
    bc_ext = signing_cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc_ext.critical and not bc_ext.value.ca
    ku_ext = signing_cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku_ext.critical and ku_ext.value.digital_signature
    assert not ku_ext.value.key_cert_sign  # it must never act as a CA
    from cryptography.x509.oid import ExtendedKeyUsageOID
    with pytest.raises(x509.ExtensionNotFound):
        signing_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)  # not a TLS cert
    with pytest.raises(x509.ExtensionNotFound):
        signing_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)


def test_issuer_private_key_not_needed_at_runtime(env):
    # the fixture never wrote it, and receipts/certificates still work
    assert not os.path.exists(os.path.join(env["keys_dir"], "issuer_key.pem"))
    assert "issuer_key" not in env["app"].extensions


# --- autoescaping on the public verify page -----------------------------------------


def test_verify_page_escapes_script_in_course_title(env, client):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    evil_title = 'Course <script>alert(1)</script>'
    course_id = ensure_course(env["app"], evil_title, "teacher6")
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")
    enroll_db(env["app"], "stud6a", course_id)
    set_grade(env, client, course_id, "stud6a", 90)
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")  # back to the student session
    resp = issue_certificate(client, course_id)
    certificate_id = resp.headers["Location"].rstrip("/").rsplit("/", 1)[1]
    body = get(client, f"/verify/{certificate_id}").get_data(as_text=True)
    assert "<script>" not in body  # raw script never rendered
    assert "&lt;script&gt;" in body  # Jinja autoescaping did its job
    assert "alert(1)" in body  # the TEXT content is still visible, escaped


def test_verify_page_escapes_script_in_student_name(env, client):
    """Craft a fully VALID certificate whose student_name carries a script tag
    (inserted directly); the public page must still escape it."""
    payload = build_payload("<script>alert(1)</script>", 42, 424242, "Escape Course", 85)
    certificate_id = compute_id(payload)
    signature = signing.sign_bytes(env["signing_key_obj"], canonical.canonical_json(payload))
    conn = sqlite3.connect(env["app"].config["EDUSEC"].database)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO certificates (certificate_id, student_id, course_id, "
            "payload, signature, signing_cert_pem, issuer_cert_pem, created_at) "
            "VALUES (?, 42, 424242, ?, ?, ?, ?, ?)",
            (certificate_id, canonical.canonical_json(payload).decode("utf-8"), signature,
             (env["app"].config["EDUSEC"].keys_dir / "signing_leaf_cert.pem").read_text("ascii"),
             (env["app"].config["EDUSEC"].keys_dir / "issuer_cert.pem").read_text("ascii"),
             time.time()),
        )
        conn.commit()
    finally:
        conn.close()
    body = get(client, f"/verify/{certificate_id}").get_data(as_text=True)
    assert 'class="ok"' in body  # the document itself is cryptographically sound
    assert "<script>" not in body
    assert "&lt;script&gt;" in body


# --- offline verification CLI (Phase 7) ---------------------------------------------


def _run_cli(*args):
    import subprocess
    import sys
    from pathlib import Path

    script = Path(__file__).resolve().parents[1] / "scripts" / "verify_certificate.py"
    return subprocess.run([sys.executable, str(script), *args],
                          capture_output=True, text=True)


def test_verify_certificate_cli_valid_tampered_wrong_ca(env, client, tmp_path):
    ensure_login(env["app"], client, "teacher6", "teacher6-pass-1", role="instructor")
    course_id = ensure_course(env["app"], "Phase6 cli course", "teacher6")
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")
    enroll_db(env["app"], "stud6a", course_id)
    set_grade(env, client, course_id, "stud6a", 84)
    ensure_login(env["app"], client, "stud6a", "stud6a-pass-1")
    issue_certificate(client, course_id)
    resp = get(client, f"/courses/{course_id}/certificate/download")
    assert resp.status_code == 200
    envelope = json.loads(resp.get_data(as_text=True))

    cert_path = tmp_path / "cert.json"
    cert_path.write_text(json.dumps(envelope), encoding="utf-8")
    proc = _run_cli(str(cert_path), "--root", env["root_pem"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "VALID" in proc.stdout and "stud6a" in proc.stdout and "84" in proc.stdout

    # tamper: grade edited -> hash + signature fail
    tampered = json.loads(json.dumps(envelope))
    tampered["certificate"]["grade"] = 99
    bad = tmp_path / "tampered.json"
    bad.write_text(json.dumps(tampered), encoding="utf-8")
    proc = _run_cli(str(bad), "--root", env["root_pem"])
    assert proc.returncode == 1
    assert "INVALID" in proc.stdout

    # wrong CA: complete foreign chain -> chain check fails against our pinned root
    f_root_key = certs.generate_ecdsa_key()
    f_root = certs.generate_root_ca(f_root_key, org="ForeignCA", ou="Test")
    f_issuer_key = certs.generate_ecdsa_key()
    f_issuer = certs.generate_issuer(f_issuer_key, f_root, f_root_key, org="ForeignCA", ou="Test")
    f_signing_key = certs.generate_ecdsa_key()
    f_signing = certs.generate_signing_leaf(f_signing_key, f_issuer, f_issuer_key, org="ForeignCA", ou="Test")
    foreign = {
        "certificate": {"type": "completion-certificate", "serial": "ff", "student_name": "x",
                        "user_id": 1, "course_id": 1, "course_title": "c", "grade": 50,
                        "issued_at": int(time.time())},
        "signature": signing.sign_bytes(f_signing_key, canonical.canonical_json({
            "type": "completion-certificate", "serial": "ff", "student_name": "x",
            "user_id": 1, "course_id": 1, "course_title": "c", "grade": 50,
            "issued_at": int(time.time())})),
        "signing_cert_pem": certs.cert_to_pem(f_signing).decode("ascii"),
        "issuer_cert_pem": certs.cert_to_pem(f_issuer).decode("ascii"),
    }
    foreign["certificate_id"] = compute_id(foreign["certificate"])
    fpath = tmp_path / "foreign.json"
    fpath.write_text(json.dumps(foreign), encoding="utf-8")
    proc = _run_cli(str(fpath), "--root", env["root_pem"])
    assert proc.returncode == 1
    assert "INVALID" in proc.stdout
