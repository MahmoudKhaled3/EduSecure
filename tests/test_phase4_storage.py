"""Phase 4 tests: encrypted storage — AES-256-GCM with AAD binding, RSA-3072-OAEP
key wrapping, SHA-256 digest verification before release, vault naming, upload
limits, path traversal rejection, and access control on downloads/grades.

The RSA-3072 master key and the app are module-scoped (RSA generation is slow);
helpers are imported from the Phase 3 suite to exercise the same login/CSRF
paths over the https test client.
"""
import hashlib
import re
import secrets
import sqlite3
import time
from io import BytesIO

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa as rsa_module

from app import create_app
from app.config import Settings
from app.vault import get_master_private_key
from crypto import aead, keywrap
from crypto.keys import write_private_pem, write_public_pem
from tests.test_phase3_auth import (
    csrf_from,
    db_query,
    get,
    login,
    post,
)

BASE = "https://localhost/"
UPLOAD_LIMIT = 10 * 1024 * 1024


@pytest.fixture(scope="module")
def master_dir(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("master")
    key = rsa_module.generate_private_key(public_exponent=65537, key_size=3072)
    write_private_pem(tmp / "master_private.pem", key, passphrase="module-passphrase")
    write_public_pem(tmp / "master_public.pem", key)
    return tmp


@pytest.fixture(scope="module")
def app(master_dir, tmp_path_factory):
    tmp = tmp_path_factory.mktemp("p4app")
    settings = Settings(
        root=tmp,
        host="127.0.0.1",
        port=0,
        keys_dir=master_dir,
        database=tmp / "instance" / "test.db",
        vault_dir=tmp / "vault",
        root_secret=b"\x44" * 32,
        master_key_passphrase="module-passphrase",
    )
    return create_app(settings)


@pytest.fixture()
def client(app):
    return app.test_client()


# --- idempotent helpers (module-scoped app means shared DB) ----------------------


def ensure_user(app, username, password, role="student"):
    from crypto import passwords

    conn = sqlite3.connect(app.config["EDUSEC"].database)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, created_at) "
            "VALUES (?, ?, ?, ?)",
            (username, passwords.hash_password(password), role, time.time()),
        )
        conn.commit()
    finally:
        conn.close()


def ensure_login(app, client, username, password, role="student", ip="127.0.0.1"):
    ensure_user(app, username, password, role)
    return login(client, username, password, ip=ip)


def ensure_course(app, title, owner_username, price=0):
    conn = sqlite3.connect(app.config["EDUSEC"].database)
    try:
        row = conn.execute("SELECT id FROM courses WHERE title = ?", (title,)).fetchone()
        if row:
            return row[0]
        owner = conn.execute("SELECT id FROM users WHERE username = ?", (owner_username,)).fetchone()
        cur = conn.execute(
            "INSERT INTO courses (title, description, owner_id, price_piasters, created_at) "
            "VALUES (?, 'd', ?, ?, ?)",
            (title, owner[0], price, time.time()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def enroll_db(app, username, course_id):
    conn = sqlite3.connect(app.config["EDUSEC"].database)
    try:
        uid = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()[0]
        conn.execute(
            "INSERT OR IGNORE INTO enrollments (user_id, course_id, created_at) VALUES (?, ?, ?)",
            (uid, course_id, time.time()),
        )
        conn.commit()
    finally:
        conn.close()


def upload_file(client, course_id, title, filename, content: bytes):
    token = csrf_from(get(client, f"/courses/{course_id}"))
    return post(
        client,
        f"/courses/{course_id}/upload",
        {"title": title, "csrf_token": token, "file": (BytesIO(content), filename)},
        content_type="multipart/form-data",
    )


# --- primitives -----------------------------------------------------------------


def test_aead_nonce_freshness_and_roundtrip():
    key = secrets.token_bytes(32)
    nonce1, ct1 = aead.encrypt_record(key, b"payload", b"aad-context")
    nonce2, ct2 = aead.encrypt_record(key, b"payload", b"aad-context")
    assert len(nonce1) == len(nonce2) == 12
    assert nonce1 != nonce2 and ct1 != ct2  # fresh nonce per encryption
    assert aead.decrypt_record(key, nonce1, ct1, b"aad-context") == b"payload"


def test_aead_rejects_weak_key_or_nonce():
    with pytest.raises(ValueError):
        aead.encrypt_record(b"short", b"x", b"aad")
    key = secrets.token_bytes(32)
    nonce, ct = aead.encrypt_record(key, b"x", b"aad")
    with pytest.raises(ValueError):
        aead.decrypt_record(key, b"shortnonce", ct, b"aad")


def test_aead_tamper_and_aad_swap_fail():
    key = secrets.token_bytes(32)
    nonce, ct = aead.encrypt_record(key, b"secret", b"file|id=1|course=2")
    bad = bytearray(ct)
    bad[0] ^= 0x01
    with pytest.raises(InvalidTag):
        aead.decrypt_record(key, nonce, bytes(bad), b"file|id=1|course=2")
    with pytest.raises(InvalidTag):  # same bytes, different record context
        aead.decrypt_record(key, nonce, ct, b"file|id=2|course=2")


def test_keywrap_roundtrip_and_foreign_key_failure(app):
    master = get_master_private_key(app)
    aes_key = secrets.token_bytes(32)
    wrapped = keywrap.wrap_key(master.public_key(), aes_key)
    assert len(wrapped) == 384  # RSA-3072 ciphertext = 384 bytes
    assert keywrap.unwrap_key(master, wrapped) == aes_key
    stranger = rsa_module.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(ValueError):
        keywrap.unwrap_key(stranger, wrapped)


# --- upload/download roundtrip ----------------------------------------------------


def test_upload_download_roundtrip(app, client):
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 roundtrip course", "lecturer")
    content = b"lecture bytes \x00\x01\x02" * 10
    resp = upload_file(client, course_id, "Lecture 1", "lecture1.txt", content)
    assert resp.status_code == 302

    row = db_query(
        app,
        "SELECT id, vault_name, sha256, wrapped_key, nonce, size_bytes, original_name "
        "FROM files WHERE course_id = ?",
        (course_id,),
    )[0]
    file_id, vault_name, digest, wrapped, nonce, size, stored_name = row
    assert re.match(r"^[0-9a-f]{32}\.bin$", vault_name)  # random id, never the user filename
    assert vault_name != stored_name
    assert digest == hashlib.sha256(content).hexdigest()
    assert len(wrapped) == 384 and len(nonce) == 12 and size == len(content)

    ensure_login(app, client, "stud4a", "stud4a-pass-1")
    enroll_db(app, "stud4a", course_id)
    resp = get(client, f"/files/{file_id}/download")
    assert resp.status_code == 200
    assert resp.data == content  # byte-identical after decrypt + digest check
    page = get(client, f"/courses/{course_id}").get_data(as_text=True)
    assert digest[:16] in page  # digest shown on the course page
    assert "lecture1.txt" in page and f"({len(content)} B)" in page


def test_download_requires_enrollment_or_ownership(app, client):
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 IDOR course", "lecturer")
    resp = upload_file(client, course_id, "Secret material", "secret.txt", b"top secret material")
    assert resp.status_code == 302
    file_id = db_query(app, "SELECT id FROM files WHERE course_id = ?", (course_id,))[0][0]

    ensure_login(app, client, "outsider4", "outsider4-pass-1")  # no enrollment
    assert get(client, f"/files/{file_id}/download").status_code == 403  # IDOR blocked
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    assert get(client, f"/files/{file_id}/download").status_code == 200  # owner allowed


# --- integrity enforcement ---------------------------------------------------------


def test_digest_mismatch_blocks_download(app, client):
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 digest course", "lecturer")
    upload_file(client, course_id, "Lecture D", "digest.txt", b"digest check plaintext marker")
    row = db_query(app, "SELECT id, vault_name FROM files WHERE course_id = ?", (course_id,))[0]
    vault_file = app.config["EDUSEC"].vault_dir / row[1]
    vault_file.write_bytes(b"totally different bytes")  # break plaintext/digest relation
    ensure_login(app, client, "stud4a", "stud4a-pass-1")
    enroll_db(app, "stud4a", course_id)
    resp = get(client, f"/files/{row[0]}/download")
    assert resp.status_code == 500
    assert b"marker" not in resp.data  # no plaintext byte released


def test_gcm_tag_failure_blocks_download(app, client):
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 tag course", "lecturer")
    upload_file(client, course_id, "Lecture T", "tag.txt", b"gcm tag check plaintext marker")
    row = db_query(app, "SELECT id, vault_name FROM files WHERE course_id = ?", (course_id,))[0]
    vault_file = app.config["EDUSEC"].vault_dir / row[1]
    tampered = bytearray(vault_file.read_bytes())
    tampered[0] ^= 0x01
    vault_file.write_bytes(bytes(tampered))
    # update the stored digest so ONLY the GCM tag check can catch this tamper
    conn = sqlite3.connect(app.config["EDUSEC"].database)
    try:
        conn.execute(
            "UPDATE files SET sha256 = ? WHERE id = ?",
            (hashlib.sha256(bytes(tampered)).hexdigest(), row[0]),
        )
        conn.commit()
    finally:
        conn.close()
    ensure_login(app, client, "stud4a", "stud4a-pass-1")
    enroll_db(app, "stud4a", course_id)
    resp = get(client, f"/files/{row[0]}/download")
    assert resp.status_code == 500
    assert b"marker" not in resp.data


def test_aad_swap_between_records_blocks_download(app, client):
    """Move record A's key+nonce+ciphertext into record B's context: the AAD
    (file|id=…) differs, so the tag check must fail even though everything
    else matches record A."""
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 aad course", "lecturer")
    upload_file(client, course_id, "File A", "a.txt", b"content A aad marker")
    upload_file(client, course_id, "File B", "b.txt", b"content B aad marker")
    rows = db_query(
        app,
        "SELECT id, vault_name, wrapped_key, nonce FROM files WHERE course_id = ? ORDER BY id",
        (course_id,),
    )
    id_a, vault_a, wrapped_a, nonce_a = rows[0]
    id_b, vault_b, _, _ = rows[1]
    settings = app.config["EDUSEC"]
    vault_dir = settings.vault_dir
    (vault_dir / vault_b).write_bytes((vault_dir / vault_a).read_bytes())
    conn = sqlite3.connect(settings.database)
    try:
        conn.execute(
            "UPDATE files SET wrapped_key = ?, nonce = ? WHERE id = ?",
            (wrapped_a, nonce_a, id_b),
        )
        conn.commit()
    finally:
        conn.close()
    ensure_login(app, client, "stud4a", "stud4a-pass-1")
    enroll_db(app, "stud4a", course_id)
    resp = get(client, f"/files/{id_b}/download")
    assert resp.status_code == 500  # AAD binding caught the cross-record swap
    assert b"aad marker" not in resp.data


def test_integrity_failures_identical_generic_response(app, client):
    """A GCM-tag failure and a digest mismatch must return the same status and
    a byte-identical generic body; the distinguishing detail stays in the
    server log only (no oracle for what kind of tampering was observed)."""
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 oracle course", "lecturer")
    upload_file(client, course_id, "Lecture O", "oracle.txt", b"oracle marker plaintext")
    file_id, vault_name = db_query(
        app, "SELECT id, vault_name FROM files WHERE course_id = ?", (course_id,)
    )[0]
    settings = app.config["EDUSEC"]
    vault_file = settings.vault_dir / vault_name
    ensure_login(app, client, "stud4a", "stud4a-pass-1")
    enroll_db(app, "stud4a", course_id)

    # branch 1: GCM tag failure (flip one ciphertext byte)
    original = vault_file.read_bytes()
    tampered = bytearray(original)
    tampered[0] ^= 0x01
    vault_file.write_bytes(bytes(tampered))
    r_gcm = get(client, f"/files/{file_id}/download")

    # branch 2: digest mismatch (restore the original ciphertext, store a wrong digest)
    vault_file.write_bytes(original)  # XOR is self-inverse — original restored
    conn = sqlite3.connect(settings.database)
    try:
        conn.execute("UPDATE files SET sha256 = ? WHERE id = ?", ("0" * 64, file_id))
        conn.commit()
    finally:
        conn.close()
    r_digest = get(client, f"/files/{file_id}/download")

    assert r_gcm.status_code == r_digest.status_code == 500
    assert r_gcm.get_data() == r_digest.get_data()  # byte-identical bodies
    assert b"oracle marker" not in r_gcm.get_data()
    body = r_gcm.get_data(as_text=True).lower()
    assert "tag" not in body and "digest" not in body and "gcm" not in body


# --- upload hardening ----------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["../evil.txt", "..\\evil.txt", "sub/dir.txt", "..", ".", "...."],
)
def test_path_traversal_filenames_rejected(app, client, name):
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 traversal course", "lecturer")
    resp = upload_file(client, course_id, "Traversal", name, b"data")
    assert resp.status_code == 400
    assert db_query(app, "SELECT COUNT(*) FROM files WHERE course_id = ?", (course_id,))[0][0] == 0


def test_uploaded_names_never_contain_separators(app, client):
    """Whatever multipart parsing does to odd filenames, nothing path-like is
    ever stored: the vault name is server-generated and the stored original
    name carries no separators (backslashes are unquoted by multipart)."""
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 name course", "lecturer")
    resp = upload_file(client, course_id, "Odd name", "a\\b.txt", b"data")
    assert resp.status_code == 302
    row = db_query(app, "SELECT original_name, vault_name FROM files WHERE course_id = ?", (course_id,))[0]
    assert "/" not in row[0] and "\\" not in row[0]
    assert re.match(r"^[0-9a-f]{32}\.bin$", row[1])


def test_upload_size_limit_enforced(app, client):
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 limit course", "lecturer")
    try:
        app.config["MAX_UPLOAD_BYTES"] = 64
        resp = upload_file(client, course_id, "Too big", "big.txt", b"x" * 200)
        assert resp.status_code == 413
        assert db_query(app, "SELECT COUNT(*) FROM files WHERE course_id = ?", (course_id,))[0][0] == 0
    finally:
        app.config["MAX_UPLOAD_BYTES"] = UPLOAD_LIMIT


# --- download headers -----------------------------------------------------------------


def test_download_headers_attachment_sanitized_nosniff(app, client):
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 headers course", "lecturer")
    content = b"header check bytes"
    resp = upload_file(client, course_id, "Lecture H", 'weird "name".txt', content)
    assert resp.status_code == 302
    file_id = db_query(app, "SELECT id FROM files WHERE course_id = ?", (course_id,))[0][0]
    ensure_login(app, client, "stud4a", "stud4a-pass-1")
    enroll_db(app, "stud4a", course_id)
    resp = get(client, f"/files/{file_id}/download")
    assert resp.status_code == 200
    disposition = resp.headers["Content-Disposition"]
    assert disposition.startswith("attachment;")
    assert "filename=" in disposition
    assert '"' not in disposition and "\r" not in disposition and "\n" not in disposition
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.data == content


# --- schema migration equivalence ------------------------------------------------------


_LEGACY_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('student','instructor')),
    failed_logins INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL NOT NULL, expires_at REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ip_failures (
    ip TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS courses (
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    owner_id INTEGER NOT NULL REFERENCES users(id), price_piasters INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollments (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    created_at REAL NOT NULL, UNIQUE (user_id, course_id)
);
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY, course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    uploader_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL,
    original_name TEXT NOT NULL, sha256 TEXT, wrapped_key BLOB, nonce BLOB,
    vault_name TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS grades (
    id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE, grade INTEGER,
    wrapped_key BLOB, nonce BLOB, UNIQUE (student_id, course_id)
);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
    course_id INTEGER NOT NULL REFERENCES courses(id), amount_piasters INTEGER NOT NULL,
    currency TEXT NOT NULL DEFAULT 'EGP',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid')),
    gateway_order_ref TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_events (
    event_id TEXT PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id),
    received_at REAL NOT NULL
);
"""


def test_fresh_and_migrated_schema_identical(tmp_path):
    """A DB created by init_db from scratch must have exactly the same schema
    as a DB created by an older release and then upgraded — which in real
    deployments happens by running the new code's init_db on the old file
    (CREATE IF NOT EXISTS for new tables + ALTER-based column migration)."""
    from app.models import connect, init_db

    fresh_db = tmp_path / "fresh.db"
    init_db(fresh_db)

    legacy_db = tmp_path / "legacy.db"
    conn = connect(legacy_db)
    try:
        conn.executescript(_LEGACY_SCHEMA)
        conn.commit()
    finally:
        conn.close()
    init_db(legacy_db)  # the new release's startup against the old DB file

    def schema(db_path):
        conn = connect(db_path)
        try:
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name NOT LIKE 'sqlite_%' ORDER BY name"
                )
            ]
            out = {}
            for table in tables:
                cols = conn.execute(f"PRAGMA table_info({table})").fetchall()
                # keyed by column name (ALTER TABLE ADD COLUMN appends at the
                # end, so physical column order may differ — that is not
                # semantically meaningful; names/types/constraints must match)
                out[table] = {c[1]: (c[2], c[3], c[4], c[5]) for c in cols}
            return out
        finally:
            conn.close()

    assert schema(fresh_db) == schema(legacy_db)


# --- grades ---------------------------------------------------------------------------


def test_grade_encrypted_at_rest_and_visibility(app, client):
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    course_id = ensure_course(app, "Phase4 grade course", "lecturer")
    ensure_login(app, client, "stud4a", "stud4a-pass-1")
    enroll_db(app, "stud4a", course_id)
    ensure_login(app, client, "stud4b", "stud4b-pass-1")
    enroll_db(app, "stud4b", course_id)

    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    token = csrf_from(get(client, f"/courses/{course_id}/roster"))
    resp = post(client, f"/courses/{course_id}/grade",
                {"username": "stud4a", "grade": "88", "csrf_token": token})
    assert resp.status_code == 302

    row = db_query(
        app,
        "SELECT wrapped_key, nonce, ciphertext, grade FROM grades "
        "WHERE course_id = ? AND student_id = (SELECT id FROM users WHERE username='stud4a')",
        (course_id,),
    )[0]
    wrapped, nonce, ciphertext, plaintext_col = row
    assert plaintext_col is None  # plaintext column never written
    assert ciphertext != b"88" and len(ciphertext) == 18  # 2-byte payload + 16-byte tag
    assert len(wrapped) == 384 and len(nonce) == 12

    # the owner decrypts on the roster page; the student sees only their own grade
    ensure_login(app, client, "lecturer", "lecturer-pass-1", role="instructor")
    assert "88" in get(client, f"/courses/{course_id}/roster").get_data(as_text=True)
    ensure_login(app, client, "stud4a", "stud4a-pass-1")
    assert "Grade: 88" in get(client, f"/courses/{course_id}").get_data(as_text=True)
    ensure_login(app, client, "stud4b", "stud4b-pass-1")
    page_b = get(client, f"/courses/{course_id}").get_data(as_text=True)
    assert "Grade: 88" not in page_b  # another student never sees it
