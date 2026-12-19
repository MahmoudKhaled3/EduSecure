"""SQLite schema and data access — plain sqlite3, parameterized queries only
(docs/threat_model.md TB2: no string-built SQL anywhere). One connection per
request via flask.g; schema created idempotently at app start.

Status: implemented (Phase 3). The crypto columns on `files` and `grades`
(wrapped_key, nonce, vault_name) are filled by Phase 4; `orders` and
`webhook_events` are used from Phase 5.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('student','instructor')),
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until  REAL    NOT NULL DEFAULT 0,
    created_at    REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    sid        TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL    NOT NULL,
    expires_at REAL    NOT NULL,
    revoked    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ip_failures (
    ip           TEXT PRIMARY KEY,
    count        INTEGER NOT NULL DEFAULT 0,
    locked_until REAL    NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS courses (
    id             INTEGER PRIMARY KEY,
    title          TEXT    NOT NULL,
    description    TEXT    NOT NULL DEFAULT '',
    owner_id       INTEGER NOT NULL REFERENCES users(id),
    price_piasters INTEGER NOT NULL DEFAULT 0,
    created_at     REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS enrollments (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id  INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    created_at REAL    NOT NULL,
    UNIQUE (user_id, course_id)
);

CREATE TABLE IF NOT EXISTS files (
    id            INTEGER PRIMARY KEY,
    course_id     INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    uploader_id   INTEGER NOT NULL REFERENCES users(id),
    title         TEXT    NOT NULL,
    original_name TEXT    NOT NULL,
    size_bytes    INTEGER,
    sha256        TEXT,
    wrapped_key   BLOB,
    nonce         BLOB,
    vault_name    TEXT,
    created_at    REAL    NOT NULL
);

-- grade (plaintext) column exists for schema stability but is NEVER written;
-- the encrypted value lives in `ciphertext` under a per-grade AES key.
CREATE TABLE IF NOT EXISTS grades (
    id          INTEGER PRIMARY KEY,
    student_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id   INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    grade       INTEGER,
    ciphertext  BLOB,
    wrapped_key BLOB,
    nonce       BLOB,
    UNIQUE (student_id, course_id)
);

CREATE TABLE IF NOT EXISTS orders (
    id                INTEGER PRIMARY KEY,
    user_id           INTEGER NOT NULL REFERENCES users(id),
    course_id         INTEGER NOT NULL REFERENCES courses(id),
    amount_piasters   INTEGER NOT NULL,
    currency          TEXT    NOT NULL DEFAULT 'EGP',
    status            TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid')),
    gateway_order_ref TEXT,
    created_at        REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_events (
    event_id    TEXT PRIMARY KEY,
    order_id    INTEGER NOT NULL REFERENCES orders(id),
    event       TEXT    NOT NULL DEFAULT '',
    received_at REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id               INTEGER PRIMARY KEY,
    certificate_id   TEXT    NOT NULL UNIQUE,
    student_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    course_id        INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    payload          TEXT    NOT NULL,
    signature        TEXT    NOT NULL,
    signing_cert_pem TEXT    NOT NULL,
    issuer_cert_pem  TEXT    NOT NULL,
    created_at       REAL    NOT NULL,
    UNIQUE (student_id, course_id)
);
"""


def connect(db_path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        _migrate(conn)
        conn.commit()
    finally:
        conn.close()


def _migrate(conn: sqlite3.Connection) -> None:
    """In-place column additions for databases created before Phase 4/5."""
    file_cols = {row[1] for row in conn.execute("PRAGMA table_info(files)").fetchall()}
    if file_cols and "size_bytes" not in file_cols:
        conn.execute("ALTER TABLE files ADD COLUMN size_bytes INTEGER")
    grade_cols = {row[1] for row in conn.execute("PRAGMA table_info(grades)").fetchall()}
    if grade_cols and "ciphertext" not in grade_cols:
        conn.execute("ALTER TABLE grades ADD COLUMN ciphertext BLOB")
    event_cols = {row[1] for row in conn.execute("PRAGMA table_info(webhook_events)").fetchall()}
    if event_cols and "event" not in event_cols:
        conn.execute("ALTER TABLE webhook_events ADD COLUMN event TEXT NOT NULL DEFAULT ''")


def get_db() -> sqlite3.Connection:
    """Request-scoped connection (created on first use inside app context)."""
    if "db" not in g:
        g.db = connect(current_app.config["EDUSEC"].database)
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()
