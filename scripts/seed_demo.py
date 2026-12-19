#!/usr/bin/env python3
"""Seed demo data (Phase 3). Run AFTER setup.py:  python scripts/seed_demo.py

Two-stage flow (see demo.md):

  1. FIRST run (fresh database): creates the instructor account, students
     "sara" and "omar", and the slide deck's courses, and prints the random
     credentials ONCE — save them. Nothing else is seeded yet.
  2. SECOND run, with BOTH servers running (python run.py and
     python -m gateway_sim.gateway) and WITH the passwords from the first run:
       python scripts/seed_demo.py --instructor-password <...> --student-password <...>
     uploads "Lecture 1: Introduction" through the REAL encrypted-upload path
     (AES-256-GCM, RSA-OAEP wrap, digest) and sets sara's grade (88) through
     the REAL grade-set path.

Passwords: pass --instructor-password / --student-password explicitly, or
random ones are generated and printed ONCE to stdout. They are never
hard-coded; this output is intentionally NOT captured into docs/evidence
because it is credentials. NOTE: on later runs the existing accounts are left
unchanged, so any RANDOM password printed for them must be ignored — only the
passwords from the FIRST run are valid.

Status: implemented; the material/grade stage requires the servers to be
reachable and fails with a clear message otherwise (Phase 8 review fix).
"""
from __future__ import annotations

import argparse
import secrets
import socket
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import models
from app.config import load_settings
from crypto import passwords

NOT_SEEDED_WARNING = (
    "material and grade NOT seeded: re-run with --instructor-password "
    "while both servers are running"
)


def ensure_user(db, username: str, password: str, role: str) -> None:
    if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        print(f"  user '{username}' already exists — left unchanged")
        return
    db.execute(
        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
        (username, passwords.hash_password(password), role, time.time()),
    )


def ensure_course(db, title: str, description: str, owner_id: int, price_piasters: int) -> None:
    if db.execute("SELECT 1 FROM courses WHERE title = ?", (title,)).fetchone():
        print(f"  course '{title}' already exists — left unchanged")
        return
    db.execute(
        "INSERT INTO courses (title, description, owner_id, price_piasters, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (title, description, owner_id, price_piasters, time.time()),
    )


def _csrf(client, path: str) -> str:
    import re

    body = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', body)
    if not match:
        raise SystemExit(f"csrf token missing on {path}")
    return match.group(1)


def db_file_lookup(db_path: str, sql: str, args=()):
    import sqlite3 as _sqlite3

    conn = _sqlite3.connect(db_path)
    try:
        return conn.execute(sql, args).fetchone()[0]
    finally:
        conn.close()


def check_servers(settings) -> None:
    """Fail with a CLEAR message when the app/gateway servers are unreachable.

    The material/grade stage is documented to run with both servers up
    (demo.md); failing loudly here avoids a stack trace later.
    """
    targets = [
        (settings.host, settings.port, "EduSecure app (python run.py)"),
        (urllib.parse.urlparse(settings.gateway_base_url).hostname,
         urllib.parse.urlparse(settings.gateway_base_url).port or 8444,
         "gateway_sim (python -m gateway_sim.gateway)"),
    ]
    for host, port, label in targets:
        try:
            socket.create_connection((host, port), timeout=2).close()
        except OSError:
            raise SystemExit(
                f"ERROR: the {label} server is not reachable at {host}:{port}.\n"
                f"Start both servers first (python run.py and "
                f"python -m gateway_sim.gateway) and re-run this command.\n"
                f"material and grade NOT seeded."
            )


def seed(settings, instructor_password: str | None, student_password: str | None,
         out=print) -> dict:
    """Idempotent seeding. Returns what was done; emits messages via `out`."""
    # "provided" flags are captured BEFORE the random fill below — otherwise a
    # caller-passed None would silently become a (throwaway) random password
    # and the material/grade stage would run without the user knowing.
    provided_instructor = instructor_password is not None
    provided_student = student_password is not None
    models.init_db(settings.database)
    db = models.connect(settings.database)
    try:
        instructor_password = instructor_password or secrets.token_urlsafe(12)
        student_password = student_password or secrets.token_urlsafe(12)
        out("Seeding demo data (idempotent):")
        ensure_user(db, "instructor", instructor_password, "instructor")
        ensure_user(db, "sara", student_password, "student")
        ensure_user(db, "omar", student_password, "student")
        owner = db.execute("SELECT id FROM users WHERE username = 'instructor'").fetchone()
        ensure_course(
            db,
            "Encryption Algorithms (ICT-N-416)",
            "AES, RSA/ECC, ECDHE, SHA-256, digital signatures and certificates.",
            owner["id"],
            0,
        )
        ensure_course(
            db,
            "Applied Cryptography Lab",
            "Hands-on lab: encrypt, sign, verify and pay — protected end to end.",
            owner["id"],
            25000,
        )
        sara = db.execute("SELECT id FROM users WHERE username = 'sara'").fetchone()
        free_course = db.execute(
            "SELECT id FROM courses WHERE title = 'Encryption Algorithms (ICT-N-416)'"
        ).fetchone()
        db.execute(
            "INSERT OR IGNORE INTO enrollments (user_id, course_id, created_at) VALUES (?, ?, ?)",
            (sara["id"], free_course["id"], time.time()),
        )
        db.commit()
        files = db.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        sara_grade_count = db.execute(
            "SELECT COUNT(*) FROM grades WHERE student_id = ? AND course_id = ?",
            (sara["id"], free_course["id"]),
        ).fetchone()[0]
    finally:
        db.close()

    material_seeded = False
    grade_seeded = False

    if (files == 0 or sara_grade_count == 0) and provided_instructor:
        check_servers(settings)
        # seed material/grade through the REAL encrypted-upload / grade-set paths
        from io import BytesIO

        from app import create_app

        application = create_app(settings)
        client = application.test_client()
        token = _csrf(client, "/login")
        assert client.post(
            "/login",
            data={"username": "instructor", "password": instructor_password,
                  "csrf_token": token},
        ).status_code == 302, "instructor login failed — wrong --instructor-password?"
        free_id = db_file_lookup(settings.database,
                                 "SELECT id FROM courses WHERE title = 'Encryption Algorithms (ICT-N-416)'")

        if files == 0:
            token = _csrf(client, f"/courses/{free_id}")
            lecture = (
                b"Encryption Algorithms (ICT-N-416) - Lecture 1: Introduction\n"
                b"Covers AES, RSA/ECC, ECDHE, SHA-256, digital signatures and certificates.\n" * 18
            )
            resp = client.post(
                f"/courses/{free_id}/upload",
                data={"title": "Lecture 1: Introduction", "csrf_token": token,
                      "file": (BytesIO(lecture), "lecture1.txt")},
                content_type="multipart/form-data",
            )
            assert resp.status_code == 302, f"material upload failed: {resp.status_code}"
            material_seeded = True
            out("  material 'Lecture 1: Introduction' uploaded (encrypted at rest)")

        if sara_grade_count == 0:
            token = _csrf(client, f"/courses/{free_id}/roster")
            resp = client.post(
                f"/courses/{free_id}/grade",
                data={"username": "sara", "grade": "88", "csrf_token": token},
            )
            assert resp.status_code == 302, f"grade seeding failed: {resp.status_code}"
            grade_seeded = True
            out("  sara's grade set to 88 (encrypted at rest, AAD-bound)")

    out("")
    out("Demo credentials (printed once, never stored):")
    out("  instructor / " + instructor_password)
    out("  sara, omar / " + student_password)
    out("NOTE: existing accounts are left unchanged — if you did NOT pass a")
    out("password above, the random one printed for it is NOT stored and must")
    out("be ignored. Only the passwords from the FIRST run are valid.")

    if (files == 0 or sara_grade_count == 0) and not provided_instructor:
        out("")
        out("WARNING: " + NOT_SEEDED_WARNING)

    return {
        "instructor_password": instructor_password,
        "student_password": student_password,
        "material_seeded": material_seeded,
        "grade_seeded": grade_seeded,
        "needs_material": files == 0,
        "needs_grade": sara_grade_count == 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed EduSecure demo data.")
    parser.add_argument("--instructor-password", default=None,
                        help="instructor password from the FIRST seed run (needed to seed material/grade)")
    parser.add_argument("--student-password", default=None,
                        help="sara/omar password from the FIRST seed run (used by the demo attacks)")
    args = parser.parse_args()

    try:
        settings = load_settings()
    except RuntimeError as exc:
        print(f"ERROR: {exc}")
        return 2

    result = seed(settings, args.instructor_password, args.student_password)

    if (result["needs_material"] or result["needs_grade"]) and not args.instructor_password:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
