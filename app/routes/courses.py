"""Course routes (Phase 3/4): create/price (instructor + ownership), view,
free enrollment, ENCRYPTED material upload/download, encrypted grades.

Access control: instructor routes require the instructor role AND course
ownership; downloads require enrollment (or course ownership); paid courses
enroll only via the verified webhook (Phase 5).

Phase 4 storage guarantees (docs/algorithms.md rows 9-10):
  * every file/grade gets a fresh 256-bit AES key, AES-256-GCM with a fresh
    96-bit nonce, and AAD binding to its record context
    (file|id=<fid>|course=<cid> / grade|student=<sid>|course=<cid>);
  * the AES key is wrapped with RSA-3072-OAEP(SHA-256) under the master key;
  * the DB stores wrapped key + nonce + SHA-256 digest (never the plaintext
    key or plaintext content); the vault stores ciphertext only, named by a
    random 128-bit id (never the user filename);
  * downloads unwrap, decrypt (GCM tag), recompute the SHA-256 digest and
    compare it with the stored digest — all in memory — BEFORE any byte is
    released to the client.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from io import BytesIO

from cryptography.exceptions import InvalidTag
from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from .. import auth, gateway_client, models
from ..vault import (
    get_master_private_key,
    get_signing_key,
    issuer_cert_pem,
    new_vault_name,
    signing_cert_pem,
    vault_path,
)
from crypto import aead, canonical, keywrap, signing
from crypto.keys import write_secret_file

bp = Blueprint("courses", __name__)

_MONEY_RE = re.compile(r"^(\d+)(?:\.(\d{1,2}))?$")
# Whitelist for download filenames in Content-Disposition: no quotes, no
# CR/LF, no separators — everything else becomes "_".
_FILENAME_SAFE = re.compile(r"[^A-Za-z0-9._()\[\] -]")


def _sanitize_filename(name: str) -> str:
    cleaned = _FILENAME_SAFE.sub("_", name or "file").strip(" ._")
    return (cleaned or "file")[:100]


def _integrity_failure(reason: str, file_id: int) -> None:
    """Log WHY server-side, then return ONE generic response — the client
    (and any attacker) cannot distinguish a GCM tag failure from a digest
    mismatch from a vault-name anomaly."""
    current_app.logger.error(
        "download integrity failure (%s) for file id %s", reason, file_id
    )
    abort(500)


def egp_text_to_piasters(text: str | None) -> int | None:
    """Parse "250.00" -> 25000 without floats (hard rule 6); None on bad input."""
    match = _MONEY_RE.match((text or "").strip())
    if not match:
        return None
    whole = int(match.group(1))
    frac_text = (match.group(2) or "")[:2]
    return whole * 100 + int(frac_text.ljust(2, "0"))


def _own_course_or_403(course_id: int):
    course = models.get_db().execute(
        "SELECT * FROM courses WHERE id = ?", (course_id,)
    ).fetchone()
    if course is None:
        abort(404)
    if course["owner_id"] != g.user["id"]:
        abort(403)
    return course


def _file_aad(file_id: int, course_id: int) -> bytes:
    return f"file|id={file_id}|course={course_id}".encode("ascii")


def _grade_aad(student_id: int, course_id: int) -> bytes:
    return f"grade|student={student_id}|course={course_id}".encode("ascii")


def _decrypt_grade_value(grade_row) -> str | None:
    """Decrypt one grade record; returns None (never an error page) on failure."""
    try:
        master = get_master_private_key(current_app)
        key = keywrap.unwrap_key(master, grade_row["wrapped_key"])
        plaintext = aead.decrypt_record(
            key, grade_row["nonce"], grade_row["ciphertext"],
            _grade_aad(grade_row["student_id"], grade_row["course_id"]),
        )
        return plaintext.decode("ascii")
    except (InvalidTag, ValueError, TypeError):
        return None


# --- course management (Phase 3) ------------------------------------------------


@bp.get("/courses/new")
@auth.instructor_required
def new_course_form():
    return render_template("course_new.html")


@bp.post("/courses/new")
@auth.instructor_required
def create_course():
    title = (request.form.get("title") or "").strip()
    description = (request.form.get("description") or "").strip()
    price = egp_text_to_piasters(request.form.get("price_egp"))
    if not title or price is None:
        return render_template(
            "course_new.html",
            error="A title and a valid price (e.g. 250.00 or 0) are required.",
        )
    db = models.get_db()
    cur = db.execute(
        "INSERT INTO courses (title, description, owner_id, price_piasters, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (title, description, g.user["id"], price, time.time()),
    )
    db.commit()
    return redirect(url_for("courses.course_page", course_id=cur.lastrowid))


@bp.post("/courses/<int:course_id>/price")
@auth.instructor_required
def set_price(course_id: int):
    _own_course_or_403(course_id)
    price = egp_text_to_piasters(request.form.get("price_egp"))
    if price is None:
        abort(400)
    db = models.get_db()
    db.execute("UPDATE courses SET price_piasters = ? WHERE id = ?", (price, course_id))
    db.commit()
    return redirect(url_for("courses.course_page", course_id=course_id))


# --- course view + free enrollment (Phase 3) -------------------------------------


@bp.get("/courses/<int:course_id>")
@auth.login_required
def course_page(course_id: int):
    db = models.get_db()
    course = db.execute("SELECT * FROM courses WHERE id = ?", (course_id,)).fetchone()
    if course is None:
        abort(404)
    is_owner = g.user["role"] == "instructor" and course["owner_id"] == g.user["id"]
    enrolled = bool(
        db.execute(
            "SELECT 1 FROM enrollments WHERE user_id = ? AND course_id = ?",
            (g.user["id"], course_id),
        ).fetchone()
    )
    materials = None
    my_grade = None
    certificate_id = None
    if is_owner or enrolled:  # materials are visible to the owner and enrolled students
        materials = db.execute(
            "SELECT * FROM files WHERE course_id = ? ORDER BY id", (course_id,)
        ).fetchall()
        grade_rows = db.execute(
            "SELECT * FROM grades WHERE course_id = ?", (course_id,)
        ).fetchall()
        if not is_owner and g.user["role"] == "student":
            for row in grade_rows:
                if row["student_id"] == g.user["id"] and row["ciphertext"]:
                    my_grade = _decrypt_grade_value(row)
            cert_row = db.execute(
                "SELECT certificate_id FROM certificates WHERE student_id = ? AND course_id = ?",
                (g.user["id"], course_id),
            ).fetchone()
            if cert_row:
                certificate_id = cert_row["certificate_id"]
    return render_template(
        "course.html",
        course=course,
        is_owner=is_owner,
        enrolled=enrolled,
        materials=materials,
        my_grade=my_grade,
        certificate_id=certificate_id,
    )


@bp.get("/courses/<int:course_id>/roster")
@auth.instructor_required
def roster(course_id: int):
    course = _own_course_or_403(course_id)
    db = models.get_db()
    enrollments = db.execute(
        "SELECT u.id AS student_id, u.username, e.created_at FROM enrollments e "
        "JOIN users u ON u.id = e.user_id WHERE e.course_id = ? ORDER BY e.id",
        (course_id,),
    ).fetchall()
    grade_rows = {
        r["student_id"]: r
        for r in db.execute(
            "SELECT * FROM grades WHERE course_id = ?", (course_id,)
        ).fetchall()
    }
    rows = []
    for entry in enrollments:
        grade_row = grade_rows.get(entry["student_id"])
        rows.append(
            {
                "username": entry["username"],
                "created_at": entry["created_at"],
                "grade": _decrypt_grade_value(grade_row)
                if grade_row and grade_row["ciphertext"]
                else None,
            }
        )
    return render_template("roster.html", course=course, rows=rows)


@bp.post("/courses/<int:course_id>/enroll")
@auth.login_required
def enroll(course_id: int):
    db = models.get_db()
    course = db.execute("SELECT * FROM courses WHERE id = ?", (course_id,)).fetchone()
    if course is None:
        abort(404)
    if course["price_piasters"] > 0:
        abort(403)  # paid courses: enrollment only via the verified webhook (Phase 5)
    try:
        db.execute(
            "INSERT INTO enrollments (user_id, course_id, created_at) VALUES (?, ?, ?)",
            (g.user["id"], course_id, time.time()),
        )
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()  # already enrolled (UNIQUE constraint) — idempotent
    return redirect(url_for("courses.course_page", course_id=course_id))


# --- encrypted materials (Phase 4) -------------------------------------------------


@bp.post("/courses/<int:course_id>/upload")
@auth.instructor_required
def upload_material(course_id: int):
    _own_course_or_403(course_id)
    title = (request.form.get("title") or "").strip()
    upload = request.files.get("file")
    original_name = upload.filename if upload is not None else ""
    if not title or not original_name:
        abort(400, description="A title and a file are required.")
    # The user filename is metadata only; reject anything that could be read
    # as a path (storage names are random server-generated ids regardless).
    if (
        "/" in original_name
        or "\\" in original_name
        or ".." in original_name
        or original_name.strip(".") == ""  # ".", "..", "...." etc. are never legitimate
    ):
        abort(400, description="Invalid filename.")
    original_name = _sanitize_filename(original_name)

    limit = current_app.config["MAX_UPLOAD_BYTES"]
    data = upload.read(limit + 1)
    if len(data) > limit:
        abort(413, description="File exceeds the upload size limit.")
    if not data:
        abort(400, description="Empty file.")

    settings = current_app.config["EDUSEC"]
    db = models.get_db()
    vault_name = new_vault_name()
    cur = db.execute(
        "INSERT INTO files (course_id, uploader_id, title, original_name, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (course_id, g.user["id"], title, original_name, time.time()),
    )
    file_id = cur.lastrowid

    aes_key = secrets.token_bytes(32)  # fresh 256-bit key per file
    nonce, ciphertext = aead.encrypt_record(aes_key, data, _file_aad(file_id, course_id))
    digest = hashlib.sha256(data).hexdigest()
    master = get_master_private_key(current_app)
    wrapped = keywrap.wrap_key(master.public_key(), aes_key)

    # vault holds ciphertext only, named by the random id
    write_secret_file(vault_path(settings, vault_name), ciphertext)
    db.execute(
        "UPDATE files SET size_bytes = ?, sha256 = ?, wrapped_key = ?, nonce = ?, "
        "vault_name = ? WHERE id = ?",
        (len(data), digest, wrapped, nonce, vault_name, file_id),
    )
    db.commit()
    return redirect(url_for("courses.course_page", course_id=course_id))


@bp.get("/files/<int:file_id>/download")
@auth.login_required
def download_material(file_id: int):
    db = models.get_db()
    row = db.execute(
        "SELECT f.*, c.owner_id AS course_owner_id FROM files f "
        "JOIN courses c ON c.id = f.course_id WHERE f.id = ?",
        (file_id,),
    ).fetchone()
    if row is None:
        abort(404)
    is_owner = row["course_owner_id"] == g.user["id"]
    enrolled = bool(
        db.execute(
            "SELECT 1 FROM enrollments WHERE user_id = ? AND course_id = ?",
            (g.user["id"], row["course_id"]),
        ).fetchone()
    )
    if not (is_owner or enrolled):
        abort(403)  # IDOR guard: no enrollment, no download

    settings = current_app.config["EDUSEC"]
    try:
        vault_file = vault_path(settings, row["vault_name"])
    except ValueError:
        _integrity_failure("vault name anomaly", file_id)
    if not vault_file.exists():
        abort(404)

    ciphertext = vault_file.read_bytes()
    try:
        # unwrap (RSA-OAEP) -> decrypt (GCM tag + AAD) — fully in memory
        master = get_master_private_key(current_app)
        aes_key = keywrap.unwrap_key(master, row["wrapped_key"])
        plaintext = aead.decrypt_record(aes_key, row["nonce"], ciphertext,
                                        _file_aad(file_id, row["course_id"]))
    except (InvalidTag, ValueError, TypeError):
        _integrity_failure("GCM tag / AAD / unwrap failure", file_id)

    # recompute the SHA-256 digest and compare BEFORE releasing any byte
    digest = hashlib.sha256(plaintext).hexdigest()
    expected_digest = row["sha256"]
    if (not isinstance(expected_digest, str) or not expected_digest.isascii()
            or not hmac.compare_digest(digest, expected_digest)):
        _integrity_failure("digest mismatch", file_id)

    return send_file(
        BytesIO(plaintext),
        download_name=_sanitize_filename(row["original_name"]),
        as_attachment=True,
        mimetype="application/octet-stream",
    )


# --- encrypted grades (Phase 4) ------------------------------------------------------


@bp.post("/courses/<int:course_id>/grade")
@auth.instructor_required
def set_grade(course_id: int):
    _own_course_or_403(course_id)
    username = (request.form.get("username") or "").strip()
    grade_text = (request.form.get("grade") or "").strip()
    db = models.get_db()
    student = db.execute(
        "SELECT id, username FROM users WHERE username = ?", (username,)
    ).fetchone()
    if student is None:
        abort(404)
    try:
        grade_value = int(grade_text)
    except ValueError:
        abort(400)
    if not 0 <= grade_value <= 100:
        abort(400)
    if not db.execute(
        "SELECT 1 FROM enrollments WHERE user_id = ? AND course_id = ?",
        (student["id"], course_id),
    ).fetchone():
        abort(400, description="Student is not enrolled in this course.")

    aes_key = secrets.token_bytes(32)  # fresh 256-bit key per grade write
    nonce, ciphertext = aead.encrypt_record(
        aes_key, str(grade_value).encode("ascii"),
        _grade_aad(student["id"], course_id),
    )
    master = get_master_private_key(current_app)
    wrapped = keywrap.wrap_key(master.public_key(), aes_key)
    db.execute(
        "INSERT INTO grades (student_id, course_id, ciphertext, wrapped_key, nonce, grade) "
        "VALUES (?, ?, ?, ?, ?, NULL) "
        "ON CONFLICT(student_id, course_id) DO UPDATE SET ciphertext = excluded.ciphertext, "
        "wrapped_key = excluded.wrapped_key, nonce = excluded.nonce, grade = NULL",
        (student["id"], course_id, ciphertext, wrapped, nonce),
    )
    db.commit()
    return redirect(url_for("courses.roster", course_id=course_id))


# --- checkout / orders / receipts (Phase 5) -----------------------------------------
#
# Hosted-checkout model: card data never enters EduSecure. The student's
# "simulate" buttons trigger a server-side call to gateway_sim, which notifies
# the app with a signed webhook. ONLY the verified webhook handler changes
# order state or creates enrollments (routes/webhook.py).


def _webhook_key() -> bytes:
    return current_app.extensions["webhook_key"]


def _own_order_or_403(order_id: int):
    order = models.get_db().execute(
        "SELECT * FROM orders WHERE id = ?", (order_id,)
    ).fetchone()
    if order is None:
        abort(404)
    if order["user_id"] != g.user["id"]:
        abort(403)  # a student can only ever see their own orders
    return order


@bp.post("/courses/<int:course_id>/checkout")
@auth.login_required
def checkout(course_id: int):
    db = models.get_db()
    course = db.execute("SELECT * FROM courses WHERE id = ?", (course_id,)).fetchone()
    if course is None:
        abort(404)
    if course["price_piasters"] <= 0:
        abort(400, description="free course — use enroll")
    if db.execute(
        "SELECT 1 FROM enrollments WHERE user_id = ? AND course_id = ?",
        (g.user["id"], course_id),
    ).fetchone():
        abort(400, description="already enrolled")
    existing = db.execute(
        "SELECT id FROM orders WHERE user_id = ? AND course_id = ? AND status = 'pending'",
        (g.user["id"], course_id),
    ).fetchone()
    if existing:
        return redirect(url_for("courses.order_page", order_id=existing["id"]))

    gateway_order_ref = "ord_" + secrets.token_hex(12)
    ok, _ = gateway_client.create_order(
        current_app.config["EDUSEC"], _webhook_key(),
        gateway_order_ref, course["price_piasters"], "EGP",
    )
    if not ok:
        abort(502, description="payment gateway unavailable")
    cur = db.execute(
        "INSERT INTO orders (user_id, course_id, amount_piasters, currency, status, "
        "gateway_order_ref, created_at) VALUES (?, ?, ?, 'EGP', 'pending', ?, ?)",
        (g.user["id"], course_id, course["price_piasters"], gateway_order_ref, time.time()),
    )
    db.commit()
    return redirect(url_for("courses.order_page", order_id=cur.lastrowid))


@bp.get("/orders/<int:order_id>")
@auth.login_required
def order_page(order_id: int):
    order = _own_order_or_403(order_id)
    course_title = models.get_db().execute(
        "SELECT title FROM courses WHERE id = ?", (order["course_id"],)
    ).fetchone()["title"]
    return render_template(
        "order.html", order=order, course_title=course_title,
        gw_error=request.args.get("gw_error") == "1",
    )


@bp.post("/orders/<int:order_id>/simulate")
@auth.login_required
def simulate_payment(order_id: int):
    order = _own_order_or_403(order_id)
    if order["status"] != "pending":
        return redirect(url_for("courses.order_page", order_id=order_id))
    outcome = request.form.get("outcome")
    if outcome not in ("success", "failure"):
        abort(400)
    # server-side call to the gateway; the gateway then sends the signed
    # webhook. This route NEVER changes order state itself.
    ok, _ = gateway_client.pay(
        current_app.config["EDUSEC"], _webhook_key(),
        order["gateway_order_ref"], outcome,
    )
    if not ok:
        course_title = models.get_db().execute(
            "SELECT title FROM courses WHERE id = ?", (order["course_id"],)
        ).fetchone()["title"]
        return render_template(
            "order.html", order=order, course_title=course_title, gw_error=True
        ), 200
    return redirect(url_for("courses.order_page", order_id=order_id))


@bp.get("/orders/<int:order_id>/receipt")
@auth.login_required
def receipt(order_id: int):
    order = _own_order_or_403(order_id)
    if order["status"] != "paid":
        abort(400, description="receipt available once the order is paid")
    db = models.get_db()
    event = db.execute(
        "SELECT event_id, received_at FROM webhook_events WHERE order_id = ? "
        "AND event = 'payment.succeeded' ORDER BY received_at DESC LIMIT 1",
        (order_id,),
    ).fetchone()
    payload = {
        "type": "payment-receipt",
        "order_id": order["id"],
        "event_id": event["event_id"],
        "user_id": order["user_id"],
        "course_id": order["course_id"],
        "amount_piasters": order["amount_piasters"],
        "currency": order["currency"],
        "status": order["status"],
        "gateway_order_ref": order["gateway_order_ref"],
        "paid_at": int(event["received_at"]),
    }
    # sign the exact canonical-JSON bytes with the dedicated SIGNING LEAF key
    # (chain: signing leaf -> Issuer -> pinned Root; never the TLS key, and the
    # Issuer PRIVATE key is never loaded at runtime — docs/key_plan.md)
    data = canonical.canonical_json(payload)
    signature = signing.sign_bytes(get_signing_key(current_app), data)
    envelope = {
        "receipt": payload,
        "signature": signature,
        "signing_cert_pem": signing_cert_pem(current_app).decode("ascii"),
        "issuer_cert_pem": issuer_cert_pem(current_app).decode("ascii"),
        "signed_bytes": "canonical_json(receipt)",
    }
    return current_app.response_class(
        json.dumps(envelope, indent=2), mimetype="application/json"
    )
