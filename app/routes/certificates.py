"""Certificate routes (Phase 6): issuance (enrolled + graded students only),
owner-only download, and the PUBLIC verify page.

The verify page is public by design (anyone holding a certificate id can
check it), but verification always runs against the PINNED root CA file on
the server — never a root embedded in the envelope.
"""
from __future__ import annotations

import json

from cryptography import x509
from flask import Blueprint, abort, current_app, g, redirect, render_template, request, url_for

from .. import auth, models
from ..certificates import build_payload, compute_id, verify_document
from ..vault import get_signing_key
from crypto import signing
from crypto.certs import cert_fingerprint, load_cert_pem

bp = Blueprint("certificates", __name__)


def _pinned_root_cert() -> x509.Certificate:
    """The pinned Root CA — loaded from the server's keys directory, cached."""
    if "root_cert" not in current_app.extensions:
        settings = current_app.config["EDUSEC"]
        current_app.extensions["root_cert"] = load_cert_pem(settings.keys_dir / "ca_root_cert.pem")
    return current_app.extensions["root_cert"]


def _own_certificate_or_404(course_id: int):
    return models.get_db().execute(
        "SELECT * FROM certificates WHERE student_id = ? AND course_id = ?",
        (g.user["id"], course_id),
    ).fetchone()


@bp.post("/courses/<int:course_id>/certificate")
@auth.login_required
def issue(course_id: int):
    """Issue the completion certificate for the CURRENT student (idempotent).

    Requires enrollment AND a (decrypted) grade — certificates only exist for
    enrolled students with a grade."""
    db = models.get_db()
    course = db.execute("SELECT * FROM courses WHERE id = ?", (course_id,)).fetchone()
    if course is None:
        abort(404)
    if not db.execute(
        "SELECT 1 FROM enrollments WHERE user_id = ? AND course_id = ?",
        (g.user["id"], course_id),
    ).fetchone():
        abort(403)  # only enrolled students get certificates
    from .courses import _decrypt_grade_value

    grade_row = db.execute(
        "SELECT * FROM grades WHERE student_id = ? AND course_id = ?",
        (g.user["id"], course_id),
    ).fetchone()
    grade_text = _decrypt_grade_value(grade_row) if grade_row and grade_row["ciphertext"] else None
    if grade_text is None:
        abort(400, description="certificate requires a grade")

    existing = _own_certificate_or_404(course_id)
    if existing:
        return redirect(url_for("certificates.verify_page", certificate_id=existing["certificate_id"]))

    payload = build_payload(g.user["username"], g.user["id"], course_id,
                            course["title"], int(grade_text))
    certificate_id = compute_id(payload)
    data = canonical_bytes(payload)
    signature = signing.sign_bytes(get_signing_key(current_app), data)
    from ..vault import issuer_cert_pem, signing_cert_pem

    db.execute(
        "INSERT INTO certificates (certificate_id, student_id, course_id, payload, "
        "signature, signing_cert_pem, issuer_cert_pem, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (certificate_id, g.user["id"], course_id, payload_to_str(payload), signature,
         signing_cert_pem(current_app).decode("ascii"),
         issuer_cert_pem(current_app).decode("ascii"), _now()),
    )
    db.commit()
    return redirect(url_for("certificates.verify_page", certificate_id=certificate_id))


@bp.get("/courses/<int:course_id>/certificate/download")
@auth.login_required
def download(course_id: int):
    """Owner-only: serve the stored certificate document (envelope JSON)."""
    row = _own_certificate_or_404(course_id)
    if row is None:
        abort(404)
    envelope = {
        "certificate": json.loads(row["payload"]),
        "certificate_id": row["certificate_id"],
        "signature": row["signature"],
        "signing_cert_pem": row["signing_cert_pem"],
        "issuer_cert_pem": row["issuer_cert_pem"],
        "signed_bytes": "canonical_json(certificate)",
    }
    return current_app.response_class(
        json.dumps(envelope, indent=2), mimetype="application/json"
    )


@bp.get("/verify")
def verify_form():
    """Public entry point: paste a certificate id, get the verification page."""
    certificate_id = request.args.get("certificate_id", "").strip()
    if certificate_id:
        return redirect(url_for("certificates.verify_page", certificate_id=certificate_id))
    return render_template("verify_form.html")


@bp.get("/verify/<certificate_id>")
def verify_page(certificate_id: str):
    """PUBLIC verification page: recompute the id, check the chain against the
    pinned root FILE, verify the signature. Jinja autoescaping (always on in
    Flask) renders every payload field."""
    row = models.get_db().execute(
        "SELECT * FROM certificates WHERE certificate_id = ?", (certificate_id,)
    ).fetchone()
    if row is None:
        abort(404)
    valid = False
    signing_fingerprint = ""
    try:
        verify_document(
            json.loads(row["payload"]), row["certificate_id"], row["signature"],
            row["signing_cert_pem"].encode("ascii"), row["issuer_cert_pem"].encode("ascii"),
            _pinned_root_cert(),
        )
        valid = True
        signing_fingerprint = cert_fingerprint(
            x509.load_pem_x509_certificate(row["signing_cert_pem"].encode("ascii"))
        )
    except ValueError:
        pass  # generic INVALID — no oracle about which check failed
    payload = json.loads(row["payload"]) if valid else {}
    return render_template(
        "verify.html", valid=valid, payload=payload,
        certificate_id=row["certificate_id"],
        signing_fingerprint=signing_fingerprint,
    )


# tiny local helpers to keep imports tidy
def canonical_bytes(payload: dict) -> bytes:
    from crypto import canonical

    return canonical.canonical_json(payload)


def payload_to_str(payload: dict) -> str:
    return canonical_bytes(payload).decode("utf-8")


def _now() -> float:
    import time

    return time.time()
