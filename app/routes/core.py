"""Core routes: landing page, role-aware dashboard, and the public security page."""
from flask import Blueprint, current_app, g, render_template

from .. import auth, models

bp = Blueprint("core", __name__)


@bp.get("/")
def index():
    return render_template("index.html")


@bp.get("/security")
def security():
    """Public "How EduSecure protects you" page with live certificate fingerprints."""
    from crypto.certs import cert_fingerprint, load_cert_pem

    settings = current_app.config["EDUSEC"]
    certs_info = []
    for label, filename in (
        ("Root CA", "ca_root_cert.pem"),
        ("Issuer CA", "issuer_cert.pem"),
        ("TLS leaf", "tls_leaf_cert.pem"),
        ("Signing leaf", "signing_leaf_cert.pem"),
    ):
        path = settings.keys_dir / filename
        if path.exists():
            certs_info.append((label, cert_fingerprint(load_cert_pem(path))))
    return render_template("security.html", certs=certs_info)


@bp.get("/dashboard")
@auth.login_required
def dashboard():
    db = models.get_db()
    if g.user["role"] == "instructor":
        courses = db.execute(
            "SELECT * FROM courses WHERE owner_id = ? ORDER BY id", (g.user["id"],)
        ).fetchall()
        return render_template("dashboard_instructor.html", courses=courses)
    enrolled = db.execute(
        "SELECT c.* FROM enrollments e JOIN courses c ON c.id = e.course_id "
        "WHERE e.user_id = ? ORDER BY e.id",
        (g.user["id"],),
    ).fetchall()
    catalog = db.execute("SELECT * FROM courses ORDER BY id").fetchall()
    orders = db.execute(
        "SELECT o.*, c.title AS course_title FROM orders o "
        "JOIN courses c ON c.id = o.course_id WHERE o.user_id = ? ORDER BY o.id DESC",
        (g.user["id"],),
    ).fetchall()
    return render_template(
        "dashboard_student.html",
        enrolled=enrolled,
        catalog=catalog,
        enrolled_ids={c["id"] for c in enrolled},
        orders=orders,
    )
