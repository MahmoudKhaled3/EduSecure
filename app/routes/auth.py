"""Authentication routes (Phase 3): register, login (lockout + timing parity), logout.

ONE generic error message for every login failure — unknown user, wrong
password, locked account, locked IP. Unlocked unknown usernames run a real
dummy PBKDF2 verification; cold/locked-path timing limits are documented.
"""
from __future__ import annotations

import re
import sqlite3
import time

from flask import Blueprint, g, redirect, render_template, request, url_for

from .. import auth, models
from crypto import passwords

bp = Blueprint("auth", __name__)

GENERIC_LOGIN_ERROR = "Invalid username or password."
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
MIN_PASSWORD_LEN = 8


def _client_ip() -> str:
    return request.remote_addr or "unknown"


@bp.route("/register", methods=["GET", "POST"])
def register():
    errors: list[str] = []
    form = {"username": "", "role": "student"}
    if request.method == "POST":
        db = models.get_db()
        ip = _client_ip()
        ip_row = db.execute("SELECT locked_until FROM ip_failures WHERE ip = ?", (ip,)).fetchone()
        if ip_row and ip_row["locked_until"] > time.time():
            return render_template(
                "register.html", errors=["Unable to register. Please try again later."], form=form
            ), 403
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        role = request.form.get("role") or "student"
        form = {"username": username, "role": role}
        if not _USERNAME_RE.match(username):
            errors.append("Username must be 3-64 characters (letters, digits, dot, underscore, hyphen).")
        if len(password) < MIN_PASSWORD_LEN:
            errors.append(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
        if role not in ("student", "instructor"):
            errors.append("Role must be student or instructor.")
        if not errors:
            db = models.get_db()
            try:
                cur = db.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (username, passwords.hash_password(password), role, time.time()),
                )
            except sqlite3.IntegrityError:
                errors.append("That username is already registered.")
            else:
                sid = auth.open_session(db, cur.lastrowid, ip, reset_ip_failures=False)
                db.commit()
                resp = redirect(url_for("core.dashboard"))
                auth.apply_session_cookie(resp, sid)
                return resp
    return render_template("register.html", errors=errors, form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    username = ""
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip = _client_ip()
        db = models.get_db()
        # Serialize admission through result recording across SQLite users,
        # including separate worker processes. Recheck locks after acquisition.
        db.execute("BEGIN IMMEDIATE")
        now = time.time()
        ip_row = db.execute("SELECT locked_until FROM ip_failures WHERE ip = ?", (ip,)).fetchone()
        if ip_row and ip_row["locked_until"] > now:
            error = GENERIC_LOGIN_ERROR
        else:
            user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if user is None:
                passwords.dummy_verify(password)  # timing parity for unknown usernames
                auth.register_failed_login(db, None, ip, now)
                db.commit()
                error = GENERIC_LOGIN_ERROR
            elif user["locked_until"] > now:
                # Count the source failure without extending an existing account lock.
                auth.register_failed_login(db, None, ip, now)
                db.commit()
                error = GENERIC_LOGIN_ERROR  # same generic message for every failure
            elif not passwords.verify_password(password, user["password_hash"]):
                auth.register_failed_login(db, user, ip, now)
                db.commit()
                error = GENERIC_LOGIN_ERROR
            else:
                sid = auth.open_session(db, user["id"], ip)
                db.commit()
                resp = redirect(auth.safe_next_target(request.args.get("next")))
                auth.apply_session_cookie(resp, sid)
                return resp
        db.commit()  # also release admission when an active IP lock short-circuits
    return render_template(
        "login.html", error=error, username=username, next=request.args.get("next") or ""
    )


@bp.post("/logout")
def logout():
    if g.get("user") is not None and g.get("sid"):
        auth.close_session(models.get_db(), g.sid)
        models.get_db().commit()
    resp = redirect(url_for("core.index"))
    resp.delete_cookie(auth.COOKIE_NAME, path="/")
    return resp
