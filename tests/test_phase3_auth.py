"""Phase 3 tests: passwords, lockout (per account + per IP), session cookies
and rotation, CSRF, roles and server-side access control.

Web flows go through the real Flask test client over an https base URL so
Secure cookies are honored end to end. The statistical timing test drives the
real login route with a unique source IP per attempt so per-IP lockout never
fires and every attempt runs a full PBKDF2 pass.
"""
import re
import sqlite3
import statistics
import time

import pytest

from app import create_app
from app.auth import COOKIE_NAME, make_cookie_value, read_cookie_value
from app.config import Settings
from crypto import passwords

BASE = "https://localhost/"
GENERIC = "Invalid username or password."
CSRF_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')


@pytest.fixture()
def app(tmp_path):
    settings = Settings(
        root=tmp_path,
        host="127.0.0.1",
        port=0,
        keys_dir=tmp_path / "keys",
        database=tmp_path / "instance" / "test.db",
        vault_dir=tmp_path / "vault",
        root_secret=b"\x33" * 32,
        master_key_passphrase="test",
    )
    return create_app(settings)


@pytest.fixture()
def client(app):
    return app.test_client()


# --- helpers -----------------------------------------------------------------


def get(client, path, **kwargs):
    return client.get(path, base_url=BASE, **kwargs)


def post(client, path, data=None, ip="127.0.0.1", **kwargs):
    return client.post(
        path, data=data or {}, base_url=BASE,
        environ_overrides={"REMOTE_ADDR": ip}, **kwargs,
    )


def csrf_from(resp):
    match = CSRF_RE.search(resp.get_data(as_text=True))
    assert match, "csrf token missing from page"
    return match.group(1)


def register(client, username, password, role="student", ip="127.0.0.1"):
    token = csrf_from(get(client, "/register"))
    return post(
        client, "/register",
        {"username": username, "password": password, "role": role, "csrf_token": token},
        ip=ip,
    )


def login(client, username, password, ip="127.0.0.1"):
    token = csrf_from(get(client, "/login"))
    return post(
        client, "/login",
        {"username": username, "password": password, "csrf_token": token},
        ip=ip,
    )


def make_user(app, username, password, role="student"):
    conn = sqlite3.connect(app.config["EDUSEC"].database)
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, passwords.hash_password(password), role, time.time()),
        )
        conn.commit()
    finally:
        conn.close()


def db_query(app, sql, args=()):
    conn = sqlite3.connect(app.config["EDUSEC"].database)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def session_cookie(client):
    cookie = client.get_cookie(COOKIE_NAME)
    return cookie.value if cookie else None


def login_instructor(app, client, username):
    make_user(app, username, f"{username}-password", role="instructor")
    login(client, username, f"{username}-password")


def create_course(app, client, title, price_egp="0"):
    token = csrf_from(get(client, "/courses/new"))
    resp = post(client, "/courses/new",
                {"title": title, "description": "d", "price_egp": price_egp,
                 "csrf_token": token})
    return int(resp.headers["Location"].rstrip("/").rsplit("/", 1)[1])


# --- password hashing ----------------------------------------------------------


def test_password_hash_format_and_roundtrip():
    encoded = passwords.hash_password("correct horse battery staple")
    parts = encoded.split("$")
    assert parts[0] == "pbkdf2_sha256"
    assert parts[1] == "600000"
    assert len(parts) == 4
    assert passwords.verify_password("correct horse battery staple", encoded)
    assert not passwords.verify_password("wrong password", encoded)


def test_password_verify_rejects_tampered_hash():
    encoded = passwords.hash_password("hunter2hunter2")
    bad = encoded[:-4] + "AAAA"
    assert not passwords.verify_password("hunter2hunter2", bad)
    assert not passwords.verify_password("x", "not-a-valid-hash")


def test_unique_salts():
    assert passwords.hash_password("same") != passwords.hash_password("same")


# --- cookie primitive ------------------------------------------------------------


def test_expired_or_tampered_cookie_value_rejected(app):
    with app.app_context():  # cookie helpers read the key from current_app
        expired = make_cookie_value("sid123", time.time() - 100)
        assert read_cookie_value(expired) is None
        fresh = make_cookie_value("sid123", time.time() + 3600)
        assert read_cookie_value(fresh) == "sid123"
        tampered = fresh[:-6] + ("AAAAAA" if not fresh.endswith("AAAAAA") else "BBBBBB")
        assert read_cookie_value(tampered) is None


# --- registration and login flow ---------------------------------------------------


def test_register_validates_input(client, app):
    token = csrf_from(get(client, "/register"))
    resp = post(client, "/register",
                {"username": "x", "password": "short", "role": "admin",
                 "csrf_token": token})
    body = resp.get_data(as_text=True)
    assert "Username must be" in body
    assert "at least 8" in body
    assert "Role must be" in body
    assert db_query(app, "SELECT COUNT(*) FROM users")[0][0] == 0


def test_register_duplicate_username(client):
    register(client, "dupuser", "dup-password-1")
    token = csrf_from(get(client, "/register"))
    resp = post(client, "/register",
                {"username": "dupuser", "password": "dup-password-2",
                 "role": "student", "csrf_token": token})
    assert "already registered" in resp.get_data(as_text=True)


def test_register_login_logout_flow(client):
    resp = register(client, "flowuser", "flow-password-1")
    assert resp.status_code == 302  # auto-logged-in after registration
    dash = get(client, "/dashboard")
    assert dash.status_code == 200
    assert "flowuser" in dash.get_data(as_text=True)
    token = csrf_from(dash)  # sign-out form on the dashboard
    resp = post(client, "/logout", {"csrf_token": token})
    assert resp.status_code == 302
    assert get(client, "/dashboard").status_code == 302  # logged out


def test_dashboard_requires_login(client):
    resp = get(client, "/dashboard")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_login_generic_error_for_unknown_and_wrong_password(client, app):
    make_user(app, "realuser", "real-password-1")
    token = csrf_from(get(client, "/login"))
    r_unknown = post(client, "/login",
                     {"username": "ghost-user", "password": "whatever-123",
                      "csrf_token": token}, ip="10.1.0.1")
    r_wrong = post(client, "/login",
                   {"username": "realuser", "password": "wrong-password",
                    "csrf_token": token}, ip="10.1.0.2")
    assert GENERIC in r_unknown.get_data(as_text=True)
    assert GENERIC in r_wrong.get_data(as_text=True)


# --- lockout -------------------------------------------------------------------


def test_lockout_per_account(app, client):
    make_user(app, "acctuser", "acct-password-1")
    for i in range(5):
        token = csrf_from(get(client, "/login"))
        post(client, "/login",
             {"username": "acctuser", "password": "bad-pass-xyz", "csrf_token": token},
             ip=f"10.2.0.{i}")
    rows = db_query(app, "SELECT failed_logins, locked_until FROM users WHERE username='acctuser'")
    assert rows[0][0] == 5
    assert rows[0][1] > time.time()
    # correct password from a fresh IP is still rejected while the account is locked
    token = csrf_from(get(client, "/login"))
    resp = post(client, "/login",
                {"username": "acctuser", "password": "acct-password-1", "csrf_token": token},
                ip="10.2.9.9")
    assert GENERIC in resp.get_data(as_text=True)


def test_lockout_per_ip(app, client):
    make_user(app, "victim1", "victim1-password")
    make_user(app, "victim2", "victim2-password")
    for _ in range(5):
        token = csrf_from(get(client, "/login"))
        post(client, "/login",
             {"username": "victim1", "password": "bad-pass-xyz", "csrf_token": token},
             ip="10.3.0.7")
    ip_rows = db_query(app, "SELECT locked_until FROM ip_failures WHERE ip='10.3.0.7'")
    assert ip_rows and ip_rows[0][0] > time.time()
    # same IP, different account, CORRECT password -> rejected because the IP is locked
    token = csrf_from(get(client, "/login"))
    resp = post(client, "/login",
                {"username": "victim2", "password": "victim2-password", "csrf_token": token},
                ip="10.3.0.7")
    assert GENERIC in resp.get_data(as_text=True)
    # a different IP works for the same account
    token = csrf_from(get(client, "/login"))
    resp = post(client, "/login",
                {"username": "victim2", "password": "victim2-password", "csrf_token": token},
                ip="10.3.0.8")
    assert resp.status_code == 302


def test_successful_login_resets_counters(app, client):
    make_user(app, "resetuser", "reset-password-1")
    for _ in range(3):
        token = csrf_from(get(client, "/login"))
        post(client, "/login",
             {"username": "resetuser", "password": "bad-pass-xyz", "csrf_token": token},
             ip="10.4.0.1")
    assert db_query(app, "SELECT failed_logins FROM users WHERE username='resetuser'")[0][0] == 3
    token = csrf_from(get(client, "/login"))
    resp = post(client, "/login",
                {"username": "resetuser", "password": "reset-password-1", "csrf_token": token},
                ip="10.4.0.1")
    assert resp.status_code == 302
    assert db_query(app, "SELECT failed_logins, locked_until FROM users WHERE username='resetuser'")[0] == (0, 0)
    assert db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip='10.4.0.1'")[0] == (0, 0)


def test_locked_account_and_wrong_password_identical_response(app, client):
    """Same message AND same status code AND byte-identical body for a locked
    account (correct password) and a wrong password — no oracle either way."""
    make_user(app, "cmpuser", "cmp-password-1")
    for i in range(5):
        token = csrf_from(get(client, "/login"))
        post(client, "/login",
             {"username": "cmpuser", "password": "bad-pass-xyz", "csrf_token": token},
             ip=f"10.11.0.{i}")
    token = csrf_from(get(client, "/login"))
    r_locked = post(client, "/login",
                    {"username": "cmpuser", "password": "cmp-password-1", "csrf_token": token},
                    ip="10.11.9.9")
    token = csrf_from(get(client, "/login"))
    r_wrong = post(client, "/login",
                   {"username": "cmpuser", "password": "totally-wrong", "csrf_token": token},
                   ip="10.11.9.8")
    assert r_locked.status_code == r_wrong.status_code == 200
    assert GENERIC in r_locked.get_data(as_text=True)
    assert GENERIC in r_wrong.get_data(as_text=True)
    assert r_locked.get_data(as_text=True) == r_wrong.get_data(as_text=True)


def test_lockout_uses_remote_addr_not_x_forwarded_for(app, client):
    """Failures count against request.remote_addr; X-Forwarded-For is ignored
    (no proxy header parsing is trusted for security decisions)."""
    make_user(app, "xffuser", "xffuser-password-1")
    for _ in range(5):
        token = csrf_from(get(client, "/login"))
        post(client, "/login",
             {"username": "xffuser", "password": "bad-pass-xyz", "csrf_token": token},
             ip="10.12.0.5", headers={"X-Forwarded-For": "9.9.9.9"})
    rows_real = db_query(app, "SELECT count FROM ip_failures WHERE ip='10.12.0.5'")
    rows_xff = db_query(app, "SELECT count FROM ip_failures WHERE ip='9.9.9.9'")
    assert rows_real and rows_real[0][0] == 5
    assert rows_xff == []


# --- timing parity (statistical, route level) -------------------------------------


def test_timing_parity_unknown_vs_known_username(app, client):
    """Statistical check: the login route must spend the same time on an
    unknown username (dummy PBKDF2 pass) as on a known one (real verify).

    Each attempt uses a unique source IP and the account counter is reset
    between attempts, so lockout never short-circuits the crypto.
    """
    make_user(app, "knownuser", "known-password-1")
    token = csrf_from(get(client, "/login"))
    unknown_times, known_times = [], []
    for i in range(8):
        t0 = time.perf_counter()
        post(client, "/login",
             {"username": "definitely-not-a-user", "password": "wrong-pass-abc",
              "csrf_token": token}, ip=f"10.5.0.{i}")
        unknown_times.append(time.perf_counter() - t0)

        conn = sqlite3.connect(app.config["EDUSEC"].database)
        conn.execute("UPDATE users SET failed_logins=0, locked_until=0 WHERE username='knownuser'")
        conn.commit()
        conn.close()

        t0 = time.perf_counter()
        post(client, "/login",
             {"username": "knownuser", "password": "wrong-pass-abc",
              "csrf_token": token}, ip=f"10.6.0.{i}")
        known_times.append(time.perf_counter() - t0)

    mu, mk = statistics.median(unknown_times), statistics.median(known_times)
    # every attempt ran a real PBKDF2-HMAC-SHA256(600k) pass (no short-circuit)
    assert min(unknown_times + known_times) > 0.05
    ratio = mu / mk
    assert 0.6 <= ratio <= 1.7, (
        f"timing parity violated: unknown={mu:.3f}s known={mk:.3f}s ratio={ratio:.2f}"
    )


def test_unknown_user_runs_dummy_verification(app, client, monkeypatch):
    make_user(app, "spyuser", "spy-password-1")
    calls = []
    monkeypatch.setattr(passwords, "dummy_verify", lambda pw: calls.append(pw))
    token = csrf_from(get(client, "/login"))
    post(client, "/login",
         {"username": "no-such-user", "password": "whatever-123", "csrf_token": token},
         ip="10.7.0.1")
    assert calls == ["whatever-123"]


# --- sessions -------------------------------------------------------------------


def test_cookie_flags_on_login(app, client):
    make_user(app, "flaguser", "flag-password-1")
    resp = login(client, "flaguser", "flag-password-1")
    assert resp.status_code == 302
    set_cookie = resp.headers["Set-Cookie"]
    assert set_cookie.startswith(COOKIE_NAME + "=")
    assert "HttpOnly" in set_cookie
    assert "Secure" in set_cookie
    assert "SameSite=Lax" in set_cookie


def test_session_rotation_old_sid_rejected(app, client):
    register(client, "rotuser", "rot-password-1")  # auto-login -> sid1
    old_value = session_cookie(client)
    login(client, "rotuser", "rot-password-1")  # rotation -> sid2, sid1 revoked
    new_value = session_cookie(client)
    assert old_value and new_value
    assert old_value.split("|")[0] != new_value.split("|")[0]
    client.set_cookie(COOKIE_NAME, old_value)
    assert get(client, "/dashboard").status_code == 302  # old sid rejected
    client.set_cookie(COOKIE_NAME, new_value)
    assert get(client, "/dashboard").status_code == 200  # new sid works


def test_tampered_session_cookie_rejected(app, client):
    make_user(app, "tamperuser", "tamper-password-1")
    login(client, "tamperuser", "tamper-password-1")
    value = session_cookie(client)
    client.set_cookie(COOKIE_NAME, value[:-8] + "AAAAAAAA")
    assert get(client, "/dashboard").status_code == 302


# --- CSRF ----------------------------------------------------------------------


def test_csrf_missing_rejected(app, client):
    login_instructor(app, client, "csrfA")
    assert post(client, "/courses/new", {"title": "No CSRF", "price_egp": "0"}).status_code == 403


def test_csrf_invalid_rejected(app, client):
    login_instructor(app, client, "csrfB")
    resp = post(client, "/courses/new",
                {"title": "Bad CSRF", "price_egp": "0", "csrf_token": "deadbeef"})
    assert resp.status_code == 403


def test_csrf_cross_session_rejected(app, client):
    login_instructor(app, client, "csrfC")
    token_a = csrf_from(get(client, "/courses/new"))  # bound to csrfC's session
    login_instructor(app, client, "csrfD")  # new session for csrfD
    resp = post(client, "/courses/new",
                {"title": "Stolen token", "price_egp": "0", "csrf_token": token_a})
    assert resp.status_code == 403  # token from another session is invalid here
    resp = post(client, "/courses/new",
                {"title": "Own token", "price_egp": "0",
                 "csrf_token": csrf_from(get(client, "/courses/new"))})
    assert resp.status_code == 302  # own token works


# --- roles and access control ------------------------------------------------------


def test_anonymous_requests_to_instructor_routes(client):
    assert get(client, "/courses/new").status_code == 302  # redirected to login
    token = csrf_from(get(client, "/login"))
    resp = post(client, "/courses/new",
                {"title": "anon", "price_egp": "0", "csrf_token": token})
    assert resp.status_code == 302  # passes CSRF, but not authenticated


def test_student_cannot_access_instructor_routes(app, client):
    make_user(app, "plainstudent", "student-pass-1")
    login(client, "plainstudent", "student-pass-1")
    token = csrf_from(get(client, "/dashboard"))
    assert get(client, "/courses/new").status_code == 403
    assert post(client, "/courses/new",
                {"title": "sneaky", "price_egp": "0", "csrf_token": token}).status_code == 403


def test_instructor_ownership_enforced(app, client):
    login_instructor(app, client, "ownerA")
    course_id = create_course(app, client, "Owned course")
    login_instructor(app, client, "intruderB")
    token_b = csrf_from(get(client, "/courses/new"))
    assert post(client, f"/courses/{course_id}/price",
                {"price_egp": "1.00", "csrf_token": token_b}).status_code == 403
    assert get(client, f"/courses/{course_id}/roster").status_code == 403
    # the owner still manages their own course
    login(client, "ownerA", "ownerA-password")
    token_a = csrf_from(get(client, "/dashboard"))
    assert post(client, f"/courses/{course_id}/price",
                {"price_egp": "2.50", "csrf_token": token_a}).status_code == 302
    assert db_query(app, "SELECT price_piasters FROM courses WHERE id=?", (course_id,))[0][0] == 250


# --- enrollment gating ----------------------------------------------------------


def test_free_enroll_ok_paid_enroll_rejected_duplicate_blocked(app, client):
    login_instructor(app, client, "seller")
    free_id = create_course(app, client, "Free course", "0")
    paid_id = create_course(app, client, "Paid course", "250.00")
    make_user(app, "buyer", "buyer-password-1")
    login(client, "buyer", "buyer-password-1")
    token = csrf_from(get(client, "/dashboard"))
    resp = post(client, f"/courses/{free_id}/enroll", {"csrf_token": token})
    assert resp.status_code == 302
    assert db_query(app, "SELECT COUNT(*) FROM enrollments WHERE course_id=?", (free_id,))[0][0] == 1
    # paid course: the free-enroll route must reject it (enrollment only via webhook, Phase 5)
    resp = post(client, f"/courses/{paid_id}/enroll", {"csrf_token": token})
    assert resp.status_code == 403
    assert db_query(app, "SELECT COUNT(*) FROM enrollments WHERE course_id=?", (paid_id,))[0][0] == 0
    # duplicate enrollment stays a single row (UNIQUE constraint)
    post(client, f"/courses/{free_id}/enroll", {"csrf_token": token})
    assert db_query(app, "SELECT COUNT(*) FROM enrollments WHERE course_id=?", (free_id,))[0][0] == 1


def test_egp_parsing_uses_integer_piasters():
    from app.routes.courses import egp_text_to_piasters

    assert egp_text_to_piasters("250.00") == 25000
    assert egp_text_to_piasters("0") == 0
    assert egp_text_to_piasters("12.5") == 1250
    assert egp_text_to_piasters("abc") is None
    assert egp_text_to_piasters("-1") is None
    assert egp_text_to_piasters("1.234") is None
