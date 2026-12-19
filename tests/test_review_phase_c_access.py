"""Phase C route denial matrix; every protected POST supplies valid CSRF."""
import time

import pytest

from app import create_app, models
from app.auth import COOKIE_NAME
from app.config import Settings
from gateway_sim.gateway import create_gateway
from test_phase8_channel import env
from test_phase3_auth import csrf_from, get, login, make_user, post, session_cookie

PROTECTED = [
    ("GET", "/dashboard"), ("GET", "/courses/new"), ("POST", "/courses/new"),
    ("GET", "/courses/1"), ("GET", "/courses/1/roster"),
    ("POST", "/courses/1/price"), ("POST", "/courses/1/enroll"),
    ("POST", "/courses/1/upload"), ("POST", "/courses/1/grade"),
    ("GET", "/files/1/download"), ("POST", "/courses/1/checkout"),
    ("GET", "/orders/1"), ("POST", "/orders/1/simulate"),
    ("GET", "/orders/1/receipt"), ("POST", "/courses/1/certificate"),
    ("GET", "/courses/1/certificate/download"),
]
INSTRUCTOR = [(method, path) for method, path in PROTECTED if
              path in ("/courses/new", "/courses/1/roster", "/courses/1/price",
                       "/courses/1/upload", "/courses/1/grade")]
FORM_POSTS = [path for method, path in PROTECTED if method == "POST"] + ["/login", "/register", "/logout"]


@pytest.fixture(scope="module")
def access_app(tmp_path_factory):
    root = tmp_path_factory.mktemp("phase-c-access")
    settings = Settings(root=root, host="127.0.0.1", port=0, keys_dir=root / "keys",
                        database=root / "test.db", vault_dir=root / "vault",
                        root_secret=b"T" * 32, master_key_passphrase="fake-test-only")
    target = create_app(settings)
    for name, role in [("owner", "instructor"), ("other_teacher", "instructor"),
                       ("student", "student"), ("outsider", "student")]:
        make_user(target, name, "FAKE-phase-C-password", role)
    with target.app_context():
        db = models.get_db()
        db.execute("INSERT INTO courses (id,title,owner_id,price_piasters,created_at) VALUES (1,'Course',1,100,0)")
        db.execute("INSERT INTO enrollments (user_id,course_id,created_at) VALUES (3,1,0)")
        db.execute("INSERT INTO files (id,course_id,uploader_id,title,original_name,created_at) VALUES (1,1,1,'Private material','x.txt',0)")
        db.execute("INSERT INTO orders (id,user_id,course_id,amount_piasters,created_at) VALUES (1,3,1,100,0)")
        # Deliberately inert metadata: denial must happen before crypto/loading.
        db.execute("INSERT INTO certificates (certificate_id,student_id,course_id,payload,signature,signing_cert_pem,issuer_cert_pem,created_at) VALUES ('fixture-id',3,1,'{}','','','',0)")
        db.commit()
    return target


def request_with_csrf(client, method, path):
    token = csrf_from(get(client, "/login"))
    return client.open(path, method=method, base_url="https://localhost/",
                       data={"csrf_token": token, "price_egp": "1.00", "username": "student",
                             "grade": "80", "outcome": "success", "title": "attempted"})


@pytest.mark.parametrize("method,path", PROTECTED)
def test_each_protected_route_rejects_anonymous(access_app, method, path):
    client = access_app.test_client()
    response = request_with_csrf(client, method, path)
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


@pytest.mark.parametrize("method,path", INSTRUCTOR)
def test_each_instructor_route_rejects_student(access_app, method, path):
    client = access_app.test_client()
    assert login(client, "student", "FAKE-phase-C-password").status_code == 302
    assert request_with_csrf(client, method, path).status_code == 403


@pytest.mark.parametrize("method,path", [(m, p) for m, p in INSTRUCTOR if p != "/courses/new"])
def test_each_course_management_route_rejects_nonowner(access_app, method, path):
    client = access_app.test_client()
    assert login(client, "other_teacher", "FAKE-phase-C-password").status_code == 302
    assert request_with_csrf(client, method, path).status_code == 403


@pytest.mark.parametrize("path", FORM_POSTS)
def test_each_form_post_rejects_missing_csrf(access_app, path):
    client = access_app.test_client()
    assert login(client, "owner", "FAKE-phase-C-password").status_code == 302
    assert post(client, path, {}).status_code == 403


@pytest.mark.parametrize("method,path,expected", [
    ("GET", "/files/1/download", 403), ("GET", "/orders/1", 403),
    ("GET", "/orders/1/receipt", 403), ("POST", "/orders/1/simulate", 403),
    ("GET", "/courses/1/certificate/download", 404), ("POST", "/courses/1/certificate", 403),
])
def test_each_personal_resource_denies_other_student(access_app, method, path, expected):
    client = access_app.test_client()
    assert login(client, "outsider", "FAKE-phase-C-password").status_code == 302
    assert request_with_csrf(client, method, path).status_code == expected
    page = get(client, "/courses/1")
    assert page.status_code == 200 and b"Private material" not in page.data


def test_server_session_expiry_and_logout_reject_old_cookie(access_app):
    client = access_app.test_client()
    assert login(client, "student", "FAKE-phase-C-password").status_code == 302
    old_cookie = session_cookie(client)
    token = csrf_from(get(client, "/dashboard"))
    assert post(client, "/logout", {"csrf_token": token}).status_code == 302
    client.set_cookie(COOKIE_NAME, old_cookie)
    assert get(client, "/dashboard").status_code == 302
    assert login(client, "student", "FAKE-phase-C-password").status_code == 302
    with access_app.app_context():
        db = models.get_db()
        db.execute("UPDATE sessions SET expires_at=? WHERE user_id=3", (time.time() - 1,))
        db.commit()
    assert get(client, "/dashboard").status_code == 302


@pytest.mark.parametrize("target", ["https://example.invalid/", "//example.invalid/", "/\\example.invalid/"])
def test_login_rejects_external_redirect_target(access_app, target):
    client = access_app.test_client()
    token = csrf_from(get(client, "/login"))
    response = client.post("/login", query_string={"next": target}, base_url="https://localhost/",
                           data={"csrf_token": token, "username": "student", "password": "FAKE-phase-C-password"})
    assert response.status_code == 302 and response.headers["Location"] == "/"


@pytest.mark.parametrize("path,expected", [("/", 200), ("/security", 200), ("/verify", 200),
                                         ("/verify/unknown", 404), ("/static/missing", 404)])
def test_public_routes_remain_public_and_deny_unknown_resources(access_app, path, expected):
    client = access_app.test_client()
    assert get(client, path).status_code == expected
    # Valid CSRF lets routing enforce the unsupported-method denial.
    assert request_with_csrf(client, "POST", path).status_code == 405


def test_gateway_static_denies_missing_resource_and_post():
    gateway = create_gateway("ab" * 32, "http://localhost/unused")
    client = gateway.test_client()
    assert client.get("/static/missing").status_code == 404
    assert client.post("/static/missing").status_code == 405


@pytest.mark.parametrize("payload", [None, [], {}, {"client_pubkey": "!", "client_nonce": "!"}])
def test_channel_handshake_malformed_fields_rejected_cleanly(env, payload, caplog):
    response = env["app"].test_client().post("/channel/handshake", json=payload)
    assert response.status_code == 400
    assert b"Traceback" not in response.data
    assert not [r for r in caplog.records if r.levelno >= 40]


def test_owner_cannot_grade_unenrolled_student(access_app):
    client = access_app.test_client()
    assert login(client, "owner", "FAKE-phase-C-password").status_code == 302
    token = csrf_from(get(client, "/dashboard"))
    assert post(client, "/courses/1/grade", {"csrf_token": token, "username": "outsider", "grade": "80"}).status_code == 400
    with access_app.app_context():
        assert models.get_db().execute("SELECT count(*) FROM grades").fetchone()[0] == 0


def test_receipt_requires_own_order_to_be_paid(access_app):
    client = access_app.test_client()
    assert login(client, "student", "FAKE-phase-C-password").status_code == 302
    assert get(client, "/orders/1/receipt").status_code == 400


def test_checkout_rejects_already_enrolled_student(access_app):
    client = access_app.test_client()
    assert login(client, "student", "FAKE-phase-C-password").status_code == 302
    assert request_with_csrf(client, "POST", "/courses/1/checkout").status_code == 400
