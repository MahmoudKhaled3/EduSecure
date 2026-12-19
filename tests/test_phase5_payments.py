"""Phase 5 tests: payments — webhook HMAC over raw bytes, timestamp freshness,
amount/currency vs stored order, event dedup + atomic pending->paid + enrollment,
simulate buttons that never change state themselves, CSRF exemption scope,
order ownership, and ECDSA-signed receipts over canonical JSON.

Both processes run live: the app on a real HTTP socket (so gateway_sim can
deliver webhooks to it) and gateway_sim on its own socket (so the app's
server-side simulate calls reach it).
"""
import json
import os
import sqlite3
import time
import urllib.error
import urllib.request
import uuid

import pytest
from werkzeug.serving import make_server

from app import create_app
from app.config import Settings
from crypto import canonical, certs, signing
from crypto.keys import LABEL_WEBHOOK_HMAC, derive_key, write_private_pem
from gateway_sim import gateway as gateway_mod
from tests.test_phase3_auth import BASE, csrf_from, db_query, get, login, post
from tests.test_phase4_storage import ensure_course, ensure_login

GENERIC_PAID_BLOCKED = 403


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("p5")
    (tmp / "keys").mkdir()

    root_key = certs.generate_ecdsa_key()
    root = certs.generate_root_ca(root_key, org="EduSecure", ou="Test")
    issuer_key = certs.generate_ecdsa_key()  # stays IN MEMORY: runtime never needs it
    issuer = certs.generate_issuer(issuer_key, root, root_key, org="EduSecure", ou="Test")
    signing_key = certs.generate_ecdsa_key()
    signing_cert = certs.generate_signing_leaf(signing_key, issuer, issuer_key, org="EduSecure", ou="Test")
    (tmp / "keys" / "ca_root_cert.pem").write_bytes(certs.cert_to_pem(root))
    (tmp / "keys" / "issuer_cert.pem").write_bytes(certs.cert_to_pem(issuer))
    (tmp / "keys" / "signing_leaf_cert.pem").write_bytes(certs.cert_to_pem(signing_cert))
    write_private_pem(tmp / "keys" / "signing_leaf_key.pem", signing_key)

    # derive the webhook key first; the gateway receives ONLY this derived key
    webhook_key = derive_key(b"\x55" * 32, LABEL_WEBHOOK_HMAC)
    # gateway starts first (its port feeds the app settings); its webhook URL
    # is wired after the app server is up
    gw_app = gateway_mod.create_gateway(webhook_key.hex(), "http://placeholder/webhook", None)
    gw_srv = make_server("127.0.0.1", 0, gw_app, threaded=True)
    gw_port = gw_srv.server_address[1]
    gw_thread = __import__("threading").Thread(target=gw_srv.serve_forever, daemon=True)
    gw_thread.start()

    settings = Settings(
        root=tmp, host="127.0.0.1", port=0, keys_dir=tmp / "keys",
        database=tmp / "instance" / "test.db", vault_dir=tmp / "vault",
        root_secret=b"\x55" * 32, master_key_passphrase="p",
        gateway_base_url=f"http://127.0.0.1:{gw_port}",
    )
    application = create_app(settings)
    app_srv = make_server("127.0.0.1", 0, application, threaded=True)
    app_port = app_srv.server_address[1]
    app_thread = __import__("threading").Thread(target=app_srv.serve_forever, daemon=True)
    app_thread.start()
    os.environ["GATEWAY_WEBHOOK_URL"] = f"http://127.0.0.1:{app_port}/webhook"

    yield {
        "app": application, "settings": settings, "app_port": app_port,
        "gw_port": gw_port, "webhook_key": webhook_key,
        "root_pem": str(tmp / "keys" / "ca_root_cert.pem"),
        "issuer_pem": str(tmp / "keys" / "issuer_cert.pem"),
        "signing_pem": str(tmp / "keys" / "signing_leaf_cert.pem"),
    }
    app_srv.shutdown()
    gw_srv.shutdown()


@pytest.fixture()
def client(env):
    return env["app"].test_client()


# --- helpers -----------------------------------------------------------------


def send_webhook(env, payload: dict, key: bytes | None = None, raw: bytes | None = None,
                 timestamp: str | None = None):
    """Deliver a webhook over the real socket; HMAC over the exact raw bytes."""
    key = key or env["webhook_key"]
    body = raw if raw is not None else json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    ts = timestamp if timestamp is not None else str(int(time.time()))
    from crypto import webhook as wire

    req = urllib.request.Request(
        f"http://127.0.0.1:{env['app_port']}/webhook",
        data=body,
        headers={"X-GW-Timestamp": ts, "X-GW-Signature": wire.sign_message(key, ts, body),
                 "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw_err = exc.read()
        try:
            return exc.code, json.loads(raw_err or b"{}")
        except ValueError:
            return exc.code, {}


def create_paid_order(env, client, course_id):
    """Student checkout through the real UI -> pending order id."""
    token = csrf_from(get(client, "/dashboard"))
    resp = post(client, f"/courses/{course_id}/checkout", {"csrf_token": token})
    assert resp.status_code == 302
    return int(resp.headers["Location"].rstrip("/").rsplit("/", 1)[1])


def db_rows(env, sql, args=()):
    """sqlite3.Row-based query (phase3's db_query returns plain tuples)."""
    conn = sqlite3.connect(env["app"].config["EDUSEC"].database)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def order_row(env, order_id):
    return db_rows(env, "SELECT * FROM orders WHERE id = ?", (order_id,))[0]


def success_payload(order_row_):
    return {
        "event": "payment.succeeded",
        "event_id": uuid.uuid4().hex,
        "gateway_order_ref": order_row_["gateway_order_ref"],
        "amount_piasters": order_row_["amount_piasters"],
        "currency": order_row_["currency"],
    }


# --- the full happy path ---------------------------------------------------------


def test_full_checkout_flow_success_and_receipt(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 paid course", "seller5", price=25000)

    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    row = order_row(env, order_id)
    assert row["status"] == "pending"
    page = get(client, f"/orders/{order_id}")
    body = page.get_data(as_text=True)
    assert "250.00 EGP" in body and "pending" in body
    assert "Card details are never entered" in body

    # simulate success: app -> gateway -> signed webhook -> verified handler
    token = csrf_from(get(client, f"/orders/{order_id}"))
    resp = post(client, f"/orders/{order_id}/simulate",
                {"outcome": "success", "csrf_token": token})
    assert resp.status_code == 302

    row = order_row(env, order_id)
    assert row["status"] == "paid"
    assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE user_id=? AND course_id=?",
                    (row["user_id"], paid_id))[0][0] == 1

    # the receipt is ECDSA-signed canonical JSON by the SIGNING LEAF key —
    # chain signing leaf -> Issuer -> pinned root (issuer private key never used)
    resp = get(client, f"/orders/{order_id}/receipt")
    assert resp.status_code == 200
    envelope = json.loads(resp.get_data(as_text=True))
    signing_cert = certs.load_cert_pem(env["signing_pem"])
    issuer_cert = certs.load_cert_pem(env["issuer_pem"])
    root_cert = certs.load_cert_pem(env["root_pem"])
    certs.verify_chain([signing_cert, issuer_cert], root_cert)  # chain check
    signing.verify_bytes(signing_cert.public_key(),
                         canonical.canonical_json(envelope["receipt"]),
                         envelope["signature"])  # signature check
    payload = dict(envelope["receipt"])
    payload["amount_piasters"] += 1  # tamper
    with pytest.raises(ValueError):
        signing.verify_bytes(signing_cert.public_key(),
                             canonical.canonical_json(payload), envelope["signature"])


def test_failed_payment_event_keeps_pending(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 fail course", "seller5", price=10000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    token = csrf_from(get(client, f"/orders/{order_id}"))
    resp = post(client, f"/orders/{order_id}/simulate",
                {"outcome": "failure", "csrf_token": token})
    assert resp.status_code == 302
    row = order_row(env, order_id)
    assert row["status"] == "pending"
    events = db_query(env["app"], "SELECT event FROM webhook_events WHERE order_id = ?", (order_id,))
    assert [e[0] for e in events] == ["payment.failed"]
    assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (paid_id,))[0][0] == 0


def test_failed_then_succeeded_event_moves_to_paid(env, client):
    """A failed payment does NOT lock the order: a later successful event for
    the same order still completes it (paid + enrolled)."""
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 fail-then-paid course", "seller5", price=13000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    row = order_row(env, order_id)

    failed = {"event": "payment.failed", "event_id": uuid.uuid4().hex,
              "gateway_order_ref": row["gateway_order_ref"],
              "amount_piasters": row["amount_piasters"], "currency": row["currency"]}
    status, body = send_webhook(env, failed)
    assert status == 200 and body["status"] == "ok"
    assert order_row(env, order_id)["status"] == "pending"

    succeeded = {"event": "payment.succeeded", "event_id": uuid.uuid4().hex,
                 "gateway_order_ref": row["gateway_order_ref"],
                 "amount_piasters": row["amount_piasters"], "currency": row["currency"]}
    status, body = send_webhook(env, succeeded)
    assert status == 200 and body["status"] == "ok"
    row = order_row(env, order_id)
    assert row["status"] == "paid"
    assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE user_id=? AND course_id=?",
                    (row["user_id"], paid_id))[0][0] == 1
    events = [e[0] for e in db_query(env["app"], "SELECT event FROM webhook_events WHERE order_id = ? ORDER BY received_at", (order_id,))]
    assert events == ["payment.failed", "payment.succeeded"]


# --- webhook verification ----------------------------------------------------------


def test_forged_webhook_rejected(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 forged course", "seller5", price=5000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    row = order_row(env, order_id)

    status, body = send_webhook(env, success_payload(row), key=b"\x99" * 32)  # wrong key
    assert status == 400 and body.get("status") is None or body.get("status") != "ok"
    assert order_row(env, order_id)["status"] == "pending"
    assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (paid_id,))[0][0] == 0


def test_replayed_event_is_idempotent(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 replay course", "seller5", price=3000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    row = order_row(env, order_id)
    payload = success_payload(row)

    status1, body1 = send_webhook(env, payload)
    status2, body2 = send_webhook(env, payload)  # exact redelivery
    assert status1 == 200 and body1["status"] == "ok"
    assert status2 == 200 and body2["status"] == "duplicate"
    assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (paid_id,))[0][0] == 1
    assert db_query(env["app"], "SELECT COUNT(*) FROM webhook_events WHERE order_id = ?", (order_id,))[0][0] == 1


def test_old_and_future_timestamps_rejected(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 ts course", "seller5", price=2000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    row = order_row(env, order_id)
    payload = success_payload(row)

    status_old, _ = send_webhook(env, payload, timestamp=str(int(time.time()) - 400))
    status_future, _ = send_webhook(env, payload, timestamp=str(int(time.time()) + 400))
    assert status_old == 400 and status_future == 400
    assert order_row(env, order_id)["status"] == "pending"


def test_wrong_amount_and_currency_rejected(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 amount course", "seller5", price=25000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    row = order_row(env, order_id)

    underpaid = success_payload(row)
    underpaid["amount_piasters"] = row["amount_piasters"] - 100  # pay less!
    status, _ = send_webhook(env, underpaid)
    assert status == 400

    wrong_currency = success_payload(row)
    wrong_currency["currency"] = "USD"
    status, _ = send_webhook(env, wrong_currency)
    assert status == 400

    assert order_row(env, order_id)["status"] == "pending"
    assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (paid_id,))[0][0] == 0


def test_unknown_order_ref_rejected(env, client):
    payload = {"event": "payment.succeeded", "event_id": uuid.uuid4().hex,
               "gateway_order_ref": "ord_does_not_exist",
               "amount_piasters": 25000, "currency": "EGP"}
    status, _ = send_webhook(env, payload)
    assert status == 400


def test_hmac_binds_exact_raw_bytes(env, client):
    """Sign a whitespace-heavy body over its exact bytes (accepted), then send
    the same logical payload re-serialized compactly with the OLD signature
    (rejected) — proving the HMAC covers the raw bytes, not parsed JSON."""
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 raw course", "seller5", price=4000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    row = order_row(env, order_id)
    payload = {
        "event": "payment.failed",
        "event_id": uuid.uuid4().hex,
        "gateway_order_ref": row["gateway_order_ref"],
        "amount_piasters": row["amount_piasters"],
        "currency": row["currency"],
    }
    spaced = json.dumps(payload, indent=2).encode("utf-8")  # deliberately different bytes
    status, _ = send_webhook(env, payload, raw=spaced)
    assert status == 200  # valid HMAC over the exact raw bytes — accepted

    from crypto import webhook as wire
    compact = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ts = str(int(time.time()))
    stale_sig = wire.sign_message(env["webhook_key"], ts, spaced)  # signed other bytes
    req = urllib.request.Request(
        f"http://127.0.0.1:{env['app_port']}/webhook", data=compact,
        headers={"X-GW-Timestamp": ts, "X-GW-Signature": stale_sig,
                 "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    assert status == 400  # bytes changed -> signature no longer matches


# --- simulate buttons never change state themselves ---------------------------------


def test_gateway_down_leaves_order_untouched(env, client):
    import dataclasses

    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 down course", "seller5", price=6000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)

    # point the app at a dead gateway; the simulate button must NOT mutate state
    dead_settings = dataclasses.replace(env["settings"], gateway_base_url="http://127.0.0.1:1")
    env["app"].config["EDUSEC"] = dead_settings
    try:
        token = csrf_from(get(client, f"/orders/{order_id}"))
        resp = post(client, f"/orders/{order_id}/simulate",
                    {"outcome": "success", "csrf_token": token})
        assert resp.status_code == 200
        assert "unreachable" in resp.get_data(as_text=True)  # gw_error note shown
        assert order_row(env, order_id)["status"] == "pending"
        assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (paid_id,))[0][0] == 0
    finally:
        env["app"].config["EDUSEC"] = env["settings"]


# --- CSRF exemption scope -------------------------------------------------------------


def test_only_webhook_is_csrf_exempt(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 csrf course", "seller5", price=7000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)

    # the webhook itself: no CSRF token involved — HMAC still required (400, not 403)
    assert post(client, "/webhook", {"event": "payment.succeeded"}).status_code == 400
    # every other POST route still requires the CSRF token
    assert post(client, f"/courses/{paid_id}/enroll", {}).status_code == 403
    assert post(client, f"/courses/{paid_id}/checkout", {}).status_code == 403
    assert post(client, f"/orders/{order_id}/simulate", {"outcome": "success"}).status_code == 403
    assert post(client, "/logout", {}).status_code == 403


def test_no_route_except_webhook_creates_paid_enrollment(env, client):
    """Enumerate every POST route; none of them may create an enrollment for a
    paid course. Positive control: the verified webhook DOES."""
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 enum course", "seller5", price=8000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")

    token = csrf_from(get(client, "/dashboard"))
    for rule in list(env["app"].url_map.iter_rules()):
        if "POST" not in rule.methods:
            continue
        if rule.rule.startswith("/webhook"):
            continue  # the ONE verified route — positive control below
        if rule.rule == "/logout":
            continue  # logging out mid-loop would discard the session; it cannot
                      # create enrollments and is CSRF-covered by other tests
        path = rule.rule.replace("<int:course_id>", str(paid_id)).replace("<int:order_id>", "999999")
        data = {
            "csrf_token": token, "title": "x", "price_egp": "0", "username": "buyer5",
            "grade": "50", "outcome": "success", "password": "x", "role": "student",
        }
        post(client, path, data)  # any non-2xx result is fine; what matters is no enrollment

    assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (paid_id,))[0][0] == 0

    # positive control: a correctly signed webhook for a real order does create it
    order_id = create_paid_order(env, client, paid_id)
    row = order_row(env, order_id)
    status, body = send_webhook(env, success_payload(row))
    assert status == 200 and body["status"] == "ok"
    assert db_query(env["app"], "SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (paid_id,))[0][0] == 1


# --- order ownership + checkout gating --------------------------------------------------


def test_order_ownership_enforced(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    paid_id = ensure_course(env["app"], "Phase5 owner course", "seller5", price=9000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    order_id = create_paid_order(env, client, paid_id)
    ensure_login(env["app"], client, "other5", "other5-pass-1")
    assert get(client, f"/orders/{order_id}").status_code == 403
    token = csrf_from(get(client, "/dashboard"))
    assert post(client, f"/orders/{order_id}/simulate",
                {"outcome": "success", "csrf_token": token}).status_code == 403
    assert get(client, f"/orders/{order_id}/receipt").status_code == 403


def test_checkout_gating(env, client):
    ensure_login(env["app"], client, "seller5", "seller5-pass-1", role="instructor")
    free_id = ensure_course(env["app"], "Phase5 free course", "seller5", price=0)
    paid_id = ensure_course(env["app"], "Phase5 gate course", "seller5", price=11000)
    ensure_login(env["app"], client, "buyer5", "buyer5-pass-1")
    token = csrf_from(get(client, "/dashboard"))
    # free course: checkout is not the path (enroll is)
    assert post(client, f"/courses/{free_id}/checkout", {"csrf_token": token}).status_code == 400
    # pending order is reused, not duplicated
    first = create_paid_order(env, client, paid_id)
    resp = post(client, f"/courses/{paid_id}/checkout", {"csrf_token": token})
    assert resp.status_code == 302
    assert int(resp.headers["Location"].rstrip("/").rsplit("/", 1)[1]) == first


def test_gateway_api_requires_signature(env):
    req = urllib.request.Request(
        f"http://127.0.0.1:{env['gw_port']}/api/create-order",
        data=json.dumps({"gateway_order_ref": "x", "amount_piasters": 1, "currency": "EGP"}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    assert status == 400  # unsigned gateway API calls rejected
