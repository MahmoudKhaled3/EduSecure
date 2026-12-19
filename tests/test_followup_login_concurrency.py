"""Count real PBKDF2 calls through parallel real login routes."""
from concurrent.futures import ThreadPoolExecutor
import threading
import time

import pytest

from crypto import passwords
from test_phase3_auth import app, csrf_from, db_query, get, make_user, post


@pytest.mark.parametrize("scope", ["account", "ip"])
def test_twenty_parallel_wrong_logins_verify_at_most_five(app, monkeypatch, scope):
    if scope == "account":
        make_user(app, "burst_user", "FAKE-correct-test-password")
    else:
        passwords.dummy_verify("FAKE-warmup-test-password")
    actual_kdf = passwords.hashlib.pbkdf2_hmac
    counter_lock = threading.Lock()
    calls = []
    start = threading.Barrier(20, timeout=30)

    def counted_kdf(*args, **kwargs):
        with counter_lock:
            calls.append(True)
        # Widen the old check-then-act window while still executing real PBKDF2.
        time.sleep(0.1)
        return actual_kdf(*args, **kwargs)

    monkeypatch.setattr(passwords.hashlib, "pbkdf2_hmac", counted_kdf)

    def attempt(index):
        client = app.test_client()
        token = csrf_from(get(client, "/login"))
        start.wait()
        username = "burst_user" if scope == "account" else f"unknown_burst_{index}"
        ip = f"10.30.0.{index + 1}" if scope == "account" else "10.31.0.1"
        response = post(client, "/login", {"username": username,
                        "password": "FAKE-wrong-test-password", "csrf_token": token}, ip=ip)
        return response.status_code, "Invalid username or password." in response.get_data(as_text=True)

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(attempt, range(20)))
    assert results == [(200, True)] * 20
    assert len(calls) == 5, f"real PBKDF2 verification calls: {len(calls)}"
    if scope == "account":
        row = db_query(app, "SELECT failed_logins, locked_until FROM users WHERE username='burst_user'")[0]
    else:
        row = db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip='10.31.0.1'")[0]
    assert row[0] == 5 and row[1] > time.time()
