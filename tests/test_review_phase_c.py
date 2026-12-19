"""Phase C regressions: malformed inputs and security boundaries."""
import base64
import hashlib
import hmac
import importlib.util
import json
import sys
import time
from pathlib import Path, PurePosixPath

import pytest

from crypto import channel, passwords, webhook as wire
from gateway_sim.gateway import create_gateway
from test_phase3_auth import app, client, csrf_from, get, login, make_user
from test_phase8_channel import env, handshake, send_record
from test_phase4_storage import app as storage_app, master_dir


@pytest.mark.parametrize("timestamp", ["\u00b2", "\u0661" * 10, "9" * 400, "9" * 5000],
                         ids=["superscript", "non-ascii-digits", "overflow", "int-limit"])
@pytest.mark.parametrize("endpoint", ["/webhook", "/api/create-order", "/api/pay"])
def test_malformed_wire_timestamp_rejected_cleanly(app, timestamp, endpoint, caplog):
    if endpoint == "/webhook":
        target = app
    else:
        target = create_gateway("ab" * 32, "http://localhost/unused")
    client = target.test_client()
    headers = {"X-GW-Timestamp": timestamp, "X-GW-Signature": "00" * 32}
    rejected = client.post(endpoint, data=b"{}", headers=headers)
    baseline = client.post(endpoint, data=b"{}")
    assert rejected.status_code == baseline.status_code == 400
    assert rejected.data == baseline.data
    assert b"Traceback" not in rejected.data
    assert not [r for r in caplog.records if r.levelno >= 40]


def test_wire_verifier_rejects_non_ascii_timestamp_without_exception():
    assert not wire.verify_message(b"test-key", "\u0661", b"{}", "00" * 32)
    now = str(int(time.time()))
    signature = wire.sign_message(b"test-key", now, b"{}")
    assert wire.timestamp_fresh(now)
    assert wire.verify_message(b"test-key", now, b"{}", signature)


@pytest.mark.parametrize("payload", [[], None, 7])
@pytest.mark.parametrize("endpoint", ["/api/create-order", "/api/pay"])
def test_gateway_signed_non_object_rejected_cleanly(payload, endpoint, caplog):
    key = bytes.fromhex("ab" * 32)
    gateway = create_gateway(key.hex(), "http://localhost/unused")
    client = gateway.test_client()
    raw = json.dumps(payload).encode("utf-8")
    headers = wire.headers_for(key, str(int(time.time())), raw)
    rejected = client.post(endpoint, data=raw, headers=headers)
    assert rejected.status_code == 400
    assert b"Traceback" not in rejected.data and b"AttributeError" not in rejected.data
    assert not [r for r in caplog.records if r.levelno >= 40]
    # The same parser still permits the valid order object.
    body = json.dumps({"gateway_order_ref": "phase-c-shape", "amount_piasters": 100,
                       "currency": "EGP"}).encode("utf-8")
    response = client.post("/api/create-order", data=body,
                           headers=wire.headers_for(key, str(int(time.time())), body))
    assert response.status_code == 200


def test_channel_secret_checks_use_constant_time_comparison(monkeypatch):
    """Enforce the specified primitive; this is not a timing measurement."""
    compare = hmac.compare_digest
    lengths = []

    def observed(left, right):
        lengths.append((len(left), len(right)))
        return compare(left, right)

    monkeypatch.setattr(hmac, "compare_digest", observed)
    channel.check_shared_secret(b"\x01" * 32)
    with pytest.raises(ValueError, match="all-zero"):
        channel.check_shared_secret(b"\x00" * 32)
    c2s, s2c = channel.derive_keys(b"\x01" * 32, b"\x02" * 32, b"\x03" * 32)
    assert not compare(c2s, s2c)
    assert lengths == [(32, 32)] * 3


@pytest.mark.parametrize("path", ["/webhook-admin", "/webhook/settings", "/channel-settings", "/channel"])
def test_csrf_exemptions_match_only_specified_paths(app, client, path):
    """Test-only state mutation checks the global guard's exact boundary."""
    changes = []

    def change():
        changes.append(True)
        return "changed"

    app.add_url_rule(path, endpoint="boundary_probe", view_func=change, methods=["POST"])
    response = client.post(path)
    assert response.status_code == 403
    assert not changes
    # The actual wire endpoints remain exempt and enforce their own protocol.
    assert client.post("/webhook").status_code == 400
    assert client.post("/channel/record", json={}).status_code == 400


def test_channel_reply_sequence_is_captured_under_lock(env, monkeypatch):
    """Deterministically schedule record 2 after record 1 releases its lock."""
    target = env["app"]
    client1, client2 = target.test_client(), target.test_client()
    response, private, public, nonce = handshake(env, client1)
    c2s, s2c = channel.verify_handshake(response, private, public, nonce, env["root_cert"])
    session_id = response["session_id"]
    store = target.extensions["channel_sessions"]
    original_lock = store["lock"]
    replies = []

    class InterleavingLock:
        first = True

        def __enter__(self):
            original_lock.acquire()

        def __exit__(self, *exc):
            original_lock.release()
            if self.first:
                self.first = False
                replies.append(send_record(client2, session_id, c2s, 2, b"two"))

    monkeypatch.setitem(store, "lock", InterleavingLock())
    first = send_record(client1, session_id, c2s, 1, b"one")
    assert first.status_code == replies[0].status_code == 200
    for expected_sequence, response, message in [(1, first, b"one"), (2, replies[0], b"two")]:
        data = response.get_json()
        assert data["sequence"] == expected_sequence
        assert channel.decrypt_record(s2c, channel.DIRECTION_S2C, data["sequence"],
                                      channel.b64d(data["nonce"]), channel.b64d(data["ciphertext"])) == b"EduSecure channel OK: " + message


@pytest.mark.parametrize("salt_length,hash_length", [(16, 0), (16, 1), (16, 31), (16, 33), (15, 32)])
def test_password_verifier_rejects_wrong_parameter_lengths(salt_length, hash_length):
    salt = b"s" * salt_length
    digest = hashlib.pbkdf2_hmac("sha256", b"fake-test-password", salt, 600000,
                                dklen=hash_length or 32) if hash_length else b""
    encoded = "pbkdf2_sha256$600000$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()
    assert not passwords.verify_password("fake-test-password", encoded)


def test_password_verifier_rejects_unusable_iteration_count():
    encoded = "pbkdf2_sha256$4294967296$" + base64.b64encode(b"s" * 16).decode() + "$" + base64.b64encode(b"x" * 32).decode()
    assert not passwords.verify_password("fake-test-password", encoded)


def test_login_corrupt_empty_hash_is_generic_failure(app, client, caplog):
    from app import models

    make_user(app, "corrupt_hash", "fake-test-password")
    baseline = login(client, "corrupt_hash", "wrong-test-password")
    with app.app_context():
        db = models.get_db()
        encoded = "pbkdf2_sha256$600000$" + base64.b64encode(b"s" * 16).decode() + "$"
        db.execute("UPDATE users SET password_hash=? WHERE username='corrupt_hash'", (encoded,))
        db.commit()
    rejected = login(client, "corrupt_hash", "fake-test-password")
    assert rejected.status_code == baseline.status_code == 200
    assert rejected.data == baseline.data
    assert not [r for r in caplog.records if r.levelno >= 40]


@pytest.mark.parametrize("offline_exists", [True, False], ids=["conflict-refused", "legacy-migration"])
def test_setup_preserves_existing_offline_issuer_key(monkeypatch, offline_exists):
    """Entirely virtual filesystem: no CA directory or key is accessed."""
    spec = importlib.util.spec_from_file_location("review_provisioning", Path(__file__).resolve().parents[1] / "setup.py")
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    files = {"keys/tls_chain.pem": b"fake-chain", "keys/issuer_key.pem": b"fake-legacy"}
    if offline_exists:
        files["ca_offline/issuer_key.pem"] = b"fake-preserved"

    class MemoryPath:
        def __init__(self, name=""):
            self.name = PurePosixPath(name)

        def __truediv__(self, name):
            return MemoryPath(self.name / name)

        @property
        def parent(self):
            return MemoryPath(self.name.parent)

        def exists(self):
            return str(self.name) in files

        def mkdir(self, **kwargs):
            pass

        def replace(self, destination):
            files[str(destination.name)] = files.pop(str(self.name))

    monkeypatch.setattr(setup, "ROOT", MemoryPath())
    monkeypatch.setattr(setup.os, "chmod", lambda *args: None)
    monkeypatch.setattr(sys, "argv", ["setup.py"])
    if offline_exists:
        assert setup.main() == 1
        assert files["ca_offline/issuer_key.pem"] == b"fake-preserved"
        assert files["keys/issuer_key.pem"] == b"fake-legacy"
    else:
        assert setup.complete_existing_provisioning()
        assert files["ca_offline/issuer_key.pem"] == b"fake-legacy"
        assert "keys/issuer_key.pem" not in files

@pytest.mark.parametrize("counter", ["account", "ip"])
def test_parallel_login_failures_are_not_lost(app, monkeypatch, counter):
    from concurrent.futures import ThreadPoolExecutor
    import sqlite3
    import threading
    from app import models
    from test_phase3_auth import db_query

    barrier = threading.Barrier(5, timeout=30)
    if counter == "account":
        make_user(app, "parallel_user", "FAKE-parallel-password")

        def wrong_password(*args):
            return False

        monkeypatch.setattr(passwords, "verify_password", wrong_password)
    else:
        monkeypatch.setattr(passwords, "dummy_verify", lambda *args: None)

        class SnapshotCursor:
            def __init__(self, cursor):
                self.cursor = cursor

            def fetchone(self):
                row = self.cursor.fetchone()
                return row

        class SnapshotConnection(sqlite3.Connection):
            def execute(self, sql, parameters=()):
                cursor = super().execute(sql, parameters)
                if sql == "SELECT count, locked_until FROM ip_failures WHERE ip = ?":
                    return SnapshotCursor(cursor)
                return cursor

        def snapshot_connect(path):
            db = sqlite3.connect(str(path), factory=SnapshotConnection)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            return db

        monkeypatch.setattr(models, "connect", snapshot_connect)

    def attempt(index):
        client = app.test_client()
        username = "parallel_user" if counter == "account" else f"missing_parallel_{index}"
        ip = f"10.20.0.{index + 1}" if counter == "account" else "10.21.0.1"
        # Synchronize request admission, not inside the serialized KDF/DB path.
        # Final counter/lock assertions remain unchanged; the follow-up tests
        # separately count real PBKDF2 verifications for twenty route requests.
        barrier.wait()
        return login(client, username, "wrong-test-password", ip=ip).status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(attempt, range(5)))
    assert statuses == [200] * 5
    if counter == "account":
        row = db_query(app, "SELECT failed_logins, locked_until FROM users WHERE username='parallel_user'")[0]
    else:
        row = db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip='10.21.0.1'")[0]
    assert row[0] == 5
    assert row[1] > time.time()


@pytest.mark.parametrize("digest", ["\u00e9" * 64, b"bad-digest", None], ids=["unicode", "blob", "missing"])
def test_download_malformed_digest_uses_generic_integrity_failure(storage_app, digest, caplog):
    from app import models
    import test_phase4_storage as storage

    client = storage_app.test_client()
    storage.ensure_login(storage_app, client, "digest_owner", "FAKE-digest-password", role="instructor")
    course_id = storage.ensure_course(storage_app, "Digest metadata", "digest_owner")
    assert storage.upload_file(client, course_id, "Private", "private.txt", b"plaintext-must-not-leak").status_code == 302
    file_id = storage.db_query(storage_app, "SELECT max(id) FROM files WHERE course_id=?", (course_id,))[0][0]

    def set_digest(value):
        with storage_app.app_context():
            db = models.get_db()
            db.execute("UPDATE files SET sha256=? WHERE id=?", (value, file_id))
            db.commit()

    set_digest("0" * 64)
    baseline = get(client, f"/files/{file_id}/download")
    caplog.clear()
    set_digest(digest)
    rejected = get(client, f"/files/{file_id}/download")
    assert rejected.status_code == baseline.status_code == 500
    assert rejected.data == baseline.data
    assert b"plaintext-must-not-leak" not in rejected.data
    assert not any(record.exc_info for record in caplog.records)

