"""Registration cannot clear or evade login locks; deterministic clock boundaries."""
import pytest

from app import models
from app import auth as session_auth
from test_phase3_auth import app, client, db_query, login, make_user, register, get


@pytest.fixture
def clock(monkeypatch):
    now = [2_000_000_000.0]
    monkeypatch.setattr(session_auth.time, "time", lambda: now[0])
    return now


def _ip_state(app, ip, count, locked_until):
    with app.app_context():
        db = models.get_db()
        db.execute("INSERT INTO ip_failures (ip, count, locked_until) VALUES (?, ?, ?)",
                   (ip, count, locked_until))
        db.commit()


def test_registration_preserves_source_ip_login_counter(app, client, clock):
    ip = "10.90.0.1"
    _ip_state(app, ip, 3, 0)
    assert register(client, "newreview", "review-password", ip=ip).status_code == 302
    assert db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip=?", (ip,)) == [(3, 0)]
    assert get(client, "/dashboard").status_code == 200  # normal registration still signs in


def test_registration_rejects_active_ip_lock_without_mutation(app, client, clock, caplog):
    ip = "10.90.0.2"
    expires = clock[0] + 300
    _ip_state(app, ip, 5, expires)
    response = register(client, "blockedreview", "review-password", ip=ip)
    assert response.status_code == 403
    assert db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip=?", (ip,)) == [(5, expires)]
    assert db_query(app, "SELECT COUNT(*) FROM users")[0][0] == 0
    assert db_query(app, "SELECT COUNT(*) FROM sessions")[0][0] == 0
    assert b"locked" not in response.data.lower() and b"Traceback" not in response.data
    assert not [record for record in caplog.records if record.levelno >= 40]


@pytest.mark.parametrize("offset,expected", [(299.999, 200), (300.0, 302)])
def test_login_ip_lock_300_second_boundary(app, client, clock, offset, expected):
    ip = "10.90.0.3"
    make_user(app, "boundaryreview", "review-password")
    _ip_state(app, ip, 5, clock[0] + 300)
    clock[0] += offset
    assert login(client, "boundaryreview", "review-password", ip=ip).status_code == expected
    count, locked_until = db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip=?", (ip,))[0]
    if expected == 302:
        assert (count, locked_until) == (0, 0)
    else:
        assert count == 5 and locked_until == 2_000_000_300.0


@pytest.mark.parametrize("offset,expected", [(299.999, 403), (300.0, 302)])
def test_registration_ip_lock_300_second_boundary(app, client, clock, offset, expected):
    ip = "10.90.0.4"
    expires = clock[0] + 300
    _ip_state(app, ip, 5, expires)
    clock[0] += offset
    assert register(client, "regboundary", "review-password", ip=ip).status_code == expected
    # Expiry permits registration but does not erase the login failure history.
    assert db_query(app, "SELECT count, locked_until FROM ip_failures WHERE ip=?", (ip,)) == [(5, expires)]
    assert db_query(app, "SELECT COUNT(*) FROM users")[0][0] == (1 if expected == 302 else 0)


def test_account_lock_not_extended_and_300_second_boundary(app, client, clock):
    make_user(app, "victimreview", "review-password")
    for i in range(5):
        login(client, "victimreview", "bad-password", ip=f"10.90.1.{i}")
    expires = clock[0] + 300
    assert db_query(app, "SELECT failed_logins, locked_until FROM users WHERE username=?",
                    ("victimreview",)) == [(5, expires)]
    for offset, password in [(10, "bad-password"), (299.999, "review-password")]:
        clock[0] = 2_000_000_000.0 + offset
        assert login(client, "victimreview", password, ip=f"10.90.2.{int(offset)}").status_code == 200
        assert db_query(app, "SELECT failed_logins, locked_until FROM users WHERE username=?",
                        ("victimreview",)) == [(5, expires)]
    clock[0] = expires
    assert login(client, "victimreview", "review-password", ip="10.90.3.1").status_code == 302
    assert db_query(app, "SELECT failed_logins, locked_until FROM users WHERE username=?",
                    ("victimreview",)) == [(0, 0)]
