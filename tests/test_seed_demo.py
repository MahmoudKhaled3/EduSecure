"""Tests for the seed script (Phase 8 review fixes).

The seed logic is called directly with a throwaway database — the real
deployment DB is never touched. The network reachability check is isolated
(monkeypatched where needed) and tested on its own with a guaranteed-closed
port. No test assertions are weakened.
"""
from pathlib import Path

import pytest

from app.config import Settings
from scripts import seed_demo

# Public fake fixture inputs, never credentials for any deployment.


@pytest.fixture()
def settings(tmp_path):
    # the encrypted-upload path needs a master RSA key in keys_dir
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_module

    from crypto.keys import write_private_pem, write_public_pem

    (tmp_path / "keys").mkdir()
    master = rsa_module.generate_private_key(public_exponent=65537, key_size=3072)
    write_private_pem(tmp_path / "keys" / "master_private.pem", master, passphrase="p")
    write_public_pem(tmp_path / "keys" / "master_public.pem", master)
    return Settings(
        root=tmp_path, host="127.0.0.1", port=0, keys_dir=tmp_path / "keys",
        database=tmp_path / "instance" / "test.db", vault_dir=tmp_path / "vault",
        root_secret=b"\x88" * 32, master_key_passphrase="p",
        gateway_base_url="http://127.0.0.1:9",  # port 9 (discard) is closed in tests
    )


def test_seed_first_run_warns_material_and_grade_not_seeded(settings, capsys):
    result = seed_demo.seed(settings, instructor_password=None, student_password=None)
    captured = capsys.readouterr().out
    assert seed_demo.NOT_SEEDED_WARNING in captured
    assert result["needs_material"] and result["needs_grade"]
    assert not result["material_seeded"] and not result["grade_seeded"]


def test_seed_with_password_seeds_material_and_grade(settings, monkeypatch):
    monkeypatch.setattr(seed_demo, "check_servers", lambda settings: None)  # network isolated
    result = seed_demo.seed(settings, instructor_password="FAKE-UNIT-TEST-instructor-NOT-FOR-DEPLOYMENT",
                            student_password="FAKE-UNIT-TEST-student-NOT-FOR-DEPLOYMENT")
    assert result["material_seeded"] and result["grade_seeded"]
    # idempotent: a second run seeds nothing new and prints no warning
    result2 = seed_demo.seed(settings, instructor_password="FAKE-UNIT-TEST-instructor-NOT-FOR-DEPLOYMENT",
                             student_password="FAKE-UNIT-TEST-student-NOT-FOR-DEPLOYMENT")
    assert not result2["material_seeded"] and not result2["grade_seeded"]
    assert not result2["needs_material"] and not result2["needs_grade"]


def test_seed_second_run_without_new_passwords_prints_ignore_note(settings, monkeypatch, capsys):
    monkeypatch.setattr(seed_demo, "check_servers", lambda settings: None)  # network isolated
    seed_demo.seed(settings, instructor_password="FAKE-UNIT-TEST-instructor-NOT-FOR-DEPLOYMENT",
                   student_password="FAKE-UNIT-TEST-student-NOT-FOR-DEPLOYMENT")
    seed_demo.seed(settings, instructor_password=None, student_password=None)
    captured = capsys.readouterr().out
    assert "be ignored. Only the passwords from the FIRST run are valid." in captured
    # material/grade already exist, so the NOT-seeded warning must NOT appear
    assert seed_demo.NOT_SEEDED_WARNING not in captured


def test_check_servers_fails_clearly_on_closed_port(settings):
    # port 9 on 127.0.0.1 (discard service) is not listening on this host
    closed = Settings(**{**settings.__dict__, "gateway_base_url": "http://127.0.0.1:9"})
    with pytest.raises(SystemExit) as excinfo:
        seed_demo.check_servers(closed)
    message = str(excinfo.value)
    assert "not reachable" in message
    assert "material and grade NOT seeded" in message
    assert "python run.py" in message
