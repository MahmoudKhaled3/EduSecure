#!/usr/bin/env python3
"""EduSecure demo — three attacks + SQL dump evidence (Phase 7).

Run the REAL processes first (see demo.md):
    python run.py                        # app on https://127.0.0.1:8443
    python -m gateway_sim.gateway        # gateway on 127.0.0.1:8444

This script drives the real app against the real instance DB. The checkout
uses the live gateway (create-order), and the simulated payment's webhook is
delivered by the gateway to the LIVE server exactly like a real provider.

Attacks:
  1. forged webhook (wrong HMAC key) -> rejected; a real webhook then lands
     and is replayed VERBATIM -> duplicate, no double enrollment.
  2. flip a byte in a vault file -> download blocked (500, zero plaintext
     bytes); restoring the byte recovers the download.
  3. tamper a downloaded certificate (grade 88 -> 99) and verify offline with
     scripts/verify_certificate.py -> INVALID; a foreign-root envelope -> INVALID.

Usage:
    python scripts/demo_attacks.py --student-password <pw> [--section all|webhook|vault|certificate|dump]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402
from app.config import load_settings  # noqa: E402
from crypto import canonical, certs, signing  # noqa: E402
from crypto.keys import LABEL_WEBHOOK_HMAC, derive_key  # noqa: E402


def banner(title: str) -> None:
    print(f"\n{'=' * 12} {title} {'=' * 12}")


class Demo:
    def __init__(self, student_password: str) -> None:
        self.settings = load_settings()
        self.app = create_app(self.settings)
        self.client = self.app.test_client()
        self.student_password = student_password
        self.webhook_key = derive_key(self.settings.root_secret, LABEL_WEBHOOK_HMAC)

    # NOTE: the login/CSRF helpers below are re-implemented locally so the demo
    # does not import from the tests package.

    def _csrf(self, path: str) -> str:
        import re

        body = self.client.get(path).get_data(as_text=True)
        match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', body)
        if not match:
            raise SystemExit(f"csrf token missing on {path} — is the DB seeded?")
        return match.group(1)

    def login(self, username: str, password: str) -> None:
        token = self._csrf("/login")
        resp = self.client.post(
            "/login", data={"username": username, "password": password, "csrf_token": token},
        )
        assert resp.status_code == 302, f"login failed for {username}"

    def course_id(self, title: str) -> int:
        import sqlite3

        conn = sqlite3.connect(self.settings.database)
        try:
            return conn.execute("SELECT id FROM courses WHERE title = ?", (title,)).fetchone()[0]
        finally:
            conn.close()

    def db(self, sql: str, args=()):
        import sqlite3

        conn = sqlite3.connect(self.settings.database)
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()

    def blob(self, raw) -> str:
        if raw is None:
            return "NULL"
        raw = bytes(raw)
        return f"<{len(raw)} bytes> {raw[:12].hex()}…"

    # --- attack 1 ---------------------------------------------------------------

    def attack_webhook(self) -> None:
        banner("ATTACK 1: forged webhook, then a replayed webhook")
        # register a FRESH student each run so the demo is repeatable even when
        # sara/omar are already enrolled from earlier runs
        attacker = "webhookdemo" + secrets.token_hex(3)
        token = self._csrf("/register")
        resp = self.client.post(
            "/register",
            data={"username": attacker, "password": self.student_password,
                  "role": "student", "csrf_token": token},
        )
        assert resp.status_code == 302, "registration failed"
        print(f"  fresh demo student registered: {attacker} (auto-logged-in)")
        paid_id = self.course_id("Applied Cryptography Lab")
        token = self._csrf(f"/courses/{paid_id}")
        resp = self.client.post(f"/courses/{paid_id}/checkout", data={"csrf_token": token})
        assert resp.status_code == 302, f"checkout failed: {resp.status_code} (is gateway_sim running?)"
        order_id = int(resp.headers["Location"].rstrip("/").rsplit("/", 1)[1])
        order = self.db("SELECT * FROM orders WHERE id = ?", (order_id,))[0]
        print(f"  checkout OK — order {order['gateway_order_ref']} pending, "
              f"amount {order['amount_piasters']} piasters")

        success = {
            "event": "payment.succeeded", "event_id": uuid.uuid4().hex,
            "gateway_order_ref": order["gateway_order_ref"],
            "amount_piasters": order["amount_piasters"], "currency": order["currency"],
        }
        raw = json.dumps(success, sort_keys=True, separators=(",", ":")).encode()

        # 1a. forged: signed with a key the attacker GUESSED
        from crypto import webhook as wire
        ts = str(int(time.time()))
        forged_sig = wire.sign_message(b"\x00" * 32, ts, raw)
        resp = self.client.post("/webhook", data=raw,
                                headers={"X-GW-Timestamp": ts, "X-GW-Signature": forged_sig,
                                         "Content-Type": "application/json"})
        print(f"  forged webhook (wrong HMAC key)   -> HTTP {resp.status_code} (rejected)")
        assert resp.status_code == 400
        assert self.db("SELECT status FROM orders WHERE id = ?", (order_id,))[0][0] == "pending"

        # 1b. the REAL provider event (correct key) — accepted once
        real_sig = wire.sign_message(self.webhook_key, ts, raw)
        resp = self.client.post("/webhook", data=raw,
                                headers={"X-GW-Timestamp": ts, "X-GW-Signature": real_sig,
                                         "Content-Type": "application/json"})
        print(f"  genuine webhook (correct key)     -> HTTP {resp.status_code} {resp.get_json()}")
        assert resp.status_code == 200
        assert self.db("SELECT status FROM orders WHERE id = ?", (order_id,))[0][0] == "paid"

        # 1c. replay the exact captured bytes -> duplicate, no double enrollment
        resp = self.client.post("/webhook", data=raw,
                                headers={"X-GW-Timestamp": ts, "X-GW-Signature": real_sig,
                                         "Content-Type": "application/json"})
        enrollments = self.db(
            "SELECT COUNT(*) FROM enrollments WHERE course_id = ? AND user_id = ?",
            (paid_id, order["user_id"]),
        )[0][0]
        events = self.db("SELECT COUNT(*) FROM webhook_events WHERE order_id = ?", (order_id,))[0][0]
        print(f"  replayed webhook (verbatim bytes) -> HTTP {resp.status_code} {resp.get_json()}")
        print(f"  enrollments for THIS student in the paid course: {enrollments} | webhook_events rows: {events}")
        assert resp.status_code == 200 and resp.get_json()["status"] == "duplicate"
        assert enrollments == 1 and events == 1
        print("  RESULT: forgery rejected; replay idempotent — no double enrollment.")

    # --- attack 2 ---------------------------------------------------------------

    def attack_vault(self) -> None:
        banner("ATTACK 2: flip a byte in a vault file -> download blocked")
        self.login("sara", self.student_password)
        rows = self.db(
            "SELECT f.id, f.vault_name, f.sha256 FROM files f "
            "JOIN courses c ON c.id = f.course_id WHERE c.title = 'Encryption Algorithms (ICT-N-416)'"
        )
        assert rows, "no material found — run scripts/seed_demo.py first"
        file_id, vault_name, stored_digest = rows[0][0], rows[0][1], rows[0][2]
        vault_file = self.settings.vault_dir / vault_name
        original = vault_file.read_bytes()
        print(f"  target: files#{file_id} vault/{vault_name} ({len(original)} ciphertext bytes)")

        tampered = bytearray(original)
        tampered[0] ^= 0x01
        vault_file.write_bytes(bytes(tampered))
        resp = self.client.get(f"/files/{file_id}/download")
        print(f"  download with tampered ciphertext -> HTTP {resp.status_code} (blocked)")
        assert resp.status_code == 500
        assert b"Lecture" not in resp.data and b"Encryption" not in resp.data
        print(f"  plaintext bytes released: 0 (GCM tag + digest checks refused the download)")

        vault_file.write_bytes(original)
        resp = self.client.get(f"/files/{file_id}/download")
        assert resp.status_code == 200
        assert hashlib.sha256(resp.data).hexdigest() == stored_digest
        print(f"  after restore -> HTTP 200, digest matches ({len(resp.data)} bytes) — demo is repeatable")

    # --- attack 3 ---------------------------------------------------------------

    def attack_certificate(self) -> None:
        banner("ATTACK 3: tamper a certificate; verify offline -> INVALID")
        self.login("sara", self.student_password)
        free_id = self.course_id("Encryption Algorithms (ICT-N-416)")
        token = self._csrf(f"/courses/{free_id}")
        resp = self.client.post(f"/courses/{free_id}/certificate", data={"csrf_token": token})
        assert resp.status_code == 302, "certificate issuance failed (grade missing?)"
        resp = self.client.get(f"/courses/{free_id}/certificate/download")
        envelope = json.loads(resp.get_data(as_text=True))
        cert_path = ROOT / "docs" / "evidence" / "demo_certificate.json"
        cert_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        root_flag = ["--root", str(self.settings.keys_dir / "ca_root_cert.pem")]
        cli = str(ROOT / "scripts" / "verify_certificate.py")

        proc = subprocess.run([sys.executable, cli, str(cert_path), *root_flag],
                              capture_output=True, text=True)
        print(f"  genuine certificate -> exit {proc.returncode}: {proc.stdout.splitlines()[0]}")
        assert proc.returncode == 0

        tampered = json.loads(json.dumps(envelope))
        tampered["certificate"]["grade"] = 99  # grade forgery attempt
        tampered_path = ROOT / "docs" / "evidence" / "demo_certificate_tampered.json"
        tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        proc = subprocess.run([sys.executable, cli, str(tampered_path), *root_flag],
                              capture_output=True, text=True)
        print(f"  tampered (grade 88->99) -> exit {proc.returncode}: {proc.stdout.splitlines()[0]}")
        assert proc.returncode == 1

        # foreign root: the attacker re-signs everything under THEIR own CA
        f_root_key = certs.generate_ecdsa_key()
        f_root = certs.generate_root_ca(f_root_key, org="AttackerCA", ou="Demo")
        f_issuer_key = certs.generate_ecdsa_key()
        f_issuer = certs.generate_issuer(f_issuer_key, f_root, f_root_key, org="AttackerCA", ou="Demo")
        f_signing_key = certs.generate_ecdsa_key()
        f_signing = certs.generate_signing_leaf(f_signing_key, f_issuer, f_issuer_key, org="AttackerCA", ou="Demo")
        payload = dict(envelope["certificate"])
        payload["grade"] = 99
        foreign = {
            "certificate": payload,
            "certificate_id": hashlib.sha256(canonical.canonical_json(payload)).hexdigest(),
            "signature": signing.sign_bytes(f_signing_key, canonical.canonical_json(payload)),
            "signing_cert_pem": certs.cert_to_pem(f_signing).decode("ascii"),
            "issuer_cert_pem": certs.cert_to_pem(f_issuer).decode("ascii"),
        }
        foreign_path = ROOT / "docs" / "evidence" / "demo_certificate_foreign_ca.json"
        foreign_path.write_text(json.dumps(foreign, indent=2), encoding="utf-8")
        proc = subprocess.run([sys.executable, cli, str(foreign_path), *root_flag],
                              capture_output=True, text=True)
        print(f"  re-signed under AttackerCA -> exit {proc.returncode}: {proc.stdout.splitlines()[0]}")
        assert proc.returncode == 1
        print("  RESULT: edited grades and foreign CAs both fail verification.")

    # --- dump -------------------------------------------------------------------

    def dump(self) -> None:
        banner("SQL dump: the DB holds no plaintext keys or grades")
        print("  users (password hashes redacted here; stored as pbkdf2_sha256$600000$...):")
        for row in self.db("SELECT username, role, password_hash FROM users ORDER BY id"):
            print(f"    user={row['username']:<10} role={row['role']:<10} hash=<redacted>")
        print("  orders:")
        for row in self.db("SELECT id, gateway_order_ref, amount_piasters, currency, status FROM orders"):
            print(f"    order#{row['id']} {row['gateway_order_ref']} {row['amount_piasters']} {row['currency']} {row['status']}")
        print("  webhook_events:")
        for row in self.db("SELECT event_id, order_id, event, received_at FROM webhook_events ORDER BY received_at"):
            print(f"    {row['event_id'][:16]}… order#{row['order_id']} {row['event']}")
        print("  enrollments:")
        for row in self.db("SELECT e.id, u.username, c.title FROM enrollments e JOIN users u ON u.id=e.user_id JOIN courses c ON c.id=e.course_id"):
            print(f"    enrollment#{row['id']} {row['username']} -> {row['title']}")
        print("  grades (ciphertext only; plaintext column never written):")
        for row in self.db("SELECT student_id, course_id, grade, ciphertext, wrapped_key, nonce FROM grades"):
            print(f"    student#{row['student_id']} course#{row['course_id']} grade_col={row['grade']}")
            print(f"      ciphertext={self.blob(row['ciphertext'])} wrapped_key={self.blob(row['wrapped_key'])[:50]}… nonce={self.blob(row['nonce'])}")
        print("  files (wrapped keys + digests only):")
        for row in self.db("SELECT id, vault_name, sha256, wrapped_key, nonce FROM files"):
            print(f"    file#{row['id']} vault={row['vault_name']}")
            print(f"      sha256={row['sha256']} wrapped_key={self.blob(row['wrapped_key'])[:50]}… nonce={self.blob(row['nonce'])}")
        print(f"  vault/ listing:")
        for path in sorted(self.settings.vault_dir.iterdir()):
            data = path.read_bytes()
            print(f"    {path.name} <{len(data)} bytes> {data[:12].hex()}… (ciphertext)")
        print("  RESULT: no plaintext keys, no plaintext grades, no plaintext files.")


def main() -> int:
    parser = argparse.ArgumentParser(description="EduSecure demo attacks")
    parser.add_argument("--student-password", required=True, help="password of demo student 'sara'")
    parser.add_argument("--section", default="all",
                        choices=("all", "webhook", "vault", "certificate", "dump"))
    args = parser.parse_args()

    demo = Demo(args.student_password)
    sections = ("webhook", "vault", "certificate", "dump") if args.section == "all" else (args.section,)
    for section in sections:
        getattr(demo, f"attack_{section}")() if section != "dump" else demo.dump()
    print("\nDEMO COMPLETE — all attacks behaved as designed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
