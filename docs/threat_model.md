# EduSecure — Threat Model

> **Status:** written in Phase 1 as the design of record. L1 (TLS/headers) was implemented
> in Phase 2, L3 (passwords, lockout, sessions, CSRF, roles) in Phase 3, L6 (encrypted
> storage: AES-256-GCM + AAD, RSA-3072-OAEP wrap, digest-before-release) in Phase 4,
> L4 (verified payment webhooks, atomic order state, signed receipts) in Phase 5, L5
> (certificates + public verify page with pinned-root chain checks) in Phase 6, and L2
> (the optional custom ECDHE channel — an academic duplicate of TLS) in Phase 8 — see
> `docs/evidence/`. Phase labels identify development provenance, not pending features. Current review
> status and evidence limits are recorded in `docs/REVIEW.md`.

## 1. System overview

EduSecure is a small university course platform (Flask + SQLite, served locally over HTTPS
with our own PKI). Students download course materials, view their own grades, obtain signed
certificates of completion, and pay for paid courses through a hosted-checkout flow with a
simulated payment provider (`gateway_sim`, a separate process). Card data never enters the
platform. The app renders simulated checkout controls and calls gateway_sim's
HMAC-authenticated HTTP API on loopback; there is no separate hosted checkout page.

Protection is layered (details in `docs/algorithms.md`, keys in `docs/key_plan.md`):

| Layer | Service |
|---|---|
| L1 | TLS 1.2+/1.3 with our own CA, HSTS, strict CSP *(Phase 2)* |
| L2 (optional) | custom X25519 ECDHE channel for a Python CLI — academic demo of what TLS does *(implemented, Phase 8; duplicates TLS — production would rely on TLS only)* |
| L3 | PBKDF2 password hashing, HMAC-signed sessions, CSRF tokens, lockout, roles *(Phase 3)* |
| L4 | HMAC-verified payment webhooks over raw bytes, atomic order state, signed receipts *(Phase 5)* |
| L5 | canonical-JSON certificates signed with ECDSA P-256, chain-verified publicly *(Phase 6)* |
| L6 | AES-256-GCM at rest with AAD context binding, RSA-3072-OAEP key wrapping, SHA-256 digests *(Phase 4)* |
| AC | server-side authorization on every route (ownership + role checks) *(Phase 3)* |

## 2. Data-flow diagram with trust boundaries

```
 TB1: TLS 1.2+/1.3, HSTS, CSP, Secure cookies
 +---------+   HTTPS    +---------------------------+
 | Browser | <-------> | Flask app: auth/CSRF/roles |
 +---------+           +---------------------------+
                            |       ^          |
      TB3: HTTP loopback    |       | HTTPS    | TB2
      HMAC-signed API       v       | webhook  v
                       +-------------+    +-------------+
                       | gateway_sim |    | SQLite DB + |
                       | no card data|    | file vault  |
                       +-------------+    +-------------+

 TB4: manual offline custody, no runtime access
 +------------------------------------------------+
 | ca_offline/: Root + Issuer private keys         |
 | Move off the server after setup; keep public    |
 | certificates and separate runtime leaf keys.    |
 +------------------------------------------------+
```

- **TB1 — Browser ⇄ Flask.** Public-transport boundary. Everything an attacker on the
  network can touch: TLS version/ciphers, cookies, headers, CSRF.
- **TB2 — Flask ⇄ SQLite DB + `vault/` ciphertext.** Process/OS boundary. Protects the
  data at rest (DB dump thief, ciphertext swapping) and the query path (SQL injection, IDOR).
- **TB3 — gateway_sim ⇄ Flask webhook.** External-service boundary. Anyone can POST to
  `/webhook`; only a holder of the HMAC secret may move an order to `paid`.
- **TB4 — offline Root CA.** Administrative boundary. The documented manual move removes private CA keys from the
  runtime deployment after setup (and since Phase 7 the Issuer private key lives in the same
  offline folder); the published fingerprint is useful only when compared against an independently trusted value.

**Intentional information exposure (L5, documented):** the public verify page and the
offline verifier show the student name, course title, grade, serial and issuance date to
**anyone holding the certificate id**. The id is a 256-bit SHA-256 value over the canonical
payload — unguessable, not enumerated anywhere — so ordinary public-page exposure is limited to certificate
holders and whoever they share it with. A DB reader can read the stored plaintext
certificate payloads, including their grade snapshots; grade-table encryption does
not hide those issued snapshots. This is by design: public verifiability is the
feature. No lookup-by-student or listing endpoint exists.

## 3. Assets

| # | Asset | Stored in | Value to attacker |
|---|---|---|---|
| A1 | Password hashes (PBKDF2-SHA256, 600k) | DB `users` *(Phase 3)* | Offline cracking → account takeover |
| A2 | Session identifiers + cookies | Browser + DB `sessions` *(Phase 3)* | Impersonation of any user |
| A3 | Mutable grade records (certificate snapshots are separately plaintext) | `grades` ciphertext + wrapped key + nonce in DB *(Phase 4)* | Privacy, grade forgery |
| A4 | Course materials | `vault/` AES-256-GCM + wrapped key in DB *(Phase 4)* | Piracy, malware-swap of materials |
| A5 | Orders / payment state | DB `orders` *(Phase 5)* | Get paid content for free |
| A6 | Certificates of completion | JSON payload + signature *(Phase 6)* | Forged credentials with edited name/grade |
| A7 | Master RSA-3072 private key (encrypted PEM) + passphrase | `keys/master_private.pem` (mode 600) + `.env` | Decrypts **every** file/grade in the vault |
| A8 | Root secret (256-bit, HKDF root) | `.env` (app only) | Forges sessions and payment webhooks; gateway_sim holds only the derived webhook key |
| A9 | Issuer CA private key | `ca_offline/issuer_key.pem` (offline) — **not loaded at runtime** *(Phase 6)* | Forges new signing/TLS leaf certs chaining to our root |
| A10 | Root CA private key | `ca_offline/` → moved offline | Issues anything trusted by EduSecure clients |
| A13 | Signing leaf private key | `keys/signing_leaf_key.pem` (mode 600) — the document-signing runtime key (TLS/channel use separate keys) *(Phase 6)* | Forges receipts/certificates; verify page still enforces the chain to the pinned root |
| A11 | Webhook HMAC key (derived, label `webhook-v1`) | RAM in app; `gateway_sim/.env` in the gateway *(Phase 5)* | Fake "payment succeeded" → free enrollments |
| A12 | Cookie HMAC key (derived, label `cookie-session-v1`) | RAM in app *(Phase 3)* | Session forgery |

## 4. Attackers

### A-1 Malicious student (authenticated)
- **Capabilities:** a valid account, a browser with devtools, the ability to replay or
  modify any of their own requests, guess/enumerate identifiers (IDOR), skip the payment
  step, tamper with served artifacts (certificates, ciphertext).
- **Goals:** read other students' grades or materials, download paid material without
  paying, mint a certificate with an edited grade/name, escalate to instructor.
- **Stopped by:** server-side authorization on every route — enrollment before download
  (AC), ownership scoping of grades/orders/certificates (AC), role checks for instructor
  routes (AC), free-enroll route rejecting paid courses (L4), AAD-bound encryption making
  ciphertext swaps fail (L6), certificate signature + hash over canonical JSON (L5),
  roles stored server-side, never in the cookie (L3).
- **Residual risk:** a student can always see/verify their *own* data; denial of service is
  out of scope (see `docs/limits_and_production.md`).

### A-2 Database thief (unauthenticated, holds a copy of the DB + vault)
- **Capabilities:** full read access to `instance/edusecure.db` and `vault/*`; no app
  access, no `.env`, no `keys/`.
- **Goals:** password lists, grades, course files.
- **Stopped by:** PBKDF2-HMAC-SHA256 at 600k iterations with per-user salt (L3); mutable grade records and
  files use AES-256-GCM ciphertext with per-record keys wrapped
  under RSA-3072-OAEP (L6); the master private key is an *encrypted* PEM whose passphrase
  lives in `.env`, not in the DB (L6); stored SHA-256 digests let future users verify
  integrity independently of the GCM tag (L6).
- **Residual risk:** an attacker who additionally obtains `.env` + `keys/` defeats L6
  (documented per-key in `docs/key_plan.md` "Impact if leaked"). Weak user-chosen passwords
  remain crackable offline; no MFA yet (`docs/limits_and_production.md`).

### A-3 Network attacker (MITM)
- **Capabilities:** on-path on the wire (here: loopback/LAN), can read, modify, drop,
  and replay traffic; can attempt version/cipher downgrade.
- **Goals:** steal session cookies or credentials, inject content, strip TLS.
- **Stopped by:** TLS 1.2+ only, with AEAD suites (TLS 1.3 `TLS_AES_256_GCM_SHA384`
  preferred; TLS 1.2 `ECDHE-ECDSA-AES256-GCM-SHA384`) (L1); HSTS so browsers refuse plain
  HTTP (L1); `Secure` cookies never sent over plain HTTP (L3); strict CSP limiting script
  sources (L1); the trust anchor is our own root CA, whose fingerprint is published on the
  `/security` page (L1/L5).
- **Residual risk:** DoS; a user who knowingly imports a rogue CA would be fooled (out of
  scope, noted honestly).

### A-4 Malicious instructor (authenticated, owns ≥1 course)
- **Capabilities:** upload materials, set prices, enter grades, view rosters — for courses
  they own.
- **Goals:** read or deface another instructor's course, upload a malicious file, inflate
  grades in someone else's course, mint certificates.
- **Stopped by:** instructor routes check role **and** course ownership server-side (AC);
  uploaded files are stored encrypted with a per-file key and a SHA-256 digest, so
  substitution is detectable (L6); grades are AAD-bound to `(student, course)` — a grade
  record cannot be moved to a different student or course without failing the GCM tag
  (L6); certificates are signed by the dedicated document-signing leaf key, which no instructor ever holds (L5).
- **Residual risk:** an instructor legitimately *can* set grades in their own course —
  that is the platform's academic design, not an attack; there is no audit log of grade
  changes yet (`docs/limits_and_production.md`).

### A-5 Payment-gateway impersonator (webhook forger)
- **Capabilities:** knows the API shape, can POST arbitrary JSON to `/webhook` without
  knowing the HMAC secret (a sub-case of A-3 with focus on money).
- **Goals:** a forged or replayed "payment succeeded" event → free enrollment in a paid
  course; paying 1 EGP for a 250 EGP course.
- **Stopped by:** HMAC-SHA256 over the **raw** request bytes with a timestamp, verified in
  constant time (L4); timestamp must be within 5 minutes (L4); `event_id` has a UNIQUE
  constraint, so replays of the same event are dropped (L4); amount and currency must match
  the order row (L4); the state transition is atomic — `UPDATE orders SET status='paid'
  WHERE id=? AND status='pending'` with a rowcount check, so a second webhook for an
  already-paid order does nothing (L4); enrollment is created **only** inside this verified
  handler, never at checkout time (L4); the order is checked to belong to the user who
  started checkout (L4).
- **Residual risk:** none known for forgery/replay; webhook flooding is DoS (out of scope).

## 5. STRIDE per trust boundary

### TB1 — Browser ⇄ Flask (transport + session layer)

| STRIDE | Threat | Mitigation | Where |
|---|---|---|---|
| Spoofing | Stolen/guessed session cookie | HttpOnly + Secure + SameSite=Lax; cookie = `sid\|expiry` signed with HMAC-SHA256 (derived key, constant-time check); 256-bit authenticated-session sid (128-bit anonymous pre-session sid); sid rotated after login; sessions stored server-side and revocable | L3 *(Phase 3)* |
| Tampering | Cross-site request forgery | Per-session CSRF token = HMAC(cookie-key, `b"csrf\|" + sid.encode("ascii")`), constant-time compared on every state-changing form; SameSite=Lax | L3 *(Phase 3)* |
| Tampering | In-flight modification / downgrade | TLS 1.2+ AEAD suites only, ECDHE for forward secrecy; HSTS header | L1 *(Phase 2)* |
| Repudiation | "I never paid / never enrolled" | ECDSA-signed receipts over canonical JSON; `webhook_events` table records every event id | L4/L5 *(Phase 5)* |
| Info disclosure | Eavesdropping, XSS | TLS + HSTS; Jinja auto-escaping; strict CSP (`default-src 'self'`, no inline scripts) | L1 *(Phase 2)* |
| DoS | Login brute force | 5 failed logins → 5-minute lock, tracked per account **and** per IP; single generic error message; dummy PBKDF2 verify for unknown users (timing parity) | L3 *(Phase 3)* |
| DoS | Volumetric DoS | Out of scope for this project | limits doc |
| EoP | Role escalation | Role stored in DB, re-checked on every route; no role data in the cookie | AC *(Phase 3)* |

### TB2 — Flask ⇄ SQLite + vault (data at rest + query path)

| STRIDE | Threat | Mitigation | Where |
|---|---|---|---|
| Spoofing | Forged/injected rows via SQL injection | Parameterized queries only; no string-built SQL anywhere | AC *(Phase 3)* |
| Tampering | Ciphertext swapped between records | AAD binds each ciphertext to its record context (`file\|id=<fid>\|course=<cid>`, `grade\|student=<sid>\|course=<cid>`) → tag check fails | L6 *(Phase 4)* |
| Tampering | Silent content modification | GCM tag on every read + stored SHA-256 digest recomputed and compared **before** releasing any byte on download | L6 *(Phase 4)* |
| Repudiation | Disputed payment/enrollment history | Immutable-ish `orders`/`webhook_events` rows + signed receipts | L4 *(Phase 5)* |
| Info disclosure | DB + vault dump | Mutable grades/files use AES-256-GCM ciphertext; issued certificate grade snapshots remain plaintext; per-record keys RSA-3072-OAEP-wrapped; master key encrypted with passphrase from `.env` (not in DB) | L6 *(Phase 4)* |
| Info disclosure | IDOR (guessing ids) | Enrollment + ownership checks on every read/write; a student can only ever see their own grades/orders/certificates | AC *(Phase 3)* |
| EoP | Path traversal to other files | Vault filenames are server-generated random 128-bit hex ids; no user-controlled paths | AC *(Phase 4)* |
| DoS | Resource exhaustion | Out of scope | limits doc |

### TB3 — Gateway ⇄ Flask (payment webhook)

| STRIDE | Threat | Mitigation | Where |
|---|---|---|---|
| Spoofing | Forged webhook | HMAC-SHA256(secret, `"{timestamp}." + raw_body_bytes`) over **raw bytes** (never re-serialized JSON), constant-time compare | L4 *(Phase 5)* |
| Tampering | Amount/currency tamper | HMAC covers the body; amount + currency must additionally match the order row | L4 *(Phase 5)* |
| Repudiation | Gateway denies a payment | `event_id` recorded with timestamp; user-facing receipt signed with ECDSA | L4/L5 *(Phase 5)* |
| Info disclosure | Webhook leaks user data | Webhook carries order reference/status only — no PII beyond what the HMAC-protected body needs | L4 *(Phase 5)* |
| DoS | Webhook flooding | Duplicate `event_id`s rejected by UNIQUE constraint; volumetric flooding out of scope | L4 *(Phase 5)* |
| EoP | Replay of an old valid webhook | Timestamp within ±5 minutes; `event_id` UNIQUE; atomic `pending→paid` transition with rowcount guard; enrollment created only inside the verified handler | L4 *(Phase 5)* |

### TB4 — Offline Root CA (administrative)

| STRIDE | Threat | Mitigation | Where |
|---|---|---|---|
| Spoofing | Rogue CA substituted for the real one | Root CA fingerprint published on the `/security` page; verify page uses the pinned root certificate file; issuer constrained by `path_length=0` | L1/L5 *(Phase 2/6)* |
| Tampering | Chain manipulation (leaf used as CA) | Provisioned certs have critical BasicConstraints/KeyUsage; chain checks CA flags/path_length, rejects CA:TRUE leaves, and treats missing leaf BC as non-CA | L1/L5 *(Phase 1-6)* |
| Info disclosure | Root key theft | Key written to `ca_offline/` only (never `keys/`), documented to be moved offline immediately after setup | key_plan *(Phase 1)* |
| EoP | Issuer key misused to sign more CAs | Issuer `BasicConstraints ca=True, path_length=0` — cryptographically cannot create a valid sub-CA | Phase 1 |

## 6. Layer × attacker matrix

| Control | A-1 student | A-2 DB thief | A-3 MITM | A-4 instructor | A-5 forger |
|---|---|---|---|---|---|
| L1 TLS/HSTS/CSP | partial | — | ● | — | ○ |
| L3 authn/sessions/CSRF | ● | ○ | ● | ● | — |
| AC ownership/roles | ● | — | — | ● | — |
| L4 payments | ● | — | — | — | ● |
| L5 certificates | ● | — | ○ | ● | ○ |
| L6 data at rest | ● | ● | — | ● | — |

● primary control ○ partial/indirect — not applicable

## 7. Assumptions and honest limitations

- Single development host; SQLite file DB; Flask's dev server behind a hand-configured
  `ssl.SSLContext` (TLS 1.2 minimum). A production deployment would use a real WSGI server
  and a KMS — see `docs/limits_and_production.md`.
- No MFA, no rate limiting beyond login lockout, no account-recovery flow, no certificate
  revocation (CRL/OCSP) yet — all listed honestly in `docs/limits_and_production.md`.
- `gateway_sim` is not a real payment service provider; it demonstrates the webhook
  verification pattern only.
- Attacks on the user's own device (malware, screen capture) are out of scope.
- The host running the app must protect `.env` + `keys/` (OS ACLs); if an attacker gets
  both, L6 is defeated — stated per key in `docs/key_plan.md`.

## Current review clarification

Current automated verification: **282 passed on Python 3.12.0**. 5 failures
trigger a 5-minute lock; counters persist until a successful login, with no
counting window. Registration cannot clear or bypass an active source-IP lock.
Known usernames permit account-lockout DoS, and shared IPs permit collateral
login/registration blocking; existing sessions are not revoked by a failure.
These limits and production mitigations are documented in `limits_and_production.md`.
