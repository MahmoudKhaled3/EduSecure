# EduSecure — Limits and what production would add

> Current implemented limits, reviewed against the code; proposed production
> mitigations below are recommendations, not implemented features.

## Account-lockout DoS — an attacker can lock a victim out *(added Phase 3, per review)*

**The limit.** 5 failures trigger a 5-minute lock; counters persist until a successful login.
There is no counting window: failures spread over longer periods still accumulate.
Expiry permits another attempt but does not clear the count, so another failure can
immediately re-lock it. Successful login clears that account and the current source IP;
registration does not reset the IP counter and rejects an active IP lock. Further
attempts during an active account lock do not extend it. The source is request.remote_addr.

An attacker who knows a victim's username can deliberately trigger the account lock
without knowing its password. A user sharing a public IP/NAT can block new logins and
registrations for others behind that IP, even with correct credentials; already-active
sessions are not revoked by these failures. A remote attacker cannot select another
source IP merely with X-Forwarded-For. Distributed sources can sustain victim lockout.

**Why it is accepted here.** Brute-force protection is required by the project spec, and
hard per-account lockout is the classic textbook defense; the deployment is a local demo
with no third-party victims. The same generic error is returned for locked and wrong
credentials, which hides the failure reason in the response body; timing parity for locked states is not claimed.

**Production mitigations.**
- Progressive throttling (exponentially increasing delay per failure) instead of hard
  locks, so guessing stays expensive but the account is never fully unusable.
- CAPTCHA / proof-of-work after N failures from one IP rather than account-wide locks.
- Self-service password reset that works during lockout and is protected by MFA, so a
  lockout-DoS cannot be leveraged into an account-takeover helpdesk attack.
- Centralized edge/WAF rate limiting with per-IP + per-account buckets and alerting on
  failure spikes (the current app has no rate limiting beyond this lockout).
- Consider returning lockout state to the *authenticated* user only, or using short
  jittered locks, to blunt targeted lockout-DoS while keeping brute-force resistance.

## Python cannot reliably zeroize the cached master key *(added Phase 4 review)*

**The limit.** The unwrapped RSA-3072 master private key is cached for the whole process
lifetime in `app.extensions["master_private"]` (loading the encrypted PEM per request
would be slow, but caching means the key stays resident). Python offers no reliable way
to zeroize it afterwards: `cryptography` key objects are immutable, the key bytes live in
CPython-managed memory (plus copies inside the OpenSSL layer), garbage collection is
non-deterministic, and swap files or core dumps may retain them.

**Why it is accepted here.** The key must be usable for every download and grade read on
a single-host demo; the process boundary is the same machine that already holds the
encrypted PEM and the passphrase in `.env`.

**Production mitigations.** HSM/KMS custody so the raw key *never* enters application
memory (sign/wrap operations happen inside the device); OS-level protections (encrypted
swap, core dumps disabled, locked memory pages); short-lived unwrap sessions; process
restart as a crude "zeroization"; and the rotation procedure in `key_plan.md` so any
suspected memory compromise can be answered by rotating the master key.

## Certificates are immutable snapshots — and revocation is not implemented *(added Phase 7)*

**The limit.** A completion certificate is signed once at issuance and stored verbatim;
if the instructor later changes the grade, an already-issued certificate **does not
change** (its canonical payload and signature are frozen). There is also **no revocation
mechanism** (no CRL, no OCSP, no short-lived certificates): a certificate that was issued
in error, or whose private context is later compromised, can remain "VALID" until its embedded chain expires, unless trust configuration
is changed; there is no per-document revocation check.

**Why it is accepted here.** Immutability is a feature for the holder (the signed
document cannot be silently altered by anyone, including the platform). Revocation is a
genuine gap, documented rather than hidden.

**Production mitigations.** Publish a CRL (or run OCSP/OCSP-stapling) keyed by certificate
serial; keep certificates short-lived and re-issue on change; include a `revoked` status
endpoint in the verify page; or rotate the pinned Root CA (drastic, breaks all historical
documents) as the last resort. Any of these must be added *before* certificates are used
for real academic standing decisions.

## Development servers (added Phase 8 review)

**The limit.** The app runs on Flask's built-in **werkzeug development server**
(with a hand-configured `ssl.SSLContext` for TLS 1.2+), and `gateway_sim`'s
checkout API serves **plain HTTP on loopback** (127.0.0.1:8444). Neither is a
production-grade server: no hardened request parsing, no connection limiting,
no proper logging/monitoring, and the gateway API is unencrypted (localhost
only, by design).

**Production would use:** a real WSGI server (gunicorn/waitress) or reverse
proxy (nginx/caddy) fronting the app with the TLS termination configured
there; the "gateway" would be the provider's HTTPS-hosted checkout page with
its own certificate; secrets would come from the platform's configuration
store rather than a `.env` file.

## Other known limits

- No MFA, no self-service password reset (see `threat_model.md` §7).
- No rate limiting beyond the login lockout; volumetric DoS out of scope.
- Password KDF: PBKDF2-HMAC-SHA256 600k per spec; Argon2id would resist GPU cracking
  better (migration discussion in Phase 7 / `cryptanalysis.md`).
- No certificate revocation (CRL/OCSP) — final discussion in Phase 7.
- Flask's dev (werkzeug) server with a hand-configured `ssl.SSLContext`; production uses
  a hardened WSGI server / reverse proxy.
- Master key custody: encrypted PEM + env passphrase; production would use an HSM/KMS.
  Root CA offline procedure: `key_plan.md`.
- `gateway_sim` is not a real payment provider (Phase 5 note).
- gateway_sim's checkout API currently serves plain HTTP on localhost; a real provider
  serves HTTPS with its own certificate (Phase 5 note).


## Reviewed tooling and protocol limits

Current suite: **282 passed on Python 3.12.0**. B310 sites
(`app/gateway_client.py:29`, `gateway_sim/gateway.py:146`,
`scripts/channel_client.py:45`) accept operator-configured HTTP/HTTPS URLs.
They have **no redirect/destination restrictions**; acceptance assumes trusted
configuration and endpoints. Production should constrain destinations/redirects
and use HTTPS appropriately. All 3 Medium and 25 Low findings remain visible;
file/line justifications are in `docs/REVIEW.md` and the evidence index.
Demo/seed B101 assertions require normal Python (not -O/PYTHONOPTIMIZE);
B404/B603 subprocess calls use fixed repository paths and no shell.

The custom channel removes an expired session when it is used; abandoned sessions
are not periodically swept. Python removal is not guaranteed memory zeroization.
A document leaf is distinguished by the deployed no-EKU signing profile; TLS/channel
EKUs and CA signing usages are rejected. Leaf BC absence is treated as non-CA,
not as a requirement that the CA:FALSE extension be explicitly present.

## Signed certificate snapshots are plaintext

`grades` records are encrypted, but issued `certificates.payload` snapshots
contain student name, course and grade in plaintext, intentionally exposed by
the public verify page to holders of the certificate id. A whole DB dump can
therefore reveal issued grades. The demo's selected-table dump does not disprove
this. Production needs a deliberate privacy/verification policy and access
controls for stored snapshots; signing provides integrity, not confidentiality.

**Demo credentials.** Default seed passwords are random per deployment and should be saved from the first seed output (intended as printed-once credentials); plaintext passwords are never stored, only salted hashes. The current seed script can echo supplied/generated values on later runs, so printed-once is an operator rule, not an enforced code guarantee. Every historical password is burned; redaction does not rotate existing accounts. Deliver only via git clone with fresh provisioning or git archive, never the working folder, database, keys, vault or offline CA material. Clones retain history; never reuse its credentials.

**Login admission and concurrency.** Login acquires a SQLite BEGIN IMMEDIATE
write transaction before checking source-IP/account locks. It holds that
transaction through real/dummy password verification, failure recording or
successful-login counter reset/session creation. Parallel attempts therefore
recheck after earlier outcomes; a wrong-password burst performs at most five
verifications for one account or source IP before the fifth failure locks it.
The policy remains five failures, 300 seconds, no counting window, and reset on
successful login. This uses the database write lock across processes, not a
Python-only mutex. It also serializes unrelated login writers and can delay
other database writes during PBKDF2; the normal SQLite busy timeout still
applies. This coursework tradeoff is not a production throughput guarantee.
The old C-08 regression proved final counter correctness only; new tests count
real PBKDF2 calls from twenty synchronized real-route requests. Unknown-user
verification is measured after dummy initialization; its first initialization
per process performs an additional KDF to create the dummy hash.

**Single-process assumption.** Secure-channel keys, sessions, expiry and replay
counters live only in app.extensions["channel_sessions"]["map"]
(app/routes/channel.py:25-28,56-63). C-05 uses that app's threading.Lock while
checking/updating a record and capturing its reply counter (:90-125); this is
not a SQLite transaction or inter-process lock. Another worker normally has
no matching session and rejects the record; restart loses sessions. Forking
already-populated state would copy keys/counters without shared replay tracking,
so it cannot be treated as coordinated multi-worker channel support. Browser
sessions and payment deduplication use SQLite separately (app/models.py:27,96).
The academic channel assumes one app process; multi-worker shared state was
not implemented or exercised in this follow-up.
