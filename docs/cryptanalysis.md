# EduSecure — Cryptanalysis notes

> Current review notes for the four attack classes. Report section 7 and the
> limits document give the corresponding mitigations and residual risks.

## Metadata side channels

### Grade ciphertext length leaks the grade's digit count *(added Phase 4 review)*

**Observation.** AES-GCM ciphertext length = plaintext length + 16-byte tag, and the
grade plaintext is the decimal representation of the grade (e.g. `"88"`). A DB dump
therefore shows 17-byte ciphertexts for 1-digit grades, 18 for 2-digit, 19 for 3-digit —
the *value* stays confidential but the *length* (e.g. 8 vs 88 vs 100) leaks.

**Assessment.** An attacker who can read the `grades` table already holds PBKDF2 password
hashes and wrapped keys — the DB dump itself is the stronger compromise, and the length
channel adds little. Still, it is a real (if small) leak and honest to document rather
than ignore.

**Mitigation options.** Pad the plaintext to a fixed width before encryption (e.g. always
encode grades as zero-padded 3-digit strings → constant 19-byte ciphertext for every
grade); or store the grade as fixed-width bytes. **Status:** accepted for this project,
documented as an unresolved hardening option; no padding is implemented.

**Remaining risk.** Until fixed: grade digit-count visible to DB readers. This is a partial loss of
grade confidentiality in the intended threat model (DB-dump thief without
`keys/` + `.env` — they cannot decrypt at all).

## Implementation attacks

- Constant-time password/cookie/CSRF/webhook comparisons via `hmac.compare_digest` (including channel secret sanity checks); generic
  error bodies (tested byte-identical) for login failures and download integrity failures.
- Dummy PBKDF2 verification for unknown usernames (statistically tested parity).
- All primitives from the `cryptography` library; no hand-rolled crypto.

### The custom ECDHE channel is a hand-assembled protocol *(added Phase 8)*

**Observation.** Layer 2 assembles X25519 + HKDF + AES-GCM + ECDSA into a custom protocol.
Even though every primitive is vetted, hand-assembled protocols have a historically worse
track record than TLS: mode/parameter misuse, weak state machines, missing downgrade
protection, no formal analysis.

**What it does right (and tests prove):** fixed-length domain-separated transcript
(`EduSecure-channel-v1\0` prefix), dedicated channel leaf with a private EKU so signatures
cannot be replayed into the receipt/certificate domain (tested), strict per-direction
sequencing with AAD binding (replay/duplicate/out-of-order/reflection rejected, tested),
counter-based nonces, all-zero shared-secret rejection, fail-closed removal of identified sessions on record failure,
pinned-root chain verification.

**Remaining risk.** This channel is an academic demonstration only and must not be used
instead of TLS in production; it lacks TLS's decades of analysis, constant-time protocol
implementation hardening, renegotiation/key-update, and DoS-hardened state machines. The
production recommendation in `limits_and_production.md` stands: rely on TLS only.

## Mathematical analysis

- AES-256, RSA-3072-OAEP, ECDSA P-256, SHA-256, HKDF-SHA256, PBKDF2-HMAC-SHA256 600k —
  parameters chosen for ≥128-bit classical strength.
- Quantum risk for RSA/ECC (Shor) and the ML-KEM FIPS 203 / ML-DSA FIPS 204 migration
  path — discussed in report section 7; not implemented in application crypto.

## Current evidence

282 tests passed on Python 3.12.0. The new regressions cover wrong-purpose
certificate signing, complete source-IP failure counting, fractional/non-finite
channel counters, malformed input, registration lock bypass, and deterministic
300-second boundary/non-extension checks. ECDSA signing uses the library's
default randomized mode; deterministic RFC 6979 signing is not enabled.
A statistical timing test supports unknown/wrong-password median parity under
its test conditions; it does not prove elimination of every timing oracle.

## Brute force and social engineering

PBKDF2 600,000 iterations slows each offline password guess; per-account/IP
lockout limits online attempts but permits victim/shared-IP denial of service
and has no counting window. Weak passwords remain an offline risk. Production
mitigations: memory-hard password hashing, progressive throttling, NAT-aware
rate limits and MFA-protected recovery (see `limits_and_production.md`).

TLS, HSTS and a privately distributed trust anchor protect transport, not a user
who enters credentials into an independently trusted phishing site. A fingerprint
on the same site is not independent proof. No MFA is implemented; education,
trusted root distribution and a second factor are production recommendations.
