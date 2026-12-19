# EduSecure — Algorithms and Parameters

> **Status:** written in Phase 1 as the design of record; re-audited against the code in
> Phase 7. Rows are marked *(Phase N)* — the final report only claims what is implemented.

## Design principles

1. **Library-only crypto.** Every primitive comes from the `cryptography` library; nothing
   hand-rolled anywhere.
2. **One key per purpose.** Cookie HMAC, webhook HMAC, master RSA, TLS, certificate
   signing are separate keys. Symmetric subkeys are derived from one 256-bit root secret
   with HKDF-SHA256 and distinct labels (see `docs/key_plan.md`).
3. **Nonce separation.** File/grade AES-GCM writes use fresh random 96-bit nonces;
   channel records use 96-bit counters under separate directional keys.
4. **Constant-time authentication comparisons.** Passwords, cookie/CSRF MACs and webhook
   MACs use `hmac.compare_digest`; cryptography verifies AEAD tags/signatures. Channel
   zero-secret and direction-key sanity checks also use hmac.compare_digest.
5. **No floats.** Money is integer piasters (250.00 EGP = 25000); canonical JSON rejects
   floats anywhere in the structure.

## Layer table

| # | Layer / use | Algorithm | Parameters | Security service | Why chosen |
|---|---|---|---|---|---|
| 1 | Transport *(implemented, Phase 2)* | TLS 1.3 (preferred) / TLS 1.2 (minimum) | TLS 1.3: `TLS_AES_256_GCM_SHA384` (group observed in evidence: `X25519MLKEM768`, OpenSSL 3.5 hybrid-PQ default). TLS 1.2: restricted to `ECDHE-ECDSA-AES256-GCM-SHA384` / `-AES128-` / `CHACHA20-POLY1305`; ECDSA P-256 server cert, EKU serverAuth; `ssl.SSLContext(minimum_version=TLSv1_2)` | Confidentiality, integrity, server authentication, forward secrecy (ECDHE) | AEAD-only suites, no CBC/RC4; own PKI makes the trust chain inspectable for the course |
| 2 | PKI certificates *(Phase 1)* | ECDSA P-256, SHA-256 | Root CA 10 y (self-signed, KU=keyCertSign+cRLSign); Issuer 5 y (path_length=0, KU=digitalSignature+keyCertSign+cRLSign); TLS leaf 397 d (EKU serverAuth, KU=digitalSignature, SAN localhost+127.0.0.1) | Chain of trust; constrainable root of trust | ECDSA: small keys, fast, ECDSA nonce generation is handled by the library; deterministic signing is not enabled; path_length=0 caps the chain |
| 3 | Custom channel *(implemented, Phase 8 — academic demonstration; production would rely on TLS only)* | X25519 ECDHE + HKDF-SHA256 + AES-256-GCM + ECDSA transcript signature | 32-byte ephemeral keys + 32-byte nonces; transcript = `EduSecure-channel-v1\0` ‖ client pubkey ‖ server pubkey ‖ client nonce ‖ server nonce (fixed-length, unambiguous), signed by the dedicated **channel leaf** (ECDSA-P256/SHA-256, EKU = private OID 1.3.6.1.4.1.58537.1 — NOT the Issuer key, NOT the receipts/certificates leaf); client verifies chain channel leaf → Issuer → **pinned root file** + leaf EKU/KU/non-CA status (CA:TRUE rejected; absent BC is non-CA); HKDF salt = client nonce ‖ server nonce with distinct per-direction info labels → two AES-256 keys; counter-based 96-bit nonces (never random); AAD = direction label + sequence; replayed / duplicated / out-of-order / reflected records rejected; all-zero shared secret rejected; sessions expire (300 s, checked on use); identified sessions are removed on record failure; abandoned entries are not swept; fractional/non-finite counter values are rejected | Key agreement + record protection, replay rejection (academic demo of TLS) | Classic Noise-style pattern; demonstrates handshake signing, transcript binding and direction separation — honestly documented as duplicating TLS |
| 4 | Password storage *(implemented, Phase 3)* | PBKDF2-HMAC-SHA256 | 600,000 iterations, random 16-byte salt, 32-byte key; stored as `pbkdf2_sha256$600000$<salt>$<hash>` | Password recovery resistance | NIST SP 800-132 approved; versioned string format lets us raise iterations or migrate to Argon2id later (`limits_and_production.md`) |
| 5 | Session cookie integrity *(implemented, Phase 3)* | HMAC-SHA256 | Key = HKDF(root, label `cookie-session-v1`); cookie = `sid\|expiry` + MAC; HttpOnly, Secure, SameSite=Lax | Session authenticity; revocable (sid checked against DB) | HMAC is simple, fast, misuse-resistant; the sid itself is validated server-side so a stolen cookie can be revoked |
| 6 | CSRF token *(implemented, Phase 3)* | HMAC-SHA256 | Token = HMAC(cookie-key, `b"csrf|" + sid.encode("ascii")`) per session; compared with `hmac.compare_digest` | Request-origin binding | Derived per session — no extra storage, cannot be transferred across sessions |
| 7 | Payment webhook *(implemented, Phase 5)* | HMAC-SHA256 | Key = HKDF(root, label `webhook-v1`); message = `"{timestamp}." + raw_body_bytes`; timestamp window 5 min (rejects too old AND too far in the future); `event_id` UNIQUE; gateway_sim is provisioned with only this derived key — never the root secret. **Price is fixed at order creation** — pending orders keep their original amount and webhooks must match the stored order, so later price edits never affect them. A duplicate `event_id` returns `200 {"status":"duplicate"}` idempotently **by design** (providers retry deliveries) | Webhook authenticity + replay rejection | Verifying over raw bytes avoids any parser/serializer ambiguity; the timestamp+event_id+atomic-state trio is the standard replay-defense stack |
| 8 | Receipts *(implemented, Phase 5)* / Certificates *(implemented, Phase 6)* | ECDSA P-256 over SHA-256 | Signing key = the **dedicated signing leaf** (CA:FALSE, KeyUsage digitalSignature, issued by the Issuer CA — separate from the TLS key AND the Issuer private key, which is never loaded at runtime); signs exact canonical-JSON bytes via `ec.ECDSA(hashes.SHA256())` — no pre-hashing; certificate_id = SHA-256 over the canonical payload; verify page chain: signing leaf → Issuer → **pinned root file** (dates, pathlen, non-CA leaf); document verification rejects any EKU and requires digitalSignature without keyCertSign/cRLSign | Integrity + non-repudiation, user-verifiable | Library-managed ECDSA; canonical JSON makes the signed bytes reproducible by any verifier; the pinned root means a compromised envelope cannot re-anchor trust |
| 9 | Data at rest *(implemented, Phase 4)* | AES-256-GCM | Fresh random 96-bit nonce per write; AAD = `file\|id=<fid>\|course=<cid>` or `grade\|student=<sid>\|course=<cid>` | Confidentiality + integrity + context binding | AEAD; AAD makes swapping ciphertexts between records fail the tag check even with a valid key |
| 10 | Key wrapping *(implemented, Phase 4)* | RSA-3072-OAEP | OAEP hash SHA-256, MGF1-SHA256, label=None | Protects per-record AES keys at rest | NIST-approved; ≥128-bit classical strength; quantum-vulnerable — migration path documented in `cryptanalysis.md` |
| 11 | Derivation | HKDF-SHA256 | salt `EduSecure-HKDF-v1`, info `edusecure/<label>`, 32-byte output; labels: `cookie-session-v1`, `webhook-v1` | Purpose separation from one root secret | RFC 5869; distinct labels ⇒ independent keys without storing many secrets |
| 12 | Digests | SHA-256 | File digests (implemented, Phase 4 — verified in memory before any byte is released on download); certificate ids and cert fingerprints (Phase 5-6) | Integrity, user-verifiable | Ubiquitous; the stored file digest is an *additional* user-verifiable check beyond the GCM tag |
| 13 | Comparison | `hmac.compare_digest` | Password, cookie, CSRF and webhook verification | Timing-safety | Library AEAD/signature verification; channel secret sanity checks also use compare_digest |

## Canonical JSON — exact recipe

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

- Keys sorted at every nesting level; no whitespace; UTF-8 (non-ASCII names kept as-is).
- Floats rejected by `crypto.canonical.canonical_json` (raises `ValueError`) — grades and
  money are integers.
- Both signer and verifier call this exact function; the signature is over the exact bytes
  it returns.

## Money representation

All amounts are integer **piasters** in DB columns typed INTEGER (250.00 EGP = 25000).
No float ever touches an order, price, or receipt.

## Randomness

- Key material, nonces, tokens: `secrets` module (CSPRNG).
- Certificate serials: `x509.random_serial_number()`.
- Record keys are CSPRNG-generated. Channel nonces are counter-derived by design, not random.

## Known-answer testing

`tests/test_phase1_crypto.py` pins: SHA-256 (empty, `"abc"`), HMAC-SHA256 RFC 4231 test
case 2, HKDF-SHA256 RFC 5869 test case 1, a PBKDF2 vector, an AES-256-GCM vector plus
tamper/AAD-swap property tests, and the certificate chain (valid, wrong-CA, self-signed-leaf,
path-length) — all values captured in `docs/evidence/`.

## Choices deliberately rejected

- **AES-CBC + HMAC-encrypt-then-MAC by hand** — more modes to get right; GCM is one AEAD
  primitive with a tag.
- **JWT session cookies** — pulls in a dependency and invites "trust the cookie claims"
  bugs; we sign a minimal `sid|expiry` and keep state server-side.
- **One RSA key for everything** — violates the per-purpose key rule; the TLS key must
  never also sign credentials.
- **Storing grades/files in the DB as plaintext** — the dump-thief scenario drives the
  whole L6 design.
- **MD5/SHA-1** — collision-broken; SHA-256 everywhere.

## Current verification and login lockout

Current suite: **282 passed on Python 3.12.0** (`docs/evidence/followup_task6_full.txt`).
5 failures trigger a 5-minute lock; counters persist until a successful login.
There is no counting window. Unknown-account and locked-account failures count
against the source IP. Registration preserves the counter and rejects an active
IP lock. Further attempts do not extend an active account lock. See the limits
document for victim-account/shared-IP denial of service and production mitigations.
