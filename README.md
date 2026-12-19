# EduSecure

EduSecure is an educational course platform project exploring layered cryptographic security. It includes web application components for protected course materials and grades, user authentication, payment-event verification, and signed academic certificates.

The project demonstrates six security layers:

1. HTTPS transport and a private certificate authority.
2. An optional X25519 channel used as an academic demonstration.
3. Password and session protections, CSRF checks, and access controls.
4. Payment webhook verification and signed receipts.
5. Digitally signed, verifiable certificates.
6. Encryption and integrity checks for stored records and files.

## Project areas

- `app/` — web application and user-facing pages
- `crypto/` — cryptographic components
- `gateway_sim/` — simulated payment service
- `tests/` — automated checks
- `docs/` — selected design notes

This repository is a coursework demonstration. It does not include deployment credentials, private keys, local databases, runtime data, or internal review/evidence records.
